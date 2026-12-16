//! GSP-RM (`GspMsgQueue` / `LibosMemoryRegionInitArgument`) DMA command and
//! status ring transport.

use alloc::vec::Vec;
use core::{
    mem::size_of,
    ptr,
    sync::atomic::{Ordering, fence},
};

use libkernel::{
    error::{KernelError, Result},
    memory::PAGE_SIZE,
    pci::nvidia::{GspEventCode, GspMsgQueueState, GspRpcError, GspRpcHeader, LibosMemoryRegion},
};

use crate::drivers::dma::DmaBuffer;

const QUEUE_SLOT_COUNT: u32 = 16;
const CMDQ_ID8: u64 = u64::from_le_bytes(*b"GSP_CMDQ");
const MSGQ_ID8: u64 = u64::from_le_bytes(*b"GSP_MSGQ");

/// Contiguous DMA-backed GSP-RM command queue, status queue, and LIBOS region table.
pub struct GspRpcChannel {
    cmdq_buf: DmaBuffer,
    statq_buf: DmaBuffer,
    libos_args_buf: DmaBuffer,
    cmdq_state: GspMsgQueueState,
    statq_state: GspMsgQueueState,
}

impl GspRpcChannel {
    /// Allocates zeroed page-aligned `SYSMEM` DMA buffers for the GSP-RM
    /// command queue (`64 KiB`), status queue (`64 KiB`), and `LIBOS` region
    /// descriptor page (`4 KiB`).
    pub fn allocate() -> Result<Self> {
        let queue_bytes = (QUEUE_SLOT_COUNT as usize) * PAGE_SIZE;
        let cmdq_buf = DmaBuffer::alloc_zeroed(queue_bytes)?;
        let statq_buf = DmaBuffer::alloc_zeroed(queue_bytes)?;
        let mut libos_args_buf = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;

        let cmdq_region = LibosMemoryRegion::sysmem_contiguous(
            CMDQ_ID8,
            cmdq_buf.phys_addr(),
            queue_bytes as u64,
        )
        .ok_or(KernelError::InvalidValue)?;
        let msgq_region = LibosMemoryRegion::sysmem_contiguous(
            MSGQ_ID8,
            statq_buf.phys_addr(),
            queue_bytes as u64,
        )
        .ok_or(KernelError::InvalidValue)?;

        // Write both LibosMemoryRegion descriptors into the page-aligned args buffer.
        const {
            assert!(size_of::<LibosMemoryRegion>() == LibosMemoryRegion::ABI_SIZE);
            assert!(LibosMemoryRegion::ABI_SIZE * 2 <= PAGE_SIZE);
        }
        let regions = [cmdq_region, msgq_region];
        // SAFETY: `libos_args_buf` is 4 KiB (`>= 64 B`) and exclusively owned here.
        unsafe {
            ptr::copy_nonoverlapping(
                regions.as_ptr() as *const u8,
                libos_args_buf.as_mut_ptr(),
                size_of::<[LibosMemoryRegion; 2]>(),
            );
        }
        fence(Ordering::SeqCst);

        let cmdq_state = GspMsgQueueState::new(QUEUE_SLOT_COUNT, PAGE_SIZE as u32)
            .ok_or(KernelError::InvalidValue)?;
        let statq_state = GspMsgQueueState::new(QUEUE_SLOT_COUNT, PAGE_SIZE as u32)
            .ok_or(KernelError::InvalidValue)?;

        Ok(Self {
            cmdq_buf,
            statq_buf,
            libos_args_buf,
            cmdq_state,
            statq_state,
        })
    }

    #[inline]
    pub fn libos_args_phys(&self) -> u64 {
        self.libos_args_buf.phys_addr()
    }

    #[inline]
    pub fn cmdq_phys(&self) -> u64 {
        self.cmdq_buf.phys_addr()
    }

    #[inline]
    pub fn statq_phys(&self) -> u64 {
        self.statq_buf.phys_addr()
    }

    /// Writes a CRC-protected RPC frame into the next free `CMDQ` slot and
    /// returns `(seq, new_write_ptr)` to be committed to `NV_PGSP_QUEUE_TAIL0`.
    pub fn enqueue_command(
        &mut self,
        function: GspEventCode,
        payload: &[u8],
    ) -> Result<(u32, u32)> {
        if GspRpcHeader::WIRE_SIZE + payload.len() > PAGE_SIZE {
            return Err(KernelError::TooLarge);
        }
        let (slot, seq) = self.cmdq_state.try_push().map_err(|_| KernelError::InUse)?;
        let hdr = GspRpcHeader::build(function, seq, payload).ok_or(KernelError::InvalidValue)?;
        let off = self.cmdq_state.slot_byte_offset(slot);
        let dst = &mut self.cmdq_buf.as_mut_slice()[off..off + PAGE_SIZE];
        dst[..GspRpcHeader::WIRE_SIZE].copy_from_slice(&hdr.to_le_bytes());
        dst[GspRpcHeader::WIRE_SIZE..GspRpcHeader::WIRE_SIZE + payload.len()]
            .copy_from_slice(payload);
        fence(Ordering::SeqCst);
        Ok((seq, self.cmdq_state.write_ptr))
    }

    /// Validate host-side DMA framing before publishing the channel. No firmware
    /// has been started, so the host still owns both ends of the command ring.
    pub fn check_boot_queue(&mut self) -> Result<()> {
        let (seq, _) = self.enqueue_command(GspEventCode::Nop, &[])?;
        let slot = self
            .cmdq_state
            .try_pop()
            .map_err(|_| KernelError::InvalidValue)?;
        let off = self.cmdq_state.slot_byte_offset(slot);
        let frame = &mut self.cmdq_buf.as_mut_slice()[off..off + PAGE_SIZE];
        // Loop the frame back through the normal MSGQ consumer while both
        // queues are host-owned. This is not a firmware acknowledgement.
        self.statq_buf.as_mut_slice()[..PAGE_SIZE].copy_from_slice(frame);
        frame.fill(0);
        let (header, payload) = self
            .poll_status(1)
            .map_err(|_| KernelError::InvalidValue)?
            .ok_or(KernelError::InvalidValue)?;
        if header.sequence != seq
            || header.function != GspEventCode::Nop.to_raw()
            || !payload.is_empty()
        {
            return Err(KernelError::InvalidValue);
        }
        self.statq_buf.as_mut_slice()[..PAGE_SIZE].fill(0);
        self.statq_state = GspMsgQueueState::new(QUEUE_SLOT_COUNT, PAGE_SIZE as u32)
            .ok_or(KernelError::InvalidValue)?;
        self.cmdq_state = GspMsgQueueState::new(QUEUE_SLOT_COUNT, PAGE_SIZE as u32)
            .ok_or(KernelError::InvalidValue)?;
        Ok(())
    }

    /// Consumes one status RPC packet from `MSGQ` once GSP updates `hw_write_ptr`.
    pub fn poll_status(
        &mut self,
        hw_write_ptr: u32,
    ) -> core::result::Result<Option<(GspRpcHeader, Vec<u8>)>, GspRpcError> {
        self.statq_state.write_ptr = hw_write_ptr % self.statq_state.capacity;
        let slot = match self.statq_state.try_pop() {
            Ok(s) => s,
            Err(GspRpcError::RingEmpty) => return Ok(None),
            Err(e) => return Err(e),
        };
        fence(Ordering::SeqCst);
        let off = self.statq_state.slot_byte_offset(slot);
        let raw = &self.statq_buf.as_slice()[off..off + PAGE_SIZE];
        let (hdr, payload) = GspRpcHeader::parse_and_verify(raw)?;
        Ok(Some((hdr, payload.to_vec())))
    }
}
