//! GSP-RM (`msgq` / `LibosMemoryRegionInitArgument`) DMA command and status
//! queue transport.
//!
//! Framing and validation live in `libkernel::pci::gsp_msgq` so they are host
//! tested and Kani checked; this module only owns the DMA buffers. Firmware
//! is never stored here. A caller that already holds a user-supplied image
//! checks it with [`gsp_msgq::plan_ada_handoff`] before any WPR2 write. That
//! check does not load, start, or authenticate the image, and it is not a
//! `GSP_INIT_DONE`.

use alloc::vec;
use core::{
    mem::size_of,
    ptr,
    sync::atomic::{Ordering, fence},
};

use libkernel::{
    error::{KernelError, Result},
    memory::PAGE_SIZE,
    pci::{
        gsp_msgq::{
            self, BootHandshake, GSP_MSG_ELEMENT_MAX, MsgqCursor, NV_VGPU_MSG_EVENT_GSP_INIT_DONE,
            QueueView,
        },
        nvidia::LibosMemoryRegion,
    },
};

use crate::drivers::dma::DmaBuffer;

const QUEUE_PAGES: usize = 16;
const CMDQ_ID8: u64 = u64::from_le_bytes(*b"GSP_CMDQ");
const MSGQ_ID8: u64 = u64::from_le_bytes(*b"GSP_MSGQ");

/// Contiguous DMA-backed GSP-RM command queue, status queue, and LIBOS region table.
pub struct GspRpcChannel {
    cmdq_buf: DmaBuffer,
    statq_buf: DmaBuffer,
    libos_args_buf: DmaBuffer,
    cmdq: MsgqCursor,
    statq: MsgqCursor,
    handshake: BootHandshake,
}

impl GspRpcChannel {
    /// Allocates zeroed page-aligned `SYSMEM` DMA buffers for the GSP-RM
    /// command queue (`64 KiB`), status queue (`64 KiB`), and `LIBOS` region
    /// descriptor page (`4 KiB`), and writes the CPU-owned `msgqTxHeader`.
    pub fn allocate() -> Result<Self> {
        let queue_bytes = QUEUE_PAGES * PAGE_SIZE;
        let mut cmdq_buf = DmaBuffer::alloc_zeroed(queue_bytes)?;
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

        let cmdq = QueueView::init_tx(cmdq_buf.as_mut_slice())
            .and_then(|q| q.cursor())
            .map_err(|_| KernelError::InvalidValue)?;
        fence(Ordering::SeqCst);

        Ok(Self {
            cmdq_buf,
            statq_buf,
            libos_args_buf,
            cmdq,
            // Re-derived from GSP's header once it initializes the status queue.
            statq: cmdq,
            handshake: BootHandshake::new(),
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

    /// Boot handshake state; still `QueuesReady` until firmware launch is wired.
    #[inline]
    pub fn handshake(&self) -> &BootHandshake {
        &self.handshake
    }

    /// Validates host-side `msgq` framing before publishing the channel.
    ///
    /// No firmware has been started, so the CPU temporarily plays the GSP
    /// producer on the status queue: it encodes an `GSP_INIT_DONE` element and
    /// reads it back through the same bounds-checked consumer the handshake
    /// uses. This is not a firmware acknowledgement. Both queues are reset to
    /// their initial layout afterwards.
    pub fn check_boot_queue(&mut self) -> Result<()> {
        let mut scratch = vec![0u8; GSP_MSG_ELEMENT_MAX];
        let mut out = vec![0u8; GSP_MSG_ELEMENT_MAX];
        let mut statq = QueueView::init_tx(self.statq_buf.as_mut_slice())
            .map_err(|_| KernelError::InvalidValue)?;
        let mut producer = statq.cursor().map_err(|_| KernelError::InvalidValue)?;
        let mut consumer = producer;
        let seq = gsp_msgq::send_rpc(
            &mut statq,
            &mut producer,
            None,
            &mut scratch,
            NV_VGPU_MSG_EVENT_GSP_INIT_DONE,
            &[],
        )
        .map_err(|_| KernelError::InvalidValue)?;
        fence(Ordering::SeqCst);
        let wp = statq.write_ptr().map_err(|_| KernelError::InvalidValue)?;
        let rpc = gsp_msgq::recv_rpc(&statq, &mut consumer, wp, &mut out)
            .map_err(|_| KernelError::InvalidValue)?
            .ok_or(KernelError::InvalidValue)?;
        if rpc.seq != seq
            || rpc.function != NV_VGPU_MSG_EVENT_GSP_INIT_DONE
            || !rpc.payload.is_empty()
        {
            return Err(KernelError::InvalidValue);
        }
        self.statq_buf.as_mut_slice().fill(0);
        self.cmdq = QueueView::init_tx(self.cmdq_buf.as_mut_slice())
            .and_then(|q| q.cursor())
            .map_err(|_| KernelError::InvalidValue)?;
        fence(Ordering::SeqCst);
        self.statq = self.cmdq;
        Ok(())
    }
}
