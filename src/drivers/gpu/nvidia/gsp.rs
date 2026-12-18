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
    sync::atomic::{Ordering, fence},
};

use libkernel::{
    error::{KernelError, Result},
    memory::PAGE_SIZE,
    pci::{
        gsp_msgq::{
            self, BootHandshake, BootPhase, GSP_MSG_ELEMENT_MAX, InboundRpc, MsgqCursor,
            NV_VGPU_MSG_EVENT_GSP_INIT_DONE, NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER, QueueView,
            RpcError,
        },
        gsp_rm::{self, GspRmObjects, MsgqTransport, R535_REGISTRY, SystemInfo},
        nvidia::LibosMemoryRegion,
    },
};
use log::{debug, warn};

use crate::drivers::{dma::DmaBuffer, timer::x86_64_apic};

const QUEUE_PAGES: usize = 16;
const CMDQ_ID8: u64 = u64::from_le_bytes(*b"GSP_CMDQ");
const MSGQ_ID8: u64 = u64::from_le_bytes(*b"GSP_MSGQ");
/// Status-queue elements one command may drain before giving up.
const MAX_MESSAGES: u32 = 256;
/// Empty-queue polls of [`POLL_US`] before a wait gives up (about 4 s,
/// Nouveau's `r535_gsp_msgq_wait` budget).
const MAX_POLLS: u32 = 40_000;
const POLL_US: u64 = 100;

/// `LibosMemoryRegionInitArgument` wire bytes.
fn libos_region_bytes(r: &LibosMemoryRegion) -> [u8; LibosMemoryRegion::ABI_SIZE] {
    let mut out = [0u8; LibosMemoryRegion::ABI_SIZE];
    out[0..8].copy_from_slice(&r.id8.to_le_bytes());
    out[8..16].copy_from_slice(&r.pa.to_le_bytes());
    out[16..24].copy_from_slice(&r.size.to_le_bytes());
    out[24] = r.kind;
    out[25] = r.loc;
    out
}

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
        let (slots, _) = libos_args_buf
            .as_mut_slice()
            .as_chunks_mut::<{ LibosMemoryRegion::ABI_SIZE }>();
        for (slot, region) in slots.iter_mut().zip([cmdq_region, msgq_region]) {
            *slot = libos_region_bytes(&region);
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

    /// Stages `GSP_SET_SYSTEM_INFO` and `SET_REGISTRY` in the command queue
    /// for GSP to read when it boots. Then, only if the booter has been
    /// started, waits for `GSP_INIT_DONE` and runs [`gsp_rm::post_init`].
    ///
    /// No firmware launch is wired yet, so today this stops after staging
    /// and returns `Ok(None)`. Only DMA memory is written; no MMIO.
    pub fn bring_up(&mut self, sys: &SystemInfo) -> Result<Option<GspRmObjects>> {
        let mut scratch = vec![0u8; GSP_MSG_ELEMENT_MAX];
        let mut reply = vec![0u8; GSP_MSG_ELEMENT_MAX];
        let mut polls = 0u32;
        let mut t = MsgqTransport {
            cmd: self.cmdq_buf.as_mut_slice(),
            stat: self.statq_buf.as_mut_slice(),
            tx: self.cmdq,
            rx: self.statq,
            scratch: &mut scratch,
            reply: &mut reply,
            max_messages: MAX_MESSAGES,
            wait: |_: &mut [u8], _: &mut [u8]| {
                polls += 1;
                x86_64_apic::delay_us(POLL_US);
                fence(Ordering::SeqCst);
                polls < MAX_POLLS
            },
            on_event: |m: InboundRpc<'_>| {
                if m.function == NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER {
                    // The sequencer needs falcon MMIO this channel does not own.
                    warn!("nvidia: GSP CPU sequencer request not supported yet");
                    return Err(RpcError::Status {
                        function: m.function,
                        status: NV_ERR_NOT_SUPPORTED,
                    });
                }
                debug!(
                    "nvidia: GSP event 0x{:x} ({} bytes)",
                    m.function,
                    m.payload.len()
                );
                Ok(())
            },
        };
        let staged = gsp_rm::queue_pre_boot_rpcs(&mut t, &mut self.handshake, sys, &R535_REGISTRY);
        fence(Ordering::SeqCst);
        let result = match staged {
            Err(e) => Err(e),
            Ok(()) if self.handshake.phase() != BootPhase::WaitingInitDone => Ok(None),
            Ok(()) => t
                .wait_init_done(&mut self.handshake)
                .map_err(gsp_rm::LifecycleError::Handshake)
                .and_then(|()| gsp_rm::post_init(&mut t, &self.handshake))
                .map(Some),
        };
        self.cmdq = t.tx;
        self.statq = t.rx;
        result.map_err(|e| {
            warn!("nvidia: GSP-RM lifecycle failed: {e:?}");
            KernelError::InvalidValue
        })
    }
}

/// `NV_ERR_NOT_SUPPORTED`.
const NV_ERR_NOT_SUPPORTED: u32 = 0x56;
