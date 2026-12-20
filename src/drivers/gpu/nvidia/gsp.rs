//! GSP-RM command and status queues for the 6xx (`620.85.02`) firmware.
//!
//! Framing, `GSP_INIT` and the RM allocations live in
//! `libkernel::pci::gsp_r620` so they are host tested; this module owns the
//! DMA buffers and drives them through the `NV_PGSP` ring pointer registers.
//! Firmware is never stored here. A caller that already holds a
//! user-supplied image checks it with
//! [`plan_ada_handoff`](libkernel::pci::gsp_msgq::plan_ada_handoff) before
//! any WPR2 write. That check does not load, start, or authenticate the
//! image.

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
            BootHandshake, GSP_MSG_ELEMENT_MAX, InboundRpc,
            NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER as MSGQ_EVENT_RUN_CPU_SEQUENCER, QueueView,
            RpcError,
        },
        gsp_r620::{
            self, CallError, Channel, ELEMENT_MAX, GMCAPI_CMD_GSP_INIT, Host, Inbound,
            NVDM_TYPE_GMCAPI, Ring,
            lifecycle::{self, GspRmObjects, SystemInfo},
        },
        gsp_rm::{self, MsgqTransport, R535_REGISTRY, SeqBackend, execute_sequencer},
        nvidia::LibosMemoryRegion,
    },
};
use log::{debug, info, warn};

use super::regs::{GspQueueRegs, NvidiaMmio};
use crate::drivers::{dma::DmaBuffer, timer::x86_64_apic};

const QUEUE_PAGES: usize = 16;
const CMDQ_ID8: u64 = u64::from_le_bytes(*b"GSP_CMDQ");
const MSGQ_ID8: u64 = u64::from_le_bytes(*b"GSP_MSGQ");
/// Status-queue elements one command may drain before giving up.
const MAX_MESSAGES: u32 = 256;
/// Empty-queue polls of [`POLL_US`] before a wait gives up (about 4 s).
const MAX_POLLS: u32 = 40_000;
const POLL_US: u64 = 100;
/// `NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER`.
const NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER: u32 = 0x1002;
/// `NV_ERR_NOT_SUPPORTED`.
const NV_ERR_NOT_SUPPORTED: u32 = 0x56;
/// `NV_ERR_GENERIC`.
const NV_ERR_GENERIC: u32 = 0xffff;
/// Default CPU sequencer `REG_POLL` timeout when the command specifies `0` (1 s).
const DEFAULT_SEQ_POLL_US: u32 = 1_000_000;
/// Upper bound on any single sequencer `REG_POLL` timeout (2 s).
const MAX_SEQ_POLL_US: u32 = 2_000_000;
/// Upper bound on any single sequencer `DELAY_US` wait (100 ms).
const MAX_SEQ_DELAY_US: u32 = 100_000;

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

/// Polls with a delay while the status queue is empty and logs events.
struct KernelHost {
    polls: u32,
}

impl<R> Host<R> for KernelHost {
    fn wait(&mut self, _cmd: &mut [u8], _stat: &mut [u8], _regs: &mut R) -> bool {
        self.polls += 1;
        x86_64_apic::delay_us(POLL_US);
        fence(Ordering::SeqCst);
        self.polls < MAX_POLLS
    }

    fn event(&mut self, msg: &Inbound<'_>) -> core::result::Result<(), CallError> {
        match msg {
            Inbound::Rpc(r) if r.function == NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER => {
                // The sequencer needs falcon MMIO this channel does not own.
                warn!("nvidia: GSP CPU sequencer request not supported yet");
                Err(CallError::Status {
                    function: r.function,
                    status: NV_ERR_NOT_SUPPORTED,
                })
            }
            Inbound::Rpc(r) => {
                debug!(
                    "nvidia: GSP event 0x{:x} ({} bytes)",
                    r.function,
                    r.payload.len()
                );
                Ok(())
            }
            Inbound::Gmcapi(g) => {
                debug!(
                    "nvidia: GSP GMCAPI 0x{:x} ({} bytes)",
                    g.command,
                    g.payload.len()
                );
                Ok(())
            }
        }
    }
}

/// DMA-backed GSP-RM command queue, status queue, and LIBOS region table.
pub struct GspRpcChannel {
    cmdq_buf: DmaBuffer,
    statq_buf: DmaBuffer,
    libos_args_buf: DmaBuffer,
    /// Set once the GSP RISC-V core runs GSP-RM. No launch is wired, so
    /// this stays false and [`Self::bring_up`] touches no registers.
    firmware_started: bool,
}

impl GspRpcChannel {
    /// Allocates zeroed page-aligned `SYSMEM` DMA buffers for the GSP-RM
    /// command queue (`64 KiB`), status queue (`64 KiB`), and `LIBOS` region
    /// descriptor page (`4 KiB`), and lays out the CPU-owned `msgqTxHeader`.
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

        Ring::init_tx(cmdq_buf.as_mut_slice()).map_err(|_| KernelError::InvalidValue)?;
        fence(Ordering::SeqCst);

        Ok(Self {
            cmdq_buf,
            statq_buf,
            libos_args_buf,
            firmware_started: false,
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

    /// Validates host-side framing before publishing the channel.
    ///
    /// No firmware has been started, so the CPU plays GSP on the status
    /// queue: it lays the queue out, writes a `GSP_INIT` response element,
    /// and parses it back with the checks used for real replies. This is
    /// not a firmware acknowledgement. The status queue is cleared after.
    pub fn check_boot_queue(&mut self) -> Result<()> {
        let stat = self.statq_buf.as_mut_slice();
        let ring = Ring::init_tx(stat).map_err(|_| KernelError::InvalidValue)?;
        let hdr = gsp_r620::gmcapi_header(
            GMCAPI_CMD_GSP_INIT | gsp_r620::GMCAPI_FLAG_RESPONSE,
            0,
            0,
            gsp_r620::NV_OK,
        );
        let n = ring
            .write_element(stat, 0, NVDM_TYPE_GMCAPI, &[&hdr])
            .map_err(|_| KernelError::InvalidValue)?;
        fence(Ordering::SeqCst);
        let linked = Ring::link_rx(stat).map_err(|_| KernelError::InvalidValue)?;
        let mut elem = vec![0u8; n as usize * gsp_r620::ENTRY_SIZE];
        linked.read(stat, 0, 0, &mut elem);
        let ok = matches!(
            Inbound::parse(&elem),
            Ok(Inbound::Gmcapi(g)) if g.command & gsp_r620::GMCAPI_COMMAND_ID_MASK == GMCAPI_CMD_GSP_INIT
                && g.sequence == 0
                && g.payload.is_empty()
        );
        stat.fill(0);
        fence(Ordering::SeqCst);
        if ok {
            Ok(())
        } else {
            Err(KernelError::InvalidValue)
        }
    }

    /// Once GSP-RM runs, sends `GSP_INIT` and allocates the root client,
    /// device and subdevice through `mmio`'s queue pointer registers.
    ///
    /// No firmware launch is wired yet, so today this returns `Ok(None)`
    /// without touching registers or queues.
    pub fn bring_up(
        &mut self,
        mmio: &NvidiaMmio,
        sys: &SystemInfo,
    ) -> Result<Option<GspRmObjects>> {
        if !self.firmware_started {
            return Ok(None);
        }
        let mut rx = vec![0u8; ELEMENT_MAX];
        let mut scratch = vec![0u8; 4 * PAGE_SIZE];
        let regs: GspQueueRegs<'_> = mmio.gsp_queue_regs();
        let mut ch = Channel::new(
            self.cmdq_buf.as_mut_slice(),
            self.statq_buf.as_mut_slice(),
            &mut rx,
            regs,
            MAX_MESSAGES,
        )
        .map_err(|_| KernelError::InvalidValue)?;
        let mut host = KernelHost { polls: 0 };
        info!("nvidia: GSP-RM r620 bring-up starting (GSP_INIT)");
        lifecycle::post_init(&mut ch, &mut host, sys, &mut scratch)
            .map(|objs| {
                info!(
                    "nvidia: GSP-RM r620 bring-up complete: client=0x{:x} device=0x{:x} subdevice=0x{:x}",
                    objs.client, objs.device, objs.subdevice
                );
                Some(objs)
            })
            .map_err(|e| {
                warn!("nvidia: GSP-RM lifecycle failed: {e:?}");
                KernelError::InvalidValue
            })
    }

    /// Runs the bounded r535 swapped-RX GSP-RM boot handshake:
    /// `GSP_SET_SYSTEM_INFO`, `SET_REGISTRY`, CPU sequencer opcode loop,
    /// `GSP_INIT_DONE` (`NV_OK`), then `GET_GSP_STATIC_INFO` and RM object
    /// allocations.
    ///
    /// No firmware launch is wired yet, so while `firmware_started` is false
    /// this returns `Ok(None)` without touching registers or queues.
    pub fn bring_up_r535(
        &mut self,
        mmio: &NvidiaMmio,
        sys: &gsp_rm::SystemInfo,
    ) -> Result<Option<gsp_rm::GspRmObjects>> {
        if !self.firmware_started {
            return Ok(None);
        }
        let tx = QueueView::init_tx(self.cmdq_buf.as_mut_slice())
            .and_then(|q| q.cursor())
            .map_err(|_| KernelError::InvalidValue)?;
        fence(Ordering::SeqCst);
        info!("nvidia: GSP-RM r535 phase 1/4: swapped-RX queues ready");

        let mut scratch = vec![0u8; GSP_MSG_ELEMENT_MAX];
        let mut reply = vec![0u8; GSP_MSG_ELEMENT_MAX];
        let mut polls = 0u32;
        let mut seq_backend = MmioSeqBackend { mmio };
        let mut hs = BootHandshake::new();

        let mut t = MsgqTransport {
            cmd: self.cmdq_buf.as_mut_slice(),
            stat: self.statq_buf.as_mut_slice(),
            tx,
            rx: tx,
            scratch: &mut scratch,
            reply: &mut reply,
            max_messages: MAX_MESSAGES,
            wait: |_cmd: &mut [u8], _stat: &mut [u8]| {
                polls += 1;
                x86_64_apic::delay_us(POLL_US);
                fence(Ordering::SeqCst);
                polls < MAX_POLLS
            },
            on_event: |m: InboundRpc<'_>| {
                if m.function == MSGQ_EVENT_RUN_CPU_SEQUENCER {
                    let count = execute_sequencer(m.payload, &mut seq_backend)?;
                    debug!("nvidia: executed {count} GSP CPU sequencer ops");
                } else {
                    debug!(
                        "nvidia: GSP r535 event 0x{:x} ({} bytes)",
                        m.function,
                        m.payload.len()
                    );
                }
                Ok(())
            },
        };

        gsp_rm::queue_pre_boot_rpcs(&mut t, &mut hs, sys, &R535_REGISTRY).map_err(|e| {
            warn!("nvidia: GSP-RM r535 pre-boot RPC enqueue failed: {e:?}");
            KernelError::InvalidValue
        })?;
        fence(Ordering::SeqCst);
        info!(
            "nvidia: GSP-RM r535 phase 2/4: pre-boot RPCs queued (SET_SYSTEM_INFO, SET_REGISTRY)"
        );

        hs.booter_started().map_err(|_| KernelError::InvalidValue)?;
        t.wait_init_done(&mut hs).map_err(|e| {
            warn!("nvidia: GSP-RM r535 handshake failed before GSP_INIT_DONE: {e:?}");
            KernelError::InvalidValue
        })?;
        info!("nvidia: GSP-RM r535 phase 3/4: GSP_INIT_DONE received (NV_OK)");

        let objs = gsp_rm::post_init(&mut t, &hs).map_err(|e| {
            warn!("nvidia: GSP-RM r535 post-init failed: {e:?}");
            KernelError::InvalidValue
        })?;
        info!(
            "nvidia: GSP-RM r535 phase 4/4: RM objects ready (client=0x{:x} device=0x{:x} subdevice=0x{:x})",
            objs.client, objs.device, objs.subdevice
        );
        Ok(Some(objs))
    }
}

/// Bounded `BAR0` MMIO backend for [`execute_sequencer`].
struct MmioSeqBackend<'a> {
    mmio: &'a NvidiaMmio,
}

impl SeqBackend for MmioSeqBackend<'_> {
    fn reg_write(&mut self, addr: u32, val: u32) -> core::result::Result<(), RpcError> {
        self.mmio
            .write32_bar0(addr as usize, val)
            .map_err(|_| RpcError::Status {
                function: MSGQ_EVENT_RUN_CPU_SEQUENCER,
                status: NV_ERR_GENERIC,
            })
    }

    fn reg_read(&mut self, addr: u32) -> core::result::Result<u32, RpcError> {
        self.mmio
            .read32_bar0(addr as usize)
            .map_err(|_| RpcError::Status {
                function: MSGQ_EVENT_RUN_CPU_SEQUENCER,
                status: NV_ERR_GENERIC,
            })
    }

    fn delay_us(&mut self, us: u32) -> core::result::Result<(), RpcError> {
        x86_64_apic::delay_us(u64::from(us.min(MAX_SEQ_DELAY_US)));
        Ok(())
    }

    fn reg_poll(
        &mut self,
        addr: u32,
        mask: u32,
        val: u32,
        timeout_us: u32,
    ) -> core::result::Result<(), RpcError> {
        let budget_us = if timeout_us == 0 {
            DEFAULT_SEQ_POLL_US
        } else {
            timeout_us.min(MAX_SEQ_POLL_US)
        };
        let mut elapsed = 0u64;
        let mut polled = 0u32;
        loop {
            let cur = self.reg_read(addr)?;
            polled += 1;
            if (cur & mask) == (val & mask) {
                return Ok(());
            }
            if elapsed >= u64::from(budget_us) {
                return Err(RpcError::Timeout {
                    function: MSGQ_EVENT_RUN_CPU_SEQUENCER,
                    polled,
                });
            }
            x86_64_apic::delay_us(POLL_US);
            elapsed += POLL_US;
        }
    }

    fn core_reset(&mut self) -> core::result::Result<(), RpcError> {
        warn!("nvidia: GSP sequencer CORE_RESET not supported yet");
        Err(RpcError::Status {
            function: MSGQ_EVENT_RUN_CPU_SEQUENCER,
            status: NV_ERR_NOT_SUPPORTED,
        })
    }

    fn core_start(&mut self) -> core::result::Result<(), RpcError> {
        warn!("nvidia: GSP sequencer CORE_START not supported yet");
        Err(RpcError::Status {
            function: MSGQ_EVENT_RUN_CPU_SEQUENCER,
            status: NV_ERR_NOT_SUPPORTED,
        })
    }

    fn core_wait_for_halt(&mut self) -> core::result::Result<(), RpcError> {
        warn!("nvidia: GSP sequencer CORE_WAIT_FOR_HALT not supported yet");
        Err(RpcError::Status {
            function: MSGQ_EVENT_RUN_CPU_SEQUENCER,
            status: NV_ERR_NOT_SUPPORTED,
        })
    }

    fn core_resume(&mut self) -> core::result::Result<(), RpcError> {
        warn!("nvidia: GSP sequencer CORE_RESUME not supported yet");
        Err(RpcError::Status {
            function: MSGQ_EVENT_RUN_CPU_SEQUENCER,
            status: NV_ERR_NOT_SUPPORTED,
        })
    }
}
