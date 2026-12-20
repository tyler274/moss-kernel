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
use core::sync::atomic::{Ordering, fence};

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
            boot_seq::{
                BootSeqSnapshot, GspBootEvent, GspBootPhase, GspBootSequencer, LIBOS_ID_CMDQ,
                LIBOS_ID_MSGQ, LibosBootArgs, decode_rpc_event_raw,
            },
            lifecycle::{self, GspRmObjects, SystemInfo},
        },
        gsp_rm::{self, MsgqTransport, R535_REGISTRY, SeqBackend, execute_sequencer},
        nvidia::Wpr2Bounds,
    },
};
use log::{debug, info, warn};

use super::regs::{GspQueueRegs, NvidiaMmio};
use crate::drivers::{dma::DmaBuffer, timer::x86_64_apic};

const QUEUE_PAGES: usize = 16;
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

/// Polls with a delay while the status queue is empty and feeds decoded events
/// into [`GspBootSequencer`].
struct KernelHost<'a> {
    polls: u32,
    boot_seq: &'a mut GspBootSequencer,
}

impl<R> Host<R> for KernelHost<'_> {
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
                match decode_rpc_event_raw(r.function, r.result, r.payload) {
                    Ok(ev @ GspBootEvent::PostNocatRecord(rec)) => {
                        let _ = self.boot_seq.observe_event(&ev);
                        debug!(
                            "nvidia: GSP POST_NOCAT_RECORD v{} type=0x{:x} ts={} ({} bytes)",
                            rec.version,
                            rec.record_type,
                            rec.timestamp_ns,
                            rec.detail.len()
                        );
                    }
                    Ok(ev @ GspBootEvent::InitDone { .. }) => {
                        let _ = self.boot_seq.observe_event(&ev);
                        debug!("nvidia: GSP_INIT_DONE event observed");
                    }
                    Ok(_) => {
                        debug!(
                            "nvidia: GSP event 0x{:x} ({} bytes)",
                            r.function,
                            r.payload.len()
                        );
                    }
                    Err(e) => {
                        warn!("nvidia: malformed GSP event 0x{:x}: {e:?}", r.function);
                    }
                }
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

/// DMA-backed GSP-RM command queue, status queue, LIBOS region table, and
/// pure-safe boot lifecycle sequencer.
pub struct GspRpcChannel {
    cmdq_buf: DmaBuffer,
    statq_buf: DmaBuffer,
    libos_args_buf: DmaBuffer,
    libos_args: LibosBootArgs,
    boot_seq: GspBootSequencer,
    /// Set once the GSP RISC-V core runs GSP-RM. No launch is wired, so
    /// this stays false and [`Self::bring_up`] touches no registers.
    firmware_started: bool,
}

impl GspRpcChannel {
    /// Allocates zeroed page-aligned `SYSMEM` DMA buffers for the GSP-RM
    /// command queue (`64 KiB`), status queue (`64 KiB`), and `LIBOS` region
    /// descriptor page (`4 KiB`), validates and encodes the `LIBOS` boot args,
    /// and lays out the CPU-owned `msgqTxHeader`.
    pub fn allocate() -> Result<Self> {
        let queue_bytes = QUEUE_PAGES * PAGE_SIZE;
        let mut cmdq_buf = DmaBuffer::alloc_zeroed(queue_bytes)?;
        let statq_buf = DmaBuffer::alloc_zeroed(queue_bytes)?;
        let mut libos_args_buf = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;

        let mut libos_args = LibosBootArgs::new();
        libos_args
            .push_sysmem(LIBOS_ID_CMDQ, cmdq_buf.phys_addr(), queue_bytes as u64)
            .map_err(|_| KernelError::InvalidValue)?;
        libos_args
            .push_sysmem(LIBOS_ID_MSGQ, statq_buf.phys_addr(), queue_bytes as u64)
            .map_err(|_| KernelError::InvalidValue)?;
        libos_args
            .encode_table(libos_args_buf.as_mut_slice())
            .map_err(|_| KernelError::InvalidValue)?;

        Ring::init_tx(cmdq_buf.as_mut_slice()).map_err(|_| KernelError::InvalidValue)?;
        fence(Ordering::SeqCst);

        let mut boot_seq = GspBootSequencer::new();
        boot_seq
            .mark_bars_validated()
            .map_err(|_| KernelError::InvalidValue)?;
        boot_seq
            .mark_queues_allocated()
            .map_err(|_| KernelError::InvalidValue)?;

        Ok(Self {
            cmdq_buf,
            statq_buf,
            libos_args_buf,
            libos_args,
            boot_seq,
            firmware_started: false,
        })
    }

    /// Validates an Ada firmware ELF64 image and `WPR2` slot placement without
    /// writing GPU registers or launching the RISC-V GSP core.
    pub fn stage_firmware(
        &mut self,
        fw_elf: &[u8],
        wpr: Wpr2Bounds,
        boot_addr: u64,
    ) -> Result<u64> {
        let _fw = self
            .boot_seq
            .stage_firmware(fw_elf)
            .map_err(|_| KernelError::InvalidValue)?;
        let image_addr = self
            .boot_seq
            .validate_wpr2(wpr, boot_addr)
            .map_err(|_| KernelError::InvalidValue)?;
        self.boot_seq
            .commit_libos_args(&self.libos_args)
            .map_err(|_| KernelError::InvalidValue)?;
        Ok(image_addr)
    }

    /// Current boot sequencer phase.
    #[inline]
    pub fn boot_phase(&self) -> GspBootPhase {
        self.boot_seq.phase()
    }

    /// Compact boot sequencer telemetry snapshot.
    #[inline]
    pub fn boot_snapshot(&self) -> BootSeqSnapshot {
        self.boot_seq.snapshot()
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
        let mut host = KernelHost {
            polls: 0,
            boot_seq: &mut self.boot_seq,
        };
        info!("nvidia: GSP-RM r620 bring-up starting (GSP_INIT)");
        let res = lifecycle::post_init(&mut ch, &mut host, sys, &mut scratch);
        res.map(|objs| {
            info!(
                "nvidia: GSP-RM r620 bring-up complete: client=0x{:x} device=0x{:x} subdevice=0x{:x}",
                objs.client, objs.device, objs.subdevice
            );
            Some(objs)
        })
        .map_err(|e| {
            warn!("nvidia: GSP-RM lifecycle failed: {e:?}");
            self.boot_seq.mark_failed();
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
                } else if let Ok(ev @ GspBootEvent::PostNocatRecord(rec)) =
                    decode_rpc_event_raw(m.function, m.rpc_result, m.payload)
                {
                    let _ = self.boot_seq.observe_event(&ev);
                    debug!(
                        "nvidia: GSP r535 POST_NOCAT_RECORD v{} type=0x{:x} ts={} ({} bytes)",
                        rec.version,
                        rec.record_type,
                        rec.timestamp_ns,
                        rec.detail.len()
                    );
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
        let init_res = t.wait_init_done(&mut hs);
        let post_res = if init_res.is_ok() {
            info!("nvidia: GSP-RM r535 phase 3/4: GSP_INIT_DONE received (NV_OK)");
            Some(gsp_rm::post_init(&mut t, &hs))
        } else {
            None
        };
        if let Err(e) = init_res {
            warn!("nvidia: GSP-RM r535 handshake failed before GSP_INIT_DONE: {e:?}");
            self.boot_seq.mark_failed();
            return Err(KernelError::InvalidValue);
        }
        let _ = self
            .boot_seq
            .observe_event(&GspBootEvent::InitDone { payload: &[] });

        let objs = match post_res.expect("checked init_res.is_ok()") {
            Ok(objs) => objs,
            Err(e) => {
                warn!("nvidia: GSP-RM r535 post-init failed: {e:?}");
                self.boot_seq.mark_failed();
                return Err(KernelError::InvalidValue);
            }
        };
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
