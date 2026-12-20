//! Live PCIe xHCI USB3/USB4 host controller driver and `usbhid` keyboard bridge (`M6.8c`).
//!
//! Built entirely without `unsafe` on top of:
//! - [`libkernel_usb`]: Cyrene controller quirks (all 6 xHCI controllers + `ASM4242`
//!   USB4 host router marker), 16-byte TRB codecs, `ProducerRing`/`EventRing` cycle
//!   state machines, `usbhid` boot-protocol keyboard decoder, and Linux `evdev` mapping.
//! - [`moss_ostd::typed_io`]: compile-time permission- and bounds-checked MMIO register banks.
//! - [`moss_ostd::dma_typed`]: typestate `CpuOwned`/`DeviceOwned` DMA wrappers with
//!   explicit `Release`/`Acquire` fences.
//! - [`crate::drivers::chrdev::input::KernelInputHandle`]: key event injection into
//!   `/dev/input/event*`.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering, fence};

use libkernel::{
    error::{KernelError, Result},
    pci::{PciBar, PciBdf},
};
use libkernel_usb::{
    ContextSize, EventRing, ProducerRing, RawTrb, TRB_BYTES, Trb, UsbSpeed, XHCI_PORTSC_CCS,
    XHCI_PORTSC_PED, XHCI_USBCMD_HCRST, XHCI_USBCMD_INTE, XHCI_USBCMD_RS, XHCI_USBSTS_CNR,
    XHCI_USBSTS_EINT, XHCI_USBSTS_HCH, XHCI_USBSTS_PCD, XhciQuirks, encode_erst_entry,
    is_usb4_host_router, is_xhci_pci_class, key_event_to_linux, lookup_quirks,
    parse_hccparams1_context_size, parse_hcsparams1_max_ports, parse_hcsparams1_max_slots,
    parse_portsc_speed,
};
use log::{info, warn};
use moss_ostd::{
    dma_typed::{DeviceOwned, DmaBuf},
    typed_io::{MmioBank, Reg, Ro, Rw, Rw1c},
};

use crate::{
    arch::x86_64::cpu_ops,
    drivers::{
        DM, Driver,
        chrdev::input::KernelInputHandle,
        dma::DmaBuffer,
        mmio::MmioRegion,
        pci::{self, PciDevice, PciInterruptMode},
    },
    sync::SpinLock,
};

/// Command and Event ring depth in 16-byte TRB slots (`ProducerRing` reserves 1 Link TRB).
const CMD_RING_SLOTS: usize = 64;
const EVT_RING_SLOTS: usize = 64;
/// Offset from operational register base to port 1's `PORTSC` register (xHCI §5.4).
const OP_PORTSC_BASE: usize = 0x400;
const OP_PORTSC_STRIDE: usize = 0x10;
/// Minimum polling iterations for halt/reset loops (extended when `SLOW_RESET` quirk is active).
const DEFAULT_RESET_POLL_ITERS: u32 = 500_000;
const SLOW_RESET_POLL_ITERS: u32 = 2_000_000;
/// Maximum root-hub ports clamped during enumeration.
const MAX_PORTS_LIMIT: u8 = 127;

// Capability registers (xHCI §5.3).
const CAP_CAPLENGTH: Reg<u8, 0x00, Ro> = Reg::new();
const CAP_HCIVERSION: Reg<u16, 0x02, Ro> = Reg::new();
const CAP_HCSPARAMS1: Reg<u32, 0x04, Ro> = Reg::new();
const CAP_HCCPARAMS1: Reg<u32, 0x10, Ro> = Reg::new();
const CAP_DBOFF: Reg<u32, 0x14, Ro> = Reg::new();
const CAP_RTSOFF: Reg<u32, 0x18, Ro> = Reg::new();

// Operational registers (xHCI §5.4).
const OP_USBCMD: Reg<u32, 0x00, Rw> = Reg::new();
const OP_USBSTS: Reg<u32, 0x04, Rw1c> = Reg::new();
const OP_DNCTRL: Reg<u32, 0x14, Rw> = Reg::new();
const OP_CRCR_LO: Reg<u32, 0x18, Rw> = Reg::new();
const OP_CRCR_HI: Reg<u32, 0x1C, Rw> = Reg::new();
const OP_DCBAAP_LO: Reg<u32, 0x30, Rw> = Reg::new();
const OP_DCBAAP_HI: Reg<u32, 0x34, Rw> = Reg::new();
const OP_CONFIG: Reg<u32, 0x38, Rw> = Reg::new();

// Primary interrupter (IR0) registers relative to `RTSOFF` (xHCI §5.5.2).
const IR0_IMAN: Reg<u32, 0x20, Rw> = Reg::new();
const IR0_IMOD: Reg<u32, 0x24, Rw> = Reg::new();
const IR0_ERSTSZ: Reg<u32, 0x28, Rw> = Reg::new();
const IR0_ERSTBA_LO: Reg<u32, 0x30, Rw> = Reg::new();
const IR0_ERSTBA_HI: Reg<u32, 0x34, Rw> = Reg::new();
const IR0_ERDP_LO: Reg<u32, 0x38, Rw> = Reg::new();
const IR0_ERDP_HI: Reg<u32, 0x3C, Rw> = Reg::new();

static XHCI_CONTROLLERS: SpinLock<Vec<Arc<XhciController>>> = SpinLock::new(Vec::new());
static XHCI_IRQ_HITS: AtomicU64 = AtomicU64::new(0);

fn on_xhci_irq(_vec: u8) {
    XHCI_IRQ_HITS.fetch_add(1, Ordering::Relaxed);
}

/// Snapshot metadata for one probed xHCI host controller.
#[derive(Clone, Debug)]
pub struct XhciControllerSummary {
    pub bdf: PciBdf,
    pub vendor_id: u16,
    pub device_id: u16,
    pub hci_version: u16,
    pub max_slots: u8,
    pub max_ports: u8,
    pub connected_ports: u8,
    pub context_size: ContextSize,
    pub quirks: XhciQuirks,
    pub irq_mode: PciInterruptMode,
    pub input_node: Option<String>,
}

/// Live DMA-backed state for a single xHCI controller.
struct XhciState {
    cmd_ring: ProducerRing<CMD_RING_SLOTS>,
    cmd_dma: DmaBuffer,
    evt_ring: EventRing<EVT_RING_SLOTS>,
    evt_dma: DmaBuffer,
    _dcbaa: DmaBuf<DmaBuffer, DeviceOwned>,
    _erst: DmaBuf<DmaBuffer, DeviceOwned>,
    kbd_state: libkernel_usb::KeyboardState,
    events_seen: u64,
    port_changes_seen: u64,
}

impl XhciState {
    /// Mirrors a single `RawTrb` from `cmd_ring` into volatile DMA memory.
    fn flush_cmd_slot(&mut self, idx: usize) -> Result<()> {
        let trb = self.cmd_ring.slot(idx).ok_or(KernelError::InvalidValue)?;
        let dwords = raw_trb_to_dwords(*trb);
        self.cmd_dma.write_volatile(idx * TRB_BYTES, dwords)
    }

    /// Reads the current Event Ring dequeue slot from volatile DMA memory into `evt_ring`.
    fn sync_evt_slot(&mut self, idx: usize) -> Result<()> {
        let dwords: [u32; 4] = self.evt_dma.read_volatile(idx * TRB_BYTES)?;
        let raw = dwords_to_raw_trb(dwords);
        self.evt_ring
            .write_slot(idx, raw)
            .map_err(|_| KernelError::InvalidValue)
    }
}

struct XhciController {
    bdf: PciBdf,
    vendor_id: u16,
    device_id: u16,
    hci_version: u16,
    max_slots: u8,
    max_ports: u8,
    connected_ports: u8,
    context_size: ContextSize,
    quirks: XhciQuirks,
    irq_mode: PciInterruptMode,
    bar0: MmioRegion,
    op_bank: MmioBank<MmioRegion, 0x40>,
    rt_bank: MmioBank<MmioRegion, 0x40>,
    op_base: usize,
    db_offset: usize,
    state: SpinLock<XhciState>,
    kbd_input: Option<KernelInputHandle>,
}

impl Driver for XhciController {
    fn name(&self) -> &'static str {
        "xhci-usb"
    }
}

#[inline]
const fn raw_trb_to_dwords(raw: RawTrb) -> [u32; 4] {
    [
        raw.parameter as u32,
        (raw.parameter >> 32) as u32,
        raw.status,
        raw.control,
    ]
}

#[inline]
const fn dwords_to_raw_trb(dw: [u32; 4]) -> RawTrb {
    RawTrb {
        parameter: (dw[0] as u64) | ((dw[1] as u64) << 32),
        status: dw[2],
        control: dw[3],
    }
}

fn write_u64_split<const SIZE: usize, const LO: usize, const HI: usize>(
    bank: &MmioBank<MmioRegion, SIZE>,
    lo: Reg<u32, LO, Rw>,
    hi: Reg<u32, HI, Rw>,
    val: u64,
) -> Result<()> {
    bank.write(lo, val as u32)?;
    bank.write(hi, (val >> 32) as u32)
}

fn wait_for_op_bits(
    op_bank: &MmioBank<MmioRegion, 0x40>,
    use_st: bool,
    mask: u32,
    expected: u32,
    iters: u32,
) -> Result<()> {
    for _ in 0..iters {
        let val = if use_st {
            op_bank.read(OP_USBSTS)?
        } else {
            op_bank.read(OP_USBCMD)?
        };
        if (val & mask) == expected {
            return Ok(());
        }
        cpu_ops::pause();
    }
    Err(KernelError::TimedOut)
}

fn read_portsc(bar0: &MmioRegion, op_base: usize, port_1based: u8) -> Result<u32> {
    if port_1based == 0 {
        return Err(KernelError::InvalidValue);
    }
    let off = op_base
        .checked_add(OP_PORTSC_BASE)
        .and_then(|b| b.checked_add((usize::from(port_1based) - 1) * OP_PORTSC_STRIDE))
        .ok_or(KernelError::InvalidValue)?;
    bar0.read::<u32>(off)
}

fn init_single_xhci(dev: &PciDevice) -> Result<Arc<XhciController>> {
    let quirk_entry = lookup_quirks(dev.vendor_id, dev.device_id);
    let quirks = quirk_entry.map_or(XhciQuirks::NONE, |e| e.quirks);
    let reset_iters = if quirks.contains(XhciQuirks::SLOW_RESET) {
        SLOW_RESET_POLL_ITERS
    } else {
        DEFAULT_RESET_POLL_ITERS
    };

    if quirks.contains(XhciQuirks::REQUIRE_IOMMU_DMA_GUARD) {
        info!(
            "xhci: {:02x}:{:02x}.{} ({:04x}:{:04x}) flagged for M8.6d IOMMU DMA guard",
            dev.bdf.bus, dev.bdf.device, dev.bdf.function, dev.vendor_id, dev.device_id
        );
    }

    let bar0_desc = match dev.bars[0] {
        Some(bar @ PciBar::Memory { size, .. }) if size >= 0x100 => bar,
        _ => return Err(KernelError::InvalidValue),
    };

    pci::enable_bus_master(dev.bdf);
    let bar0 = pci::map_bar_region(bar0_desc)?;

    let cap_sub = bar0.subregion(0, 0x20)?;
    let cap_bank: MmioBank<MmioRegion, 0x20> = MmioBank::new(cap_sub)?;

    let caplength = usize::from(cap_bank.read(CAP_CAPLENGTH)?);
    let hci_version = cap_bank.read(CAP_HCIVERSION)?;
    let hcsparams1 = cap_bank.read(CAP_HCSPARAMS1)?;
    let hccparams1 = cap_bank.read(CAP_HCCPARAMS1)?;
    let db_offset = (cap_bank.read(CAP_DBOFF)? & !0x03) as usize;
    let rts_offset = (cap_bank.read(CAP_RTSOFF)? & !0x1f) as usize;

    if caplength < 0x20 {
        return Err(KernelError::InvalidValue);
    }

    let op_bank: MmioBank<MmioRegion, 0x40> = MmioBank::new(bar0.subregion(caplength, 0x40)?)?;
    let rt_bank: MmioBank<MmioRegion, 0x40> = MmioBank::new(bar0.subregion(rts_offset, 0x40)?)?;

    let max_slots = parse_hcsparams1_max_slots(hcsparams1).max(1);
    let max_ports = parse_hcsparams1_max_ports(hcsparams1).min(MAX_PORTS_LIMIT);
    let context_size = if quirks.contains(XhciQuirks::FORCE_64BYTE_CONTEXT) {
        ContextSize::Bytes64
    } else {
        parse_hccparams1_context_size(hccparams1)
    };

    // Wait for Controller Not Ready (CNR) to clear before touching operational regs.
    wait_for_op_bits(&op_bank, true, XHCI_USBSTS_CNR, 0, reset_iters)?;

    // Halt controller if currently running.
    let cmd = op_bank.read(OP_USBCMD)?;
    if (cmd & XHCI_USBCMD_RS) != 0 {
        op_bank.write(OP_USBCMD, cmd & !XHCI_USBCMD_RS)?;
        wait_for_op_bits(
            &op_bank,
            true,
            XHCI_USBSTS_HCH,
            XHCI_USBSTS_HCH,
            reset_iters,
        )?;
    }

    // Issue Host Controller Reset (HCRST) and wait for both HCRST=0 and CNR=0.
    op_bank.write(OP_USBCMD, XHCI_USBCMD_HCRST)?;
    wait_for_op_bits(&op_bank, false, XHCI_USBCMD_HCRST, 0, reset_iters)?;
    wait_for_op_bits(&op_bank, true, XHCI_USBSTS_CNR, 0, reset_iters)?;

    // Allocate DCBAA, Command Ring, Event Ring, and ERST.
    let dcbaa_bytes = (usize::from(max_slots) + 1) * core::mem::size_of::<u64>();
    let dcbaa_cpu = DmaBuf::new_cpu_owned(DmaBuffer::alloc_zeroed(dcbaa_bytes)?);
    let dcbaa_phys = dcbaa_cpu.phys_addr();
    let dcbaa_dev = dcbaa_cpu.hand_to_device();

    let mut cmd_dma = DmaBuffer::alloc_zeroed(CMD_RING_SLOTS * TRB_BYTES)?;
    let cmd_phys = cmd_dma.phys_addr();
    let cmd_ring =
        ProducerRing::<CMD_RING_SLOTS>::new(cmd_phys).map_err(|_| KernelError::InvalidValue)?;
    // Mirror the pre-installed Link TRB at slot N-1 (Link TRB quirk safe: TC=1).
    let link_idx = CMD_RING_SLOTS - 1;
    if let Some(link) = cmd_ring.slot(link_idx) {
        cmd_dma.write_volatile(link_idx * TRB_BYTES, raw_trb_to_dwords(*link))?;
    }

    let evt_dma = DmaBuffer::alloc_zeroed(EVT_RING_SLOTS * TRB_BYTES)?;
    let evt_phys = evt_dma.phys_addr();
    let evt_ring =
        EventRing::<EVT_RING_SLOTS>::new(evt_phys).map_err(|_| KernelError::InvalidValue)?;

    let mut erst_cpu = DmaBuf::new_cpu_owned(DmaBuffer::alloc_zeroed(16)?);
    let erst_entry = encode_erst_entry(evt_phys, EVT_RING_SLOTS as u16)
        .map_err(|_| KernelError::InvalidValue)?;
    erst_cpu.fill_from(0, &erst_entry)?;
    let erst_phys = erst_cpu.phys_addr();
    let erst_dev = erst_cpu.hand_to_device();

    // Configure MaxSlotsEn, disable device notifications, program DCBAAP and CRCR (RCS=1).
    op_bank.write(OP_CONFIG, u32::from(max_slots))?;
    op_bank.write(OP_DNCTRL, 0)?;
    write_u64_split(&op_bank, OP_DCBAAP_LO, OP_DCBAAP_HI, dcbaa_phys)?;
    write_u64_split(&op_bank, OP_CRCR_LO, OP_CRCR_HI, cmd_phys | 1)?;

    // Program primary interrupter (IR0) ERSTSZ, ERDP, ERSTBA, IMOD, IMAN.
    rt_bank.write(IR0_ERSTSZ, 1)?;
    let erdp_init = evt_ring.erdp_clear_ehb();
    write_u64_split(&rt_bank, IR0_ERDP_LO, IR0_ERDP_HI, erdp_init)?;
    write_u64_split(&rt_bank, IR0_ERSTBA_LO, IR0_ERSTBA_HI, erst_phys)?;
    rt_bank.write(IR0_IMOD, 0x0000_0fa0)?; // ~1 ms default moderation interval.
    rt_bank.write(IR0_IMAN, 0x03)?; // Clear IP (RW1C) + enable IE.

    // Clear latched status flags before starting.
    op_bank.clear_bits(OP_USBSTS, XHCI_USBSTS_EINT | XHCI_USBSTS_PCD)?;

    let irq_mode = pci::configure_msi_or_msix(dev, Some(on_xhci_irq));

    // Release DMA writes before asserting Run/Stop.
    fence(Ordering::Release);
    op_bank.write(OP_USBCMD, XHCI_USBCMD_RS | XHCI_USBCMD_INTE)?;

    // Scan root hub ports for connected USB devices.
    let mut connected_ports = 0u8;
    for port in 1..=max_ports {
        if let Ok(portsc) = read_portsc(&bar0, caplength, port)
            && (portsc & XHCI_PORTSC_CCS) != 0
        {
            connected_ports = connected_ports.saturating_add(1);
            let speed: Option<UsbSpeed> = parse_portsc_speed(portsc);
            let enabled = (portsc & XHCI_PORTSC_PED) != 0;
            info!(
                "xhci: {:02x}:{:02x}.{} port {} connected (speed={:?}, enabled={}, portsc={:#010x})",
                dev.bdf.bus, dev.bdf.device, dev.bdf.function, port, speed, enabled, portsc
            );
        }
    }

    // Register a /dev/input/event* keyboard node for boot-protocol HID injection.
    let kbd_name = format!(
        "moss-xhci-kbd-{:02x}{:02x}.{}",
        dev.bdf.bus, dev.bdf.device, dev.bdf.function
    );
    let kbd_input = match KernelInputHandle::register_usb_keyboard(
        &kbd_name,
        dev.vendor_id,
        dev.device_id,
        1,
    ) {
        Ok(h) => {
            info!("xhci: registered input node /dev/input/{}", h.node_name());
            Some(h)
        }
        Err(e) => {
            warn!("xhci: failed to register input node for {kbd_name}: {e:?}");
            None
        }
    };

    let ctrl = Arc::new(XhciController {
        bdf: dev.bdf,
        vendor_id: dev.vendor_id,
        device_id: dev.device_id,
        hci_version,
        max_slots,
        max_ports,
        connected_ports,
        context_size,
        quirks,
        irq_mode,
        bar0,
        op_bank,
        rt_bank,
        op_base: caplength,
        db_offset,
        state: SpinLock::new(XhciState {
            cmd_ring,
            cmd_dma,
            evt_ring,
            evt_dma,
            _dcbaa: dcbaa_dev,
            _erst: erst_dev,
            kbd_state: libkernel_usb::KeyboardState::new(),
            events_seen: 0,
            port_changes_seen: 0,
        }),
        kbd_input,
    });

    // Ring host doorbell test only when explicitly requested; probe stays side-effect minimal.
    info!(
        "xhci: attached {:02x}:{:02x}.{} ({:04x}:{:04x}) hci={:#06x} slots={} ports={} connected={} ctx={:?} quirks={:#x} irq={:?}",
        ctrl.bdf.bus,
        ctrl.bdf.device,
        ctrl.bdf.function,
        ctrl.vendor_id,
        ctrl.device_id,
        ctrl.hci_version,
        ctrl.max_slots,
        ctrl.max_ports,
        ctrl.connected_ports,
        ctrl.context_size,
        ctrl.quirks.bits(),
        ctrl.irq_mode
    );

    Ok(ctrl)
}

impl XhciController {
    /// Drains any pending TRBs from the controller's Event Ring and advances `ERDP`.
    fn poll_events(&self) -> usize {
        let mut drained = 0usize;
        let mut st = self.state.lock_save_irq();
        loop {
            let idx = st.evt_ring.dequeue_idx();
            fence(Ordering::Acquire);
            if st.sync_evt_slot(idx).is_err() {
                break;
            }
            match st.evt_ring.poll_decoded() {
                Ok(Some((trb, _next_erdp))) => {
                    drained += 1;
                    st.events_seen = st.events_seen.saturating_add(1);
                    match trb {
                        Trb::PortStatusChangeEvent {
                            port_id,
                            completion_code,
                        } => {
                            st.port_changes_seen = st.port_changes_seen.saturating_add(1);
                            let portsc =
                                read_portsc(&self.bar0, self.op_base, port_id).unwrap_or(0);
                            info!(
                                "xhci: {:02x}:{:02x}.{} PSC port={} cc={:?} portsc={:#010x}",
                                self.bdf.bus,
                                self.bdf.device,
                                self.bdf.function,
                                port_id,
                                completion_code,
                                portsc
                            );
                        }
                        Trb::CommandCompletionEvent {
                            cmd_trb_ptr,
                            completion_code,
                            slot_id,
                            ..
                        } => {
                            let _ = st.cmd_ring.complete_up_to(cmd_trb_ptr);
                            info!(
                                "xhci: {:02x}:{:02x}.{} CmdComplete slot={} cc={:?}",
                                self.bdf.bus,
                                self.bdf.device,
                                self.bdf.function,
                                slot_id,
                                completion_code
                            );
                        }
                        _ => {}
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
        if drained > 0 {
            let erdp = st.evt_ring.erdp_clear_ehb();
            let _ = write_u64_split(&self.rt_bank, IR0_ERDP_LO, IR0_ERDP_HI, erdp);
            let _ = self.rt_bank.write(IR0_IMAN, 0x03); // Clear IP (RW1C) + keep IE set.
            let _ = self.op_bank.clear_bits(OP_USBSTS, XHCI_USBSTS_EINT);
        }
        drained
    }

    /// Submits a command TRB onto the Command Ring and rings Doorbell 0 (Host Controller).
    fn submit_command(&self, trb: Trb) -> Result<u64> {
        let mut st = self.state.lock_save_irq();
        let enq_idx = st.cmd_ring.enqueue_idx();
        let trb_phys = st
            .cmd_ring
            .enqueue(trb)
            .map_err(|_| KernelError::TryAgain)?;
        if enq_idx + 1 == CMD_RING_SLOTS - 1 {
            st.flush_cmd_slot(CMD_RING_SLOTS - 1)?;
        }
        st.flush_cmd_slot(enq_idx)?;
        fence(Ordering::Release);
        self.bar0.write::<u32>(self.db_offset, 0)?;
        Ok(trb_phys)
    }

    fn summary(&self) -> XhciControllerSummary {
        XhciControllerSummary {
            bdf: self.bdf,
            vendor_id: self.vendor_id,
            device_id: self.device_id,
            hci_version: self.hci_version,
            max_slots: self.max_slots,
            max_ports: self.max_ports,
            connected_ports: self.connected_ports,
            context_size: self.context_size,
            quirks: self.quirks,
            irq_mode: self.irq_mode,
            input_node: self.kbd_input.as_ref().map(|h| String::from(h.node_name())),
        }
    }
}

/// Probes all enumerated PCI devices for xHCI host controllers (`class 0x0c0330`).
///
/// Gracefully dormant (returns `0`) when no xHCI controller is present. Also logs
/// the `ASM4242` USB4 host router marker (`1b21:2425`) when detected so `M8.6d`
/// DMA-guard policy visibility is preserved without binding it as xHCI.
pub fn probe_pci_xhci() -> usize {
    let devs = pci::devices();
    let mut attached = 0usize;

    for dev in devs.iter() {
        if is_usb4_host_router(dev.vendor_id, dev.device_id) {
            info!(
                "xhci: detected ASM4242 USB4 host router marker {:02x}:{:02x}.{} ({:04x}:{:04x}) — skipping xHCI bind (M8.6d DMA guard)",
                dev.bdf.bus, dev.bdf.device, dev.bdf.function, dev.vendor_id, dev.device_id
            );
            continue;
        }
        if !is_xhci_pci_class(dev.class_code, dev.subclass, dev.prog_if) {
            continue;
        }

        match init_single_xhci(dev) {
            Ok(ctrl) => {
                DM.lock_save_irq().insert_driver(ctrl.clone());
                XHCI_CONTROLLERS.lock_save_irq().push(ctrl);
                attached += 1;
            }
            Err(e) => {
                warn!(
                    "xhci: failed to initialize {:02x}:{:02x}.{} ({:04x}:{:04x}): {e:?}",
                    dev.bdf.bus, dev.bdf.device, dev.bdf.function, dev.vendor_id, dev.device_id
                );
            }
        }
    }

    if attached > 0 {
        info!("xhci: initialized {attached} controller(s)");
    }
    attached
}

/// Returns a snapshot of all currently attached xHCI host controllers.
pub fn attached_controllers() -> Vec<XhciControllerSummary> {
    XHCI_CONTROLLERS
        .lock_save_irq()
        .iter()
        .map(|c| c.summary())
        .collect()
}

/// Drains pending Event Ring TRBs across all attached xHCI controllers.
pub fn poll_all_events() -> usize {
    let ctrls: Vec<Arc<XhciController>> = XHCI_CONTROLLERS.lock_save_irq().clone();
    let mut total = 0usize;
    for ctrl in ctrls {
        total += ctrl.poll_events();
    }
    total
}

/// Submits an `EnableSlot` command TRB to controller `controller_idx` and rings Doorbell 0.
pub fn submit_enable_slot(controller_idx: usize) -> Result<u64> {
    let ctrl = XHCI_CONTROLLERS
        .lock_save_irq()
        .get(controller_idx)
        .cloned()
        .ok_or(KernelError::InvalidValue)?;
    ctrl.submit_command(Trb::EnableSlot { slot_type: 0 })
}

/// Decodes an 8-byte USB HID boot-protocol keyboard report and injects the
/// resulting `EV_KEY` + `EV_SYN` events into controller `controller_idx`'s
/// `/dev/input/event*` node.
///
/// Rollover error reports (`0x01`/`0x02`/`0x03`) preserve held state and return
/// `Ok(0)`. Returns [`KernelError::InvalidValue`] for short reports or unknown
/// controller indices.
pub fn inject_boot_kbd_report(controller_idx: usize, report: &[u8]) -> Result<usize> {
    let ctrl = XHCI_CONTROLLERS
        .lock_save_irq()
        .get(controller_idx)
        .cloned()
        .ok_or(KernelError::InvalidValue)?;

    let mut translated = Vec::new();
    {
        let mut st = ctrl.state.lock_save_irq();
        let (batch, rollover_ignored) = st
            .kbd_state
            .process_report(report)
            .map_err(|_| KernelError::InvalidValue)?;
        if rollover_ignored {
            return Ok(0);
        }
        for &ev in batch.as_slice() {
            if let Some(pair) = key_event_to_linux(ev) {
                translated.push(pair);
            }
        }
    }

    let count = translated.len();
    if let Some(ref handle) = ctrl.kbd_input {
        handle.inject_key_events(&translated);
    }
    Ok(count)
}
