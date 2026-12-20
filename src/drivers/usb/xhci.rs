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
    CompletionCode, ContextSize, EventRing, GamepadState, HID_BOOT_KBD_REPORT_LEN, HidFunctionKind,
    HidInterfaceInfo, KeyboardState, MouseEvent, MouseState, PortMmio, PortResetResult,
    ProducerRing, REL_WHEEL, REL_X, REL_Y, RawTrb, TRB_BYTES, Trb, USB_CONFIG_HEADER_LEN,
    USB_DEVICE_DESC_LEN, UsbSpeed, XHCI_PORTSC_CCS, XHCI_PORTSC_PED, XHCI_USBCMD_HCRST,
    XHCI_USBCMD_INTE, XHCI_USBCMD_RS, XHCI_USBSTS_CNR, XHCI_USBSTS_EINT, XHCI_USBSTS_HCH,
    XHCI_USBSTS_PCD, XhciEnumState, XhciQuirks, build_address_device_input_ctx,
    build_configure_interrupt_in_ctx, device_context_bytes, encode_erst_entry, endpoint_id,
    find_hid_interface, get_config_descriptor_trbs, get_device_descriptor_trbs,
    hid_kbd_interrupt_in_trb, hid_set_boot_protocol_trbs, hid_set_configuration_trbs,
    hid_set_idle_trbs, is_usb4_host_router, is_xhci_pci_class, key_event_to_linux, lookup_quirks,
    mouse_button_to_linux_btn, parse_config_header, parse_device_descriptor,
    parse_hccparams1_context_size, parse_hcsparams1_max_ports, parse_hcsparams1_max_slots,
    parse_portsc_speed, reset_root_port,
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
        usb::hidraw,
    },
    sync::SpinLock,
};

/// Command and Event ring depth in 16-byte TRB slots (`ProducerRing` reserves 1 Link TRB).
const CMD_RING_SLOTS: usize = 64;
const EVT_RING_SLOTS: usize = 64;
/// Transfer ring depth for EP0 control and HID Interrupt IN endpoints.
const XFER_RING_SLOTS: usize = 32;
/// Offset from operational register base to port 1's `PORTSC` register (xHCI §5.4).
const OP_PORTSC_BASE: usize = 0x400;
const OP_PORTSC_STRIDE: usize = 0x10;
/// Minimum polling iterations for halt/reset/command loops (extended when `SLOW_RESET` is active).
const DEFAULT_RESET_POLL_ITERS: u32 = 500_000;
const SLOW_RESET_POLL_ITERS: u32 = 2_000_000;
const PORT_RESET_POLL_ITERS: u32 = 500_000;
const CMD_WAIT_POLL_ITERS: u32 = 500_000;
/// Maximum root-hub ports clamped during enumeration.
const MAX_PORTS_LIMIT: u8 = 127;
/// Maximum USB Configuration descriptor blob length fetched during enumeration.
const MAX_CONFIG_DESC_BYTES: usize = 512;
/// Maximum simultaneously enumerated HID/gamepad slots per controller.
const MAX_ENUMERATED_SLOTS: usize = 16;
/// Maximum Interrupt IN report bytes captured per transfer for `/dev/hidraw0`.
const MAX_HID_REPORT_BYTES: usize = 64;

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

/// DMA-backed transfer ring for one device endpoint (EP0 or HID Interrupt IN).
struct TransferRingDma {
    ring: ProducerRing<XFER_RING_SLOTS>,
    dma: DmaBuffer,
}

impl TransferRingDma {
    fn new() -> Result<Self> {
        let mut dma = DmaBuffer::alloc_zeroed(XFER_RING_SLOTS * TRB_BYTES)?;
        let ring = ProducerRing::<XFER_RING_SLOTS>::new(dma.phys_addr())
            .map_err(|_| KernelError::InvalidValue)?;
        let link_idx = XFER_RING_SLOTS - 1;
        if let Some(link) = ring.slot(link_idx) {
            dma.write_volatile(link_idx * TRB_BYTES, raw_trb_to_dwords(*link))?;
        }
        Ok(Self { ring, dma })
    }

    fn phys_addr(&self) -> u64 {
        self.ring.base_phys()
    }

    fn pcs(&self) -> bool {
        self.ring.pcs()
    }

    fn enqueue_and_flush(&mut self, trb: Trb) -> Result<u64> {
        let enq_idx = self.ring.enqueue_idx();
        let trb_phys = self.ring.enqueue(trb).map_err(|_| KernelError::TryAgain)?;
        if enq_idx + 1 == XFER_RING_SLOTS - 1
            && let Some(link) = self.ring.slot(XFER_RING_SLOTS - 1)
        {
            self.dma
                .write_volatile((XFER_RING_SLOTS - 1) * TRB_BYTES, raw_trb_to_dwords(*link))?;
        }
        if let Some(raw) = self.ring.slot(enq_idx) {
            self.dma
                .write_volatile(enq_idx * TRB_BYTES, raw_trb_to_dwords(*raw))?;
        }
        Ok(trb_phys)
    }
}

/// Holds all DMA allocations referenced by an xHCI slot during enumeration so
/// `disable_slot_cleanup` completes before any physical frame can be freed.
#[derive(Default)]
struct SlotDmaResources {
    dev_ctx: Option<DmaBuf<DmaBuffer, DeviceOwned>>,
    ep0_ring: Option<TransferRingDma>,
    irq_ring: Option<TransferRingDma>,
    report_dma: Option<DmaBuffer>,
    addr_in_ctx: Option<DmaBuf<DmaBuffer, DeviceOwned>>,
    cfg_in_ctx: Option<DmaBuf<DmaBuffer, DeviceOwned>>,
    ep0_bufs: Vec<DmaBuffer>,
}

/// Live enumerated USB HID keyboard, mouse, or gamepad bound to one xHCI slot.
struct HidSlotDevice {
    slot_id: u8,
    ep_dci: u8,
    kind: HidFunctionKind,
    report_len: u16,
    hidraw_minor: Option<usize>,
    enum_state: XhciEnumState,
    kbd_state: KeyboardState,
    mouse_state: MouseState,
    gamepad_state: GamepadState,
    _dev_ctx: DmaBuf<DmaBuffer, DeviceOwned>,
    _ep0_ring: TransferRingDma,
    irq_ring: TransferRingDma,
    report_dma: DmaBuffer,
}

/// Live DMA-backed state for a single xHCI controller.
struct XhciState {
    cmd_ring: ProducerRing<CMD_RING_SLOTS>,
    cmd_dma: DmaBuffer,
    evt_ring: EventRing<EVT_RING_SLOTS>,
    evt_dma: DmaBuffer,
    dcbaa: Option<DmaBuf<DmaBuffer, DeviceOwned>>,
    _erst: DmaBuf<DmaBuffer, DeviceOwned>,
    kbd_state: libkernel_usb::KeyboardState,
    hid_devices: Vec<HidSlotDevice>,
    events_seen: u64,
    port_changes_seen: u64,
}

impl XhciState {
    /// Installs a Device Context physical address into `DCBAA[slot_id]` via
    /// `DeviceOwned -> CpuOwned -> DeviceOwned` typestate transition.
    fn install_dcbaa_slot(&mut self, slot_id: u8, dev_ctx_phys: u64) -> Result<()> {
        if slot_id == 0 {
            return Err(KernelError::InvalidValue);
        }
        let dcbaa_dev = self.dcbaa.take().ok_or(KernelError::InvalidValue)?;
        let mut dcbaa_cpu = dcbaa_dev.reclaim_from_device();
        let off = usize::from(slot_id) * core::mem::size_of::<u64>();
        let res = dcbaa_cpu.fill_from(off, &dev_ctx_phys.to_le_bytes());
        self.dcbaa = Some(dcbaa_cpu.hand_to_device());
        res
    }

    /// Clears `DCBAA[slot_id]` back to `0` on `DisableSlot` error cleanup.
    fn clear_dcbaa_slot(&mut self, slot_id: u8) -> Result<()> {
        self.install_dcbaa_slot(slot_id, 0)
    }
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
    mouse_input: SpinLock<Option<KernelInputHandle>>,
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

fn write_portsc(bar0: &MmioRegion, op_base: usize, port_1based: u8, val: u32) -> Result<()> {
    if port_1based == 0 {
        return Err(KernelError::InvalidValue);
    }
    let off = op_base
        .checked_add(OP_PORTSC_BASE)
        .and_then(|b| b.checked_add((usize::from(port_1based) - 1) * OP_PORTSC_STRIDE))
        .ok_or(KernelError::InvalidValue)?;
    bar0.write::<u32>(off, val)
}

/// [`PortMmio`] adapter backed by a bounds-checked [`MmioRegion`].
struct MmioPortBackend<'a> {
    bar0: &'a MmioRegion,
    op_base: usize,
}

impl PortMmio for MmioPortBackend<'_> {
    fn read_portsc(&mut self, port: u8) -> u32 {
        read_portsc(self.bar0, self.op_base, port).unwrap_or(0)
    }

    fn write_portsc(&mut self, port: u8, val: u32) {
        let _ = write_portsc(self.bar0, self.op_base, port, val);
    }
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
            dcbaa: Some(dcbaa_dev),
            _erst: erst_dev,
            kbd_state: libkernel_usb::KeyboardState::new(),
            hid_devices: Vec::new(),
            events_seen: 0,
            port_changes_seen: 0,
        }),
        kbd_input,
        mouse_input: SpinLock::new(None),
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
    fn ring_doorbell(&self, slot_id: u8, target: u32) -> Result<()> {
        let off = self
            .db_offset
            .checked_add(usize::from(slot_id) * core::mem::size_of::<u32>())
            .ok_or(KernelError::InvalidValue)?;
        fence(Ordering::Release);
        self.bar0.write::<u32>(off, target)
    }

    fn ack_event_ring(&self, erdp: u64) {
        let _ = write_u64_split(&self.rt_bank, IR0_ERDP_LO, IR0_ERDP_HI, erdp);
        let _ = self.rt_bank.write(IR0_IMAN, 0x03); // Clear IP (RW1C) + keep IE set.
        let _ = self.op_bank.clear_bits(OP_USBSTS, XHCI_USBSTS_EINT);
    }

    /// Resets a connected root-hub port using `libkernel_usb::reset_root_port`.
    fn reset_port(&self, port_1based: u8) -> Result<PortResetResult> {
        let mut backend = MmioPortBackend {
            bar0: &self.bar0,
            op_base: self.op_base,
        };
        let iters = if self.quirks.contains(XhciQuirks::SLOW_RESET) {
            SLOW_RESET_POLL_ITERS
        } else {
            PORT_RESET_POLL_ITERS
        };
        reset_root_port(&mut backend, port_1based, iters).map_err(|_| KernelError::TimedOut)
    }

    /// Drains any pending TRBs from the controller's Event Ring, updates `ERDP`,
    /// forwards raw reports to `/dev/hidraw0`, and injects keyboard/mouse events
    /// into `/dev/input/event*`.
    fn poll_events(&self) -> usize {
        let mut drained = 0usize;
        let mut pending_keys: Vec<(u16, i32)> = Vec::new();
        let mut pending_mouse: Vec<(u16, u16, i32)> = Vec::new();
        let mut pending_raw: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut rearm_doorbells: Vec<(u8, u32)> = Vec::new();

        {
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
                            Trb::TransferEvent {
                                trb_ptr,
                                completion_code,
                                endpoint_id: ev_dci,
                                slot_id: ev_slot,
                                ..
                            } => {
                                if let Some(dev) = st
                                    .hid_devices
                                    .iter_mut()
                                    .find(|d| d.slot_id == ev_slot && d.ep_dci == ev_dci)
                                {
                                    let _ = dev.irq_ring.ring.complete_up_to(trb_ptr);
                                    let rlen =
                                        usize::from(dev.report_len).min(MAX_HID_REPORT_BYTES);
                                    let mut report = alloc::vec![0u8; rlen];
                                    let mut read_ok = true;
                                    for (i, b) in report.iter_mut().enumerate() {
                                        match dev.report_dma.read_volatile::<u8>(i) {
                                            Ok(v) => *b = v,
                                            Err(_) => {
                                                read_ok = false;
                                                break;
                                            }
                                        }
                                    }
                                    if read_ok
                                        && matches!(
                                            completion_code,
                                            CompletionCode::Success | CompletionCode::ShortPacket
                                        )
                                    {
                                        if let Some(minor) = dev.hidraw_minor {
                                            pending_raw.push((minor, report.clone()));
                                        }
                                        match dev.kind {
                                            HidFunctionKind::Keyboard => {
                                                if let Ok(outcome) =
                                                    dev.enum_state.on_transfer_event(
                                                        ev_slot,
                                                        ev_dci,
                                                        completion_code,
                                                        &report,
                                                        &mut dev.kbd_state,
                                                    )
                                                {
                                                    pending_keys
                                                        .extend_from_slice(outcome.as_slice());
                                                }
                                            }
                                            HidFunctionKind::Mouse => {
                                                if let Ok(batch) =
                                                    dev.mouse_state.process_report(&report)
                                                {
                                                    for &ev in batch.as_slice() {
                                                        match ev {
                                                            MouseEvent::ButtonPress(b) => {
                                                                if let Some(code) =
                                                                    mouse_button_to_linux_btn(b)
                                                                {
                                                                    pending_mouse
                                                                        .push((0x01, code, 1));
                                                                }
                                                            }
                                                            MouseEvent::ButtonRelease(b) => {
                                                                if let Some(code) =
                                                                    mouse_button_to_linux_btn(b)
                                                                {
                                                                    pending_mouse
                                                                        .push((0x01, code, 0));
                                                                }
                                                            }
                                                            MouseEvent::Motion {
                                                                dx,
                                                                dy,
                                                                wheel,
                                                            } => {
                                                                if dx != 0 {
                                                                    pending_mouse.push((
                                                                        0x02,
                                                                        REL_X,
                                                                        i32::from(dx),
                                                                    ));
                                                                }
                                                                if dy != 0 {
                                                                    pending_mouse.push((
                                                                        0x02,
                                                                        REL_Y,
                                                                        i32::from(dy),
                                                                    ));
                                                                }
                                                                if wheel != 0 {
                                                                    pending_mouse.push((
                                                                        0x02,
                                                                        REL_WHEEL,
                                                                        i32::from(wheel),
                                                                    ));
                                                                }
                                                            }
                                                            MouseEvent::None => {}
                                                        }
                                                    }
                                                }
                                            }
                                            HidFunctionKind::Gamepad => {
                                                let _ = dev.gamepad_state.process_report(&report);
                                            }
                                        }
                                        let next_trb = hid_kbd_interrupt_in_trb(
                                            dev.report_dma.phys_addr(),
                                            dev.report_len,
                                            0,
                                        );
                                        if dev.irq_ring.enqueue_and_flush(next_trb).is_ok() {
                                            rearm_doorbells.push((ev_slot, u32::from(ev_dci)));
                                        }
                                    }
                                }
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
                self.ack_event_ring(erdp);
            }
        }

        for (slot_id, target) in rearm_doorbells {
            let _ = self.ring_doorbell(slot_id, target);
        }
        for (minor, raw) in pending_raw {
            hidraw::push_raw_report_for(minor, &raw);
        }
        if !pending_keys.is_empty()
            && let Some(ref handle) = self.kbd_input
        {
            handle.inject_key_events(&pending_keys);
        }
        if !pending_mouse.is_empty()
            && let Some(ref handle) = *self.mouse_input.lock_save_irq()
        {
            handle.inject_input_events(&pending_mouse);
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
        drop(st);
        self.ring_doorbell(0, 0)?;
        Ok(trb_phys)
    }

    /// Waits for a `CommandCompletionEvent` matching `expected_cmd_ptr`.
    fn wait_command_completion(&self, expected_cmd_ptr: u64) -> Result<(u8, CompletionCode)> {
        for _ in 0..CMD_WAIT_POLL_ITERS {
            let mut matched = None;
            let mut drained = false;
            {
                let mut st = self.state.lock_save_irq();
                let idx = st.evt_ring.dequeue_idx();
                fence(Ordering::Acquire);
                if st.sync_evt_slot(idx).is_ok()
                    && let Ok(Some((trb, _))) = st.evt_ring.poll_decoded()
                {
                    drained = true;
                    st.events_seen = st.events_seen.saturating_add(1);
                    match trb {
                        Trb::CommandCompletionEvent {
                            cmd_trb_ptr,
                            completion_code,
                            slot_id,
                            ..
                        } => {
                            let _ = st.cmd_ring.complete_up_to(cmd_trb_ptr);
                            if cmd_trb_ptr == expected_cmd_ptr {
                                matched = Some((slot_id, completion_code));
                            }
                        }
                        Trb::PortStatusChangeEvent {
                            port_id,
                            completion_code,
                        } => {
                            st.port_changes_seen = st.port_changes_seen.saturating_add(1);
                            info!(
                                "xhci: {:02x}:{:02x}.{} PSC (during cmd wait) port={} cc={:?}",
                                self.bdf.bus,
                                self.bdf.device,
                                self.bdf.function,
                                port_id,
                                completion_code
                            );
                        }
                        _ => {}
                    }
                }
                if drained {
                    let erdp = st.evt_ring.erdp_clear_ehb();
                    self.ack_event_ring(erdp);
                }
            }
            if let Some(res) = matched {
                return Ok(res);
            }
            if !drained {
                cpu_ops::pause();
            }
        }
        Err(KernelError::TimedOut)
    }

    /// Waits for a `TransferEvent` matching `(expected_slot, expected_ep_dci)`.
    fn wait_transfer_event(
        &self,
        expected_slot: u8,
        expected_ep_dci: u8,
    ) -> Result<(u64, CompletionCode)> {
        for _ in 0..CMD_WAIT_POLL_ITERS {
            let mut matched = None;
            let mut drained = false;
            {
                let mut st = self.state.lock_save_irq();
                let idx = st.evt_ring.dequeue_idx();
                fence(Ordering::Acquire);
                if st.sync_evt_slot(idx).is_ok()
                    && let Ok(Some((trb, _))) = st.evt_ring.poll_decoded()
                {
                    drained = true;
                    st.events_seen = st.events_seen.saturating_add(1);
                    match trb {
                        Trb::TransferEvent {
                            trb_ptr,
                            completion_code,
                            endpoint_id: ev_dci,
                            slot_id: ev_slot,
                            ..
                        } if ev_slot == expected_slot && ev_dci == expected_ep_dci => {
                            matched = Some((trb_ptr, completion_code));
                        }
                        Trb::CommandCompletionEvent { cmd_trb_ptr, .. } => {
                            let _ = st.cmd_ring.complete_up_to(cmd_trb_ptr);
                        }
                        Trb::PortStatusChangeEvent {
                            port_id,
                            completion_code,
                        } => {
                            st.port_changes_seen = st.port_changes_seen.saturating_add(1);
                            info!(
                                "xhci: {:02x}:{:02x}.{} PSC (during xfer wait) port={} cc={:?}",
                                self.bdf.bus,
                                self.bdf.device,
                                self.bdf.function,
                                port_id,
                                completion_code
                            );
                        }
                        _ => {}
                    }
                }
                if drained {
                    let erdp = st.evt_ring.erdp_clear_ehb();
                    self.ack_event_ring(erdp);
                }
            }
            if let Some(res) = matched {
                return Ok(res);
            }
            if !drained {
                cpu_ops::pause();
            }
        }
        Err(KernelError::TimedOut)
    }

    /// Best-effort slot teardown on enumeration failure: clears `DCBAA[slot_id]`
    /// and submits `DisableSlot` so no dangling Device Context pointer remains.
    fn disable_slot_cleanup(&self, slot_id: u8) {
        if let Ok(ds_ptr) = self.submit_command(Trb::DisableSlot { slot_id }) {
            let _ = self.wait_command_completion(ds_ptr);
        }
        let _ = self.state.lock_save_irq().clear_dcbaa_slot(slot_id);
        warn!(
            "xhci: {:02x}:{:02x}.{} disabled slot {} during enumeration error cleanup",
            self.bdf.bus, self.bdf.device, self.bdf.function, slot_id
        );
    }

    /// Issues `GET_DESCRIPTOR(Device)` and `GET_DESCRIPTOR(Configuration)` over EP0
    /// to discover the device's VID/PID and HID keyboard, mouse, or gamepad endpoint geometry.
    fn fetch_hid_device_info(
        &self,
        slot_id: u8,
        ep0_ring: &mut TransferRingDma,
        ep0_bufs: &mut Vec<DmaBuffer>,
    ) -> Result<(u16, u16, HidInterfaceInfo)> {
        let dev_dma = DmaBuffer::alloc_zeroed(USB_DEVICE_DESC_LEN)?;
        let dev_phys = dev_dma.phys_addr();
        ep0_bufs.push(dev_dma);
        for trb in get_device_descriptor_trbs(dev_phys, USB_DEVICE_DESC_LEN as u16, 0) {
            ep0_ring.enqueue_and_flush(trb)?;
        }
        self.ring_doorbell(slot_id, 1)?;
        let (trb_ptr, cc) = self.wait_transfer_event(slot_id, 1)?;
        let _ = ep0_ring.ring.complete_up_to(trb_ptr);
        if !matches!(cc, CompletionCode::Success | CompletionCode::ShortPacket) {
            return Err(KernelError::InvalidValue);
        }
        let dev_dma_ref = ep0_bufs.last().ok_or(KernelError::InvalidValue)?;
        let mut dev_bytes = [0u8; USB_DEVICE_DESC_LEN];
        for (i, slot) in dev_bytes.iter_mut().enumerate() {
            *slot = dev_dma_ref.read_volatile::<u8>(i)?;
        }
        let dev_desc =
            parse_device_descriptor(&dev_bytes).map_err(|_| KernelError::InvalidValue)?;
        info!(
            "xhci: {:02x}:{:02x}.{} slot {} USB {:04x}:{:04x} bcdUSB={:#06x} mps0={}",
            self.bdf.bus,
            self.bdf.device,
            self.bdf.function,
            slot_id,
            dev_desc.vendor_id,
            dev_desc.product_id,
            dev_desc.bcd_usb,
            dev_desc.max_packet_size0
        );

        let cfg_hdr_dma = DmaBuffer::alloc_zeroed(USB_CONFIG_HEADER_LEN)?;
        let cfg_hdr_phys = cfg_hdr_dma.phys_addr();
        ep0_bufs.push(cfg_hdr_dma);
        for trb in get_config_descriptor_trbs(cfg_hdr_phys, USB_CONFIG_HEADER_LEN as u16, 0) {
            ep0_ring.enqueue_and_flush(trb)?;
        }
        self.ring_doorbell(slot_id, 1)?;
        let (trb_ptr, cc) = self.wait_transfer_event(slot_id, 1)?;
        let _ = ep0_ring.ring.complete_up_to(trb_ptr);
        if !matches!(cc, CompletionCode::Success | CompletionCode::ShortPacket) {
            return Err(KernelError::InvalidValue);
        }
        let hdr_dma_ref = ep0_bufs.last().ok_or(KernelError::InvalidValue)?;
        let mut hdr_bytes = [0u8; USB_CONFIG_HEADER_LEN];
        for (i, slot) in hdr_bytes.iter_mut().enumerate() {
            *slot = hdr_dma_ref.read_volatile::<u8>(i)?;
        }
        let cfg_hdr = parse_config_header(&hdr_bytes).map_err(|_| KernelError::InvalidValue)?;
        let fetch_len = usize::from(cfg_hdr.total_length).min(MAX_CONFIG_DESC_BYTES);

        let cfg_dma = DmaBuffer::alloc_zeroed(fetch_len)?;
        let cfg_phys = cfg_dma.phys_addr();
        ep0_bufs.push(cfg_dma);
        for trb in get_config_descriptor_trbs(cfg_phys, fetch_len as u16, 0) {
            ep0_ring.enqueue_and_flush(trb)?;
        }
        self.ring_doorbell(slot_id, 1)?;
        let (trb_ptr, cc) = self.wait_transfer_event(slot_id, 1)?;
        let _ = ep0_ring.ring.complete_up_to(trb_ptr);
        if !matches!(cc, CompletionCode::Success | CompletionCode::ShortPacket) {
            return Err(KernelError::InvalidValue);
        }
        let cfg_dma_ref = ep0_bufs.last().ok_or(KernelError::InvalidValue)?;
        let mut cfg_bytes = alloc::vec![0u8; fetch_len];
        for (i, slot) in cfg_bytes.iter_mut().enumerate() {
            *slot = cfg_dma_ref.read_volatile::<u8>(i)?;
        }
        let info = find_hid_interface(&cfg_bytes)
            .ok_or(KernelError::Fs(libkernel::error::FsError::NoDevice))?;
        Ok((dev_desc.vendor_id, dev_desc.product_id, info))
    }

    /// Runs full port reset -> `EnableSlot` -> `AddressDevice` -> `GET_DESCRIPTOR`
    /// -> `ConfigureEndpoint` -> `SET_CONFIGURATION`/`SET_IDLE`/`SET_PROTOCOL(boot)`
    /// -> initial HID Interrupt IN priming for a boot-protocol keyboard on `port_1based`.
    ///
    /// On any failure after `EnableSlot` succeeds, issues `DisableSlot` and clears
    /// `DCBAA[slot_id]` before returning `Err`.
    fn enumerate_boot_keyboard(&self, port_1based: u8) -> Result<u8> {
        let reset = self.reset_port(port_1based)?;
        let mut enum_state = XhciEnumState::Disconnected;
        enum_state
            .on_port_reset(reset.speed)
            .map_err(|_| KernelError::InvalidValue)?;
        enum_state
            .begin_enable_slot()
            .map_err(|_| KernelError::InvalidValue)?;

        // 1. Enable Slot.
        let es_ptr = self.submit_command(Trb::EnableSlot { slot_type: 0 })?;
        let (slot_id, es_cc) = self.wait_command_completion(es_ptr)?;
        enum_state
            .on_command_completion(slot_id, es_cc)
            .map_err(|_| KernelError::InvalidValue)?;

        // Hold every DMA buffer referenced by hardware outside the fallible inner
        // function so `disable_slot_cleanup` always completes before any frame is freed.
        let mut res = SlotDmaResources::default();
        match self.enumerate_slot_boot_keyboard(slot_id, reset, enum_state, &mut res) {
            Ok(()) => Ok(slot_id),
            Err(e) => {
                self.disable_slot_cleanup(slot_id);
                drop(res);
                Err(e)
            }
        }
    }

    fn enumerate_slot_boot_keyboard(
        &self,
        slot_id: u8,
        reset: PortResetResult,
        mut enum_state: XhciEnumState,
        res: &mut SlotDmaResources,
    ) -> Result<()> {
        // 2. Allocate Device Context, install in DCBAA[slot_id], and build Address Device ctx.
        let cs = self.context_size as usize;
        let dev_ctx_cpu = DmaBuf::new_cpu_owned(DmaBuffer::alloc_zeroed(device_context_bytes(
            self.context_size,
        ))?);
        let dev_ctx_phys = dev_ctx_cpu.phys_addr();
        res.dev_ctx = Some(dev_ctx_cpu.hand_to_device());
        self.state
            .lock_save_irq()
            .install_dcbaa_slot(slot_id, dev_ctx_phys)?;

        let ep0_ring = TransferRingDma::new()?;
        let ep0_phys = ep0_ring.phys_addr();
        let ep0_pcs = ep0_ring.pcs();
        res.ep0_ring = Some(ep0_ring);

        let addr_ctx = build_address_device_input_ctx(
            self.context_size,
            reset.speed,
            reset.port_id,
            ep0_phys,
            ep0_pcs,
        )
        .map_err(|_| KernelError::InvalidValue)?;
        let mut addr_in_cpu =
            DmaBuf::new_cpu_owned(DmaBuffer::alloc_zeroed(addr_ctx.as_bytes().len())?);
        addr_in_cpu.fill_from(0, addr_ctx.as_bytes())?;
        let addr_in_phys = addr_in_cpu.phys_addr();
        res.addr_in_ctx = Some(addr_in_cpu.hand_to_device());

        enum_state
            .begin_address_device()
            .map_err(|_| KernelError::InvalidValue)?;
        let ad_ptr = self.submit_command(Trb::AddressDevice {
            input_ctx_ptr: addr_in_phys,
            slot_id,
            bsr: false,
        })?;
        let (ad_slot, ad_cc) = self.wait_command_completion(ad_ptr)?;
        enum_state
            .on_command_completion(ad_slot, ad_cc)
            .map_err(|_| KernelError::InvalidValue)?;

        // 3. Query Device and Configuration descriptors to discover HID/gamepad geometry.
        let ep0_mut = res.ep0_ring.as_mut().ok_or(KernelError::InvalidValue)?;
        let (dev_vid, dev_pid, kbd_info) =
            self.fetch_hid_device_info(slot_id, ep0_mut, &mut res.ep0_bufs)?;

        // 4. Configure discovered HID Interrupt IN endpoint.
        let ep_dci = endpoint_id(kbd_info.ep_num, true).map_err(|_| KernelError::InvalidValue)?;
        let irq_ring = TransferRingDma::new()?;
        let irq_phys = irq_ring.phys_addr();
        let irq_pcs = irq_ring.pcs();
        res.irq_ring = Some(irq_ring);

        let cfg_ctx = build_configure_interrupt_in_ctx(
            self.context_size,
            reset.speed,
            reset.port_id,
            kbd_info.ep_num,
            kbd_info.max_packet_size,
            kbd_info.interval,
            irq_phys,
            irq_pcs,
            kbd_info.config_value,
            kbd_info.interface_num,
        )
        .map_err(|_| KernelError::InvalidValue)?;
        let mut cfg_in_cpu = DmaBuf::new_cpu_owned(DmaBuffer::alloc_zeroed(33 * cs)?);
        cfg_in_cpu.fill_from(0, &cfg_ctx.icc[..cs])?;
        cfg_in_cpu.fill_from(cs, &cfg_ctx.slot[..cs])?;
        cfg_in_cpu.fill_from(cfg_ctx.ep_offset, &cfg_ctx.ep[..cs])?;
        let cfg_in_phys = cfg_in_cpu.phys_addr();
        res.cfg_in_ctx = Some(cfg_in_cpu.hand_to_device());

        enum_state
            .begin_configure_endpoint(ep_dci)
            .map_err(|_| KernelError::InvalidValue)?;
        let ce_ptr = self.submit_command(Trb::ConfigureEndpoint {
            input_ctx_ptr: cfg_in_phys,
            slot_id,
            deconfigure: false,
        })?;
        let (ce_slot, ce_cc) = self.wait_command_completion(ce_ptr)?;
        enum_state
            .on_command_completion(ce_slot, ce_cc)
            .map_err(|_| KernelError::InvalidValue)?;

        // 5. Send SET_CONFIGURATION, and for boot HID keyboard/mouse send SET_IDLE + SET_PROTOCOL(boot=0).
        let ep0_mut = res.ep0_ring.as_mut().ok_or(KernelError::InvalidValue)?;
        let setup_pairs: Vec<[Trb; 2]> = match kbd_info.kind {
            HidFunctionKind::Keyboard | HidFunctionKind::Mouse => alloc::vec![
                hid_set_configuration_trbs(kbd_info.config_value, 0),
                hid_set_idle_trbs(kbd_info.interface_num, 0, 0),
                hid_set_boot_protocol_trbs(kbd_info.interface_num, 0),
            ],
            HidFunctionKind::Gamepad => {
                alloc::vec![hid_set_configuration_trbs(kbd_info.config_value, 0)]
            }
        };
        for pair in setup_pairs {
            for trb in pair {
                ep0_mut.enqueue_and_flush(trb)?;
            }
            self.ring_doorbell(slot_id, 1)?;
            let (trb_ptr, cc) = self.wait_transfer_event(slot_id, 1)?;
            let _ = ep0_mut.ring.complete_up_to(trb_ptr);
            if !matches!(cc, CompletionCode::Success | CompletionCode::ShortPacket) {
                return Err(KernelError::InvalidValue);
            }
        }

        if kbd_info.kind == HidFunctionKind::Mouse {
            let mut m = self.mouse_input.lock_save_irq();
            if m.is_none() {
                let mouse_name = format!(
                    "moss-xhci-mouse-{:02x}{:02x}.{}",
                    self.bdf.bus, self.bdf.device, self.bdf.function
                );
                if let Ok(h) =
                    KernelInputHandle::register_usb_mouse(&mouse_name, dev_vid, dev_pid, 1)
                {
                    info!("xhci: registered mouse node /dev/input/{}", h.node_name());
                    *m = Some(h);
                }
            }
        }

        let mut init_kbd = KeyboardState::new();
        enum_state
            .on_transfer_event(slot_id, 1, CompletionCode::Success, &[], &mut init_kbd)
            .map_err(|_| KernelError::InvalidValue)?;

        // 6. Prime initial Interrupt IN Normal TRB and transfer DMA ownership to `hid_devices`.
        let report_len = match kbd_info.kind {
            HidFunctionKind::Keyboard => HID_BOOT_KBD_REPORT_LEN,
            HidFunctionKind::Mouse | HidFunctionKind::Gamepad => kbd_info
                .max_packet_size
                .clamp(1, MAX_HID_REPORT_BYTES as u16),
        };
        let report_dma = DmaBuffer::alloc_zeroed(usize::from(report_len))?;
        let report_phys = report_dma.phys_addr();
        res.report_dma = Some(report_dma);
        let in_trb = hid_kbd_interrupt_in_trb(report_phys, report_len, 0);
        res.irq_ring
            .as_mut()
            .ok_or(KernelError::InvalidValue)?
            .enqueue_and_flush(in_trb)?;

        if self.state.lock_save_irq().hid_devices.len() >= MAX_ENUMERATED_SLOTS {
            return Err(KernelError::NoMemory);
        }
        let hidraw_minor = hidraw::register_hidraw_device(dev_vid, dev_pid);

        // Hold `self.state` across capacity check, DMA ownership take, and push so
        // concurrent enumerations can never drop `dev_ctx`/rings before `DisableSlot`.
        {
            let mut st = self.state.lock_save_irq();
            if st.hid_devices.len() >= MAX_ENUMERATED_SLOTS {
                return Err(KernelError::NoMemory);
            }
            let (Some(dev_ctx_dev), Some(ep0_ring), Some(irq_ring), Some(report_dma)) = (
                res.dev_ctx.take(),
                res.ep0_ring.take(),
                res.irq_ring.take(),
                res.report_dma.take(),
            ) else {
                return Err(KernelError::InvalidValue);
            };
            st.hid_devices.push(HidSlotDevice {
                slot_id,
                ep_dci,
                kind: kbd_info.kind,
                report_len,
                hidraw_minor,
                enum_state,
                kbd_state: KeyboardState::new(),
                mouse_state: MouseState::new(),
                gamepad_state: GamepadState::new(),
                _dev_ctx: dev_ctx_dev,
                _ep0_ring: ep0_ring,
                irq_ring,
                report_dma,
            });
        }
        self.ring_doorbell(slot_id, u32::from(ep_dci))?;
        info!(
            "xhci: {:02x}:{:02x}.{} enumerated {:?} slot={} vid={:04x} pid={:04x} hidraw={:?} cfg={} iface={} ep_dci={} mps={} interval={} port={} speed={:?}",
            self.bdf.bus,
            self.bdf.device,
            self.bdf.function,
            kbd_info.kind,
            slot_id,
            dev_vid,
            dev_pid,
            hidraw_minor,
            kbd_info.config_value,
            kbd_info.interface_num,
            ep_dci,
            kbd_info.max_packet_size,
            kbd_info.interval,
            reset.port_id,
            reset.speed
        );
        Ok(())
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
        hidraw::ensure_hidraw0();
        let enumerated = enumerate_connected_ports(0);
        info!(
            "xhci: initialized {attached} controller(s) (boot enumerated {enumerated} HID device(s) on controller 0)"
        );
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

/// Resets root-hub port `port_1based` on controller `controller_idx`.
pub fn reset_port(controller_idx: usize, port_1based: u8) -> Result<PortResetResult> {
    let ctrl = XHCI_CONTROLLERS
        .lock_save_irq()
        .get(controller_idx)
        .cloned()
        .ok_or(KernelError::InvalidValue)?;
    ctrl.reset_port(port_1based)
}

/// Scans all connected root-hub ports (`1..=max_ports`) on controller
/// `controller_idx` and enumerates supported HID keyboards, mice, and gamepads
/// across multiple xHCI slots (capped at `MAX_ENUMERATED_SLOTS`).
pub fn enumerate_connected_ports(controller_idx: usize) -> usize {
    let Some(ctrl) = XHCI_CONTROLLERS
        .lock_save_irq()
        .get(controller_idx)
        .cloned()
    else {
        return 0;
    };
    let mut enumerated = 0usize;
    for port in 1..=ctrl.max_ports {
        if ctrl.state.lock_save_irq().hid_devices.len() >= MAX_ENUMERATED_SLOTS {
            break;
        }
        let connected = read_portsc(&ctrl.bar0, ctrl.op_base, port)
            .map(|v| (v & XHCI_PORTSC_CCS) != 0)
            .unwrap_or(false);
        if !connected {
            continue;
        }
        if ctrl.enumerate_boot_keyboard(port).is_ok() {
            enumerated += 1;
        }
    }
    enumerated
}

/// Enumerates a USB HID boot-protocol keyboard attached to `port_1based` on
/// controller `controller_idx` and primes Interrupt IN polling into `/dev/input/event*`.
pub fn enumerate_boot_keyboard(controller_idx: usize, port_1based: u8) -> Result<u8> {
    let ctrl = XHCI_CONTROLLERS
        .lock_save_irq()
        .get(controller_idx)
        .cloned()
        .ok_or(KernelError::InvalidValue)?;
    ctrl.enumerate_boot_keyboard(port_1based)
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
