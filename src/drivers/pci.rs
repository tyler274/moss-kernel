//! x86_64 PCIe root complex enumeration, ACPI `MCFG` ECAM + Port-I/O fallback,
//! recursive multi-level switch fabric traversal, 32/64-bit BAR decoding &
//! assignment, PAT `WC`/`UC` MMIO mapping, and MSI/MSI-X interrupt wiring.

pub mod switch;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use libkernel::{
    error::{KernelError, Result},
    memory::{
        address::{PA, VA},
        address_space::{KernAddressSpace, VirtualMemory},
        region::PhysMemoryRegion,
    },
    pci::{EcamSegment, PciBar, PciBdf, decode_memory_bar, encode_x86_msi_message},
};
use log::{debug, info, warn};

use crate::{
    arch::x86_64::{X86_64, acpi, apic, boot::pvh, cpu_ops},
    drivers::mmio::{MmioRegion, map_mmio_region},
    sync::SpinLock,
};

const PCI_COMMAND_OFFSET: u16 = 0x04;
const PCI_STATUS_OFFSET: u16 = 0x06;
const PCI_CMD_IO_SPACE: u16 = 1 << 0;
const PCI_CMD_MEMORY_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;
const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;
const PCI_STATUS_CAP_LIST: u16 = 1 << 4;

const PCI_CAP_ID_MSI: u8 = 0x05;
const PCI_CAP_ID_MSIX: u8 = 0x11;

struct MappedEcam {
    segment: EcamSegment,
    window: MmioRegion,
}

static ECAM_WINDOWS: SpinLock<Vec<MappedEcam>> = SpinLock::new(Vec::new());
static PCI_DEVICES: SpinLock<Vec<PciDevice>> = SpinLock::new(Vec::new());
static PCI_PROBED: AtomicBool = AtomicBool::new(false);

/// Simple bump allocator for unassigned 32-bit PCI MMIO windows when QEMU PVH /
/// coreboot-free direct-kernel boot leaves bridges or BARs unconfigured.
static NEXT_MMIO32_PHYS: SpinLock<u64> = SpinLock::new(0xD000_0000);
/// Next unassigned PCI bus number when auto-assigning unconfigured bridges.
/// `None` once bus `255` has been handed out.
static NEXT_FREE_BUS: SpinLock<Option<u8>> = SpinLock::new(Some(1));

/// Decoded PCIe endpoint / bridge descriptor.
#[derive(Clone, Debug)]
pub struct PciDevice {
    pub bdf: PciBdf,
    pub vendor_id: u16,
    pub device_id: u16,
    pub subsystem_vendor_id: u16,
    pub subsystem_device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub header_type: u8,
    pub irq_line: u8,
    pub parent_bus: Option<u8>,
    pub depth: u8,
    pub bars: [Option<PciBar>; 6],
    pub msi_cap_offset: Option<u8>,
    pub msix_cap_offset: Option<u8>,
    pub pcie_cap_offset: Option<u8>,
    pub pcie_port_type: Option<switch::PciePortType>,
    pub link_caps: Option<switch::PcieLinkCaps>,
    pub aer_cap_offset: Option<u16>,
    pub aer_summary: Option<switch::AerSummary>,
    pub aspm_mode: Option<switch::AspmMode>,
    pub switch_role: Option<switch::SwitchPortRole>,
    pub bridge_header: Option<switch::Type1BridgeHeader>,
}

/// Active MSI or MSI-X interrupt binding for a PCIe device.
#[derive(Clone, Copy, Debug)]
pub enum PciInterruptMode {
    MsiX { vector: u8, table_entries: u16 },
    Msi { vector: u8 },
    IntX { gsi: u8 },
    Polled,
}

/// Selects safe 32-bit MMIO bump range below `0xFEC0_0000` (IOAPIC) avoiding
/// Firecracker virtio-mmio (`0xC000_0000`) and all PVH RAM regions.
fn init_mmio32_allocator() {
    let mut base = 0xD000_0000_u64;
    for entry in pvh::memmap_entries() {
        if entry.entry_type == pvh::HVM_MEMMAP_TYPE_RAM {
            let end = entry.addr.saturating_add(entry.size);
            if end > base && end < 0xF000_0000 {
                base = (end + 0x10_0000 - 1) & !0xF_FFFF;
            }
        }
    }
    *NEXT_MMIO32_PHYS.lock_save_irq() = base;
}

fn alloc_mmio32_window(size: u64) -> Option<u64> {
    let align = size.max(0x10_0000);
    let mut next = NEXT_MMIO32_PHYS.lock_save_irq();
    let aligned = (*next + align - 1) & !(align - 1);
    let end = aligned.checked_add(size)?;
    if end > 0xFE00_0000 {
        return None;
    }
    *next = end;
    Some(aligned)
}

/// Reads a 32-bit aligned configuration dword via ACPI `MCFG` ECAM if mapped,
/// or legacy `0xCF8`/`0xCFC` Port I/O for segment 0 offsets `< 256`.
pub fn config_read32(bdf: PciBdf, offset: u16) -> u32 {
    if (offset & 0x3) != 0 || offset >= 4096 {
        return u32::MAX;
    }

    {
        let windows = ECAM_WINDOWS.lock_save_irq();
        for w in windows.iter() {
            if let Some(pa) = w.segment.config_phys_addr(bdf, offset) {
                let delta = (pa - w.segment.base_phys) as usize;
                return w.window.read::<u32>(delta).unwrap_or(u32::MAX);
            }
        }
    }

    if bdf.segment == 0 && offset < 256 {
        let addr = 0x8000_0000_u32
            | ((bdf.bus as u32) << 16)
            | ((bdf.device as u32) << 11)
            | ((bdf.function as u32) << 8)
            | ((offset as u32) & 0xFC);
        unsafe {
            cpu_ops::outl(0xCF8, addr);
            cpu_ops::inl(0xCFC)
        }
    } else {
        u32::MAX
    }
}

/// Writes a 32-bit aligned configuration dword via ECAM or Port I/O fallback.
pub fn config_write32(bdf: PciBdf, offset: u16, val: u32) {
    if (offset & 0x3) != 0 || offset >= 4096 {
        return;
    }

    {
        let windows = ECAM_WINDOWS.lock_save_irq();
        for w in windows.iter() {
            if let Some(pa) = w.segment.config_phys_addr(bdf, offset) {
                let delta = (pa - w.segment.base_phys) as usize;
                let _ = w.window.write::<u32>(delta, val);
                return;
            }
        }
    }

    if bdf.segment == 0 && offset < 256 {
        let addr = 0x8000_0000_u32
            | ((bdf.bus as u32) << 16)
            | ((bdf.device as u32) << 11)
            | ((bdf.function as u32) << 8)
            | ((offset as u32) & 0xFC);
        unsafe {
            cpu_ops::outl(0xCF8, addr);
            cpu_ops::outl(0xCFC, val);
        }
    }
}

pub fn config_read16(bdf: PciBdf, offset: u16) -> u16 {
    let dword = config_read32(bdf, offset & !0x3);
    let shift = ((offset & 0x2) * 8) as u32;
    ((dword >> shift) & 0xFFFF) as u16
}

pub fn config_read8(bdf: PciBdf, offset: u16) -> u8 {
    let dword = config_read32(bdf, offset & !0x3);
    let shift = ((offset & 0x3) * 8) as u32;
    ((dword >> shift) & 0xFF) as u8
}

pub fn config_write16(bdf: PciBdf, offset: u16, val: u16) {
    let aligned = offset & !0x3;
    let shift = ((offset & 0x2) * 8) as u32;
    let mut dword = config_read32(bdf, aligned);
    dword &= !(0xFFFF_u32 << shift);
    dword |= (val as u32) << shift;
    config_write32(bdf, aligned, dword);
}

fn map_ecam_segments() {
    let segments = acpi::tables().ecam_segments();
    let mut mapped = ECAM_WINDOWS.lock_save_irq();
    if !mapped.is_empty() {
        return;
    }

    for &seg in segments {
        let bus_span = (seg.end_bus as usize - seg.start_bus as usize) + 1;
        // Map up to first 16 buses per segment (16 MiB) or full range if smaller
        // to keep early MMIO page-table usage compact while covering all root ports.
        let map_buses = bus_span.min(16);
        let map_bytes = map_buses * 256 * 4096;
        match map_mmio_region(PA::from_value(seg.base_phys as usize), map_bytes) {
            Ok(window) => {
                let clamped = EcamSegment {
                    end_bus: seg.start_bus + (map_buses as u8) - 1,
                    ..seg
                };
                info!(
                    "pcie: mapped MCFG ECAM seg={} bus={:02x}..={:02x} phys=0x{:x} -> va=0x{:x}",
                    clamped.segment,
                    clamped.start_bus,
                    clamped.end_bus,
                    clamped.base_phys,
                    window.base().value()
                );
                mapped.push(MappedEcam {
                    segment: clamped,
                    window,
                });
            }
            Err(e) => {
                warn!("pcie: failed to map MCFG ECAM 0x{:x}: {e}", seg.base_phys);
            }
        }
    }
}

fn ensure_ecam_bus_mapped(segment: u16, bus: u8) {
    let target_seg = {
        let mapped = ECAM_WINDOWS.lock_save_irq();
        if mapped.iter().any(|w| {
            w.segment.segment == segment && w.segment.start_bus <= bus && bus <= w.segment.end_bus
        }) {
            return;
        }
        acpi::tables()
            .ecam_segments()
            .iter()
            .copied()
            .find(|s| s.segment == segment && s.start_bus <= bus && bus <= s.end_bus)
    };

    let Some(seg) = target_seg else {
        return;
    };
    let bus_offset = (bus - seg.start_bus) as u64;
    let Some(bus_phys) = seg.base_phys.checked_add(bus_offset * 256 * 4096) else {
        return;
    };
    let map_bytes = 256 * 4096;
    match map_mmio_region(PA::from_value(bus_phys as usize), map_bytes) {
        Ok(window) => {
            let mut mapped = ECAM_WINDOWS.lock_save_irq();
            if mapped.iter().any(|w| {
                w.segment.segment == segment
                    && w.segment.start_bus <= bus
                    && bus <= w.segment.end_bus
            }) {
                return;
            }
            let single = EcamSegment {
                base_phys: bus_phys,
                segment,
                start_bus: bus,
                end_bus: bus,
            };
            debug!(
                "pcie: mapped extra MCFG ECAM seg={} bus={:02x} phys=0x{:x} -> va=0x{:x}",
                segment,
                bus,
                bus_phys,
                window.base().value()
            );
            mapped.push(MappedEcam {
                segment: single,
                window,
            });
        }
        Err(e) => {
            warn!(
                "pcie: failed to map MCFG ECAM seg={segment} bus={bus:02x} phys=0x{bus_phys:x}: {e}"
            );
        }
    }
}

fn find_capabilities(bdf: PciBdf, cap_ptr_off: u16) -> (Option<u8>, Option<u8>, Option<u8>) {
    let status = config_read16(bdf, PCI_STATUS_OFFSET);
    if (status & PCI_STATUS_CAP_LIST) == 0 {
        return (None, None, None);
    }

    let mut msi = None;
    let mut msix = None;
    let mut ptr = config_read8(bdf, cap_ptr_off) & !0x3;
    let mut visited = 0usize;

    while ptr >= 0x40 && visited < 48 {
        let id = config_read8(bdf, ptr as u16);
        let next = config_read8(bdf, ptr as u16 + 1) & !0x3;
        if id == PCI_CAP_ID_MSI && msi.is_none() {
            msi = Some(ptr);
        } else if id == PCI_CAP_ID_MSIX && msix.is_none() {
            msix = Some(ptr);
        }
        if next == 0 || next == ptr {
            break;
        }
        ptr = next;
        visited += 1;
    }

    let pcie = switch::find_pcie_cap_offset(status, config_read8(bdf, cap_ptr_off), |off| {
        config_read8(bdf, off)
    });

    (msi, msix, pcie)
}

fn probe_and_decode_bars(bdf: PciBdf, bar_slots: usize) -> [Option<PciBar>; 6] {
    let mut bars = [None; 6];
    let saved_cmd = config_read16(bdf, PCI_COMMAND_OFFSET);
    config_write16(
        bdf,
        PCI_COMMAND_OFFSET,
        saved_cmd & !(PCI_CMD_IO_SPACE | PCI_CMD_MEMORY_SPACE),
    );

    let mut idx = 0usize;
    while idx < bar_slots {
        let reg = (0x10 + idx * 4) as u16;
        let orig_lo = config_read32(bdf, reg);
        if (orig_lo & 1) != 0 {
            config_write32(bdf, reg, u32::MAX);
            let mask_lo = config_read32(bdf, reg);
            config_write32(bdf, reg, orig_lo);
            let mask = mask_lo & !0x3;
            if mask != 0 {
                let size = (!mask).wrapping_add(1);
                bars[idx] = Some(PciBar::Io {
                    base: orig_lo & !0x3,
                    size,
                });
            }
            idx += 1;
            continue;
        }

        let is_64 = (orig_lo & 0b110) == 0b100 && idx + 1 < bar_slots;
        let orig_hi = if is_64 {
            config_read32(bdf, reg + 4)
        } else {
            0
        };

        config_write32(bdf, reg, u32::MAX);
        let mask_lo = config_read32(bdf, reg);
        config_write32(bdf, reg, orig_lo);

        let mask_hi = if is_64 {
            config_write32(bdf, reg + 4, u32::MAX);
            let mh = config_read32(bdf, reg + 4);
            config_write32(bdf, reg + 4, orig_hi);
            mh
        } else {
            0
        };

        if let Some(mut bar) = decode_memory_bar(orig_lo, orig_hi, mask_lo, mask_hi) {
            if let PciBar::Memory {
                ref mut base,
                size,
                is_64bit,
                ..
            } = bar
                && *base == 0
                && let Some(assigned) = alloc_mmio32_window(size)
            {
                let attr_bits = orig_lo & 0xF;
                config_write32(bdf, reg, (assigned as u32) | attr_bits);
                if is_64bit {
                    config_write32(bdf, reg + 4, 0);
                }
                *base = assigned;
            }
            bars[idx] = Some(bar);
        }

        idx += if is_64 { 2 } else { 1 };
    }

    config_write16(bdf, PCI_COMMAND_OFFSET, saved_cmd);
    bars
}

#[allow(clippy::too_many_arguments)]
fn scan_bus(
    segment: u16,
    bus: u8,
    parent_bus: Option<u8>,
    parent_range: switch::BusRange,
    parent_mem: Option<switch::MmioWindow>,
    parent_pref: Option<switch::MmioWindow>,
    depth: u8,
    planner: &mut switch::SwitchPlanner,
    out: &mut Vec<PciDevice>,
) -> u8 {
    let mut max_bus_seen = bus;
    let mut siblings = switch::SiblingTracker::new();

    for device in 0..32u8 {
        let bdf0 = PciBdf {
            segment,
            bus,
            device,
            function: 0,
        };
        let id0 = config_read32(bdf0, 0x00);
        if (id0 & 0xFFFF) == 0xFFFF {
            continue;
        }
        let header0 = config_read8(bdf0, 0x0E);
        let max_fn = if (header0 & 0x80) != 0 { 8 } else { 1 };

        for function in 0..max_fn {
            let bdf = PciBdf {
                segment,
                bus,
                device,
                function,
            };
            let id = config_read32(bdf, 0x00);
            let vendor_id = (id & 0xFFFF) as u16;
            if vendor_id == 0xFFFF {
                continue;
            }
            let device_id = (id >> 16) as u16;
            let class_reg = config_read32(bdf, 0x08);
            let prog_if = ((class_reg >> 8) & 0xFF) as u8;
            let subclass = ((class_reg >> 16) & 0xFF) as u8;
            let class_code = ((class_reg >> 24) & 0xFF) as u8;
            let raw_header_type = config_read8(bdf, 0x0E);
            let header_type = raw_header_type & switch::PCI_HEADER_TYPE_MASK;
            let irq_line = config_read8(bdf, 0x3C);
            let (subsystem_vendor_id, subsystem_device_id) =
                if header_type == switch::PCI_HEADER_TYPE_ENDPOINT {
                    let subsys = config_read32(bdf, 0x2C);
                    ((subsys & 0xFFFF) as u16, (subsys >> 16) as u16)
                } else {
                    (0, 0)
                };

            let bar_slots = if header_type == switch::PCI_HEADER_TYPE_ENDPOINT {
                6
            } else {
                2
            };
            let bars = probe_and_decode_bars(bdf, bar_slots);
            let (msi_cap_offset, msix_cap_offset, pcie_cap_offset) = find_capabilities(bdf, 0x34);
            let pcie_port_type = pcie_cap_offset
                .map(|off| switch::decode_pcie_port_type(config_read16(bdf, off as u16 + 0x02)));
            let link_caps = pcie_cap_offset
                .map(|off| switch::decode_link_caps(config_read32(bdf, off as u16 + 0x0C)));
            let aspm_mode = pcie_cap_offset
                .map(|off| switch::decode_link_control(config_read16(bdf, off as u16 + 0x10)).aspm);
            let aer_cap_offset = pcie_cap_offset
                .and_then(|_| switch::find_aer_cap_offset(|off| config_read32(bdf, off)));
            let is_root_port = matches!(pcie_port_type, Some(switch::PciePortType::RootPort));
            let aer_summary = aer_cap_offset.and_then(|aer| {
                switch::read_aer_summary(aer, is_root_port, |off| config_read32(bdf, off))
            });
            let switch_role = switch::lookup_known_switch(vendor_id, device_id).map(|k| k.role);

            let mut bridge_header = if switch::is_type1_bridge(raw_header_type) {
                switch::decode_type1_bridge(
                    raw_header_type,
                    config_read32(bdf, switch::PCI_BUS_NUMBER_REG),
                    config_read32(bdf, switch::PCI_MEM_BASE_LIMIT_REG),
                    config_read32(bdf, switch::PCI_PREF_MEM_BASE_LIMIT_REG),
                    config_read32(bdf, switch::PCI_PREF_BASE_UPPER32_REG),
                    config_read32(bdf, switch::PCI_PREF_LIMIT_UPPER32_REG),
                )
            } else {
                None
            };

            // Traverse PCI-to-PCI / PCIe Root and Switch Port bridges recursively.
            let mut next_child_range = None;
            let mut assigned_unconfigured = false;
            if switch::is_pci_to_pci_bridge(raw_header_type, class_code, subclass)
                && let Some(ref mut hdr) = bridge_header
            {
                if hdr.secondary_bus == 0 {
                    let mut next_bus_guard = NEXT_FREE_BUS.lock_save_irq();
                    if let Some(candidate) = *next_bus_guard
                        && candidate > bus
                        && candidate <= parent_range.subordinate
                    {
                        *next_bus_guard = candidate.checked_add(1);
                        hdr.primary_bus = bus;
                        hdr.secondary_bus = candidate;
                        // Temporarily open the subordinate window to parent_range.subordinate
                        // so nested multi-level switches (e.g. Promontory21 upstream -> downstream)
                        // can allocate buses underneath; tighten after recursion returns.
                        hdr.subordinate_bus = parent_range.subordinate;
                        let bus_reg = (bus as u32)
                            | ((candidate as u32) << 8)
                            | ((parent_range.subordinate as u32) << 16);
                        config_write32(bdf, switch::PCI_BUS_NUMBER_REG, bus_reg);
                        config_write16(
                            bdf,
                            PCI_COMMAND_OFFSET,
                            config_read16(bdf, PCI_COMMAND_OFFSET)
                                | PCI_CMD_IO_SPACE
                                | PCI_CMD_MEMORY_SPACE
                                | PCI_CMD_BUS_MASTER,
                        );
                        assigned_unconfigured = true;
                    }
                }

                match planner.validate_and_enter(
                    bus,
                    parent_range,
                    parent_mem,
                    parent_pref,
                    depth,
                    &mut siblings,
                    hdr,
                ) {
                    Ok(child_range) => {
                        if let Some(known) = switch::lookup_known_switch(vendor_id, device_id) {
                            info!(
                                "pcie: switch {:04x}:{:02x}:{:02x}.{} {} ({:04x}:{:04x}) role={:?} buses={:02x}..={:02x} depth={}",
                                segment,
                                bus,
                                device,
                                function,
                                known.name,
                                vendor_id,
                                device_id,
                                known.role,
                                child_range.secondary,
                                child_range.subordinate,
                                depth,
                            );
                        }
                        next_child_range =
                            Some((child_range, hdr.memory_window, hdr.prefetch_window));
                    }
                    Err(err) => {
                        warn!(
                            "pcie: skipping bridge {segment:04x}:{bus:02x}:{device:02x}.{function} ({vendor_id:04x}:{device_id:04x}): {err:?}"
                        );
                    }
                }
            }

            let dev_idx = out.len();
            let dev = PciDevice {
                bdf,
                vendor_id,
                device_id,
                subsystem_vendor_id,
                subsystem_device_id,
                class_code,
                subclass,
                prog_if,
                header_type,
                irq_line,
                parent_bus,
                depth,
                bars,
                msi_cap_offset,
                msix_cap_offset,
                pcie_cap_offset,
                pcie_port_type,
                link_caps,
                aer_cap_offset,
                aer_summary,
                aspm_mode,
                switch_role,
                bridge_header,
            };
            out.push(dev);

            if let Some((child_range, child_mem, child_pref)) = next_child_range {
                ensure_ecam_bus_mapped(segment, child_range.secondary);
                let sub_used = scan_bus(
                    segment,
                    child_range.secondary,
                    Some(bus),
                    child_range,
                    child_mem,
                    child_pref,
                    depth.saturating_add(1),
                    planner,
                    out,
                );
                if assigned_unconfigured {
                    let final_sub = sub_used.max(child_range.secondary);
                    let bus_reg = (bus as u32)
                        | ((child_range.secondary as u32) << 8)
                        | ((final_sub as u32) << 16);
                    config_write32(bdf, switch::PCI_BUS_NUMBER_REG, bus_reg);
                    if let Some(ref mut hdr) = out[dev_idx].bridge_header {
                        hdr.subordinate_bus = final_sub;
                    }
                    max_bus_seen = max_bus_seen.max(final_sub);
                } else {
                    max_bus_seen = max_bus_seen.max(child_range.subordinate.max(sub_used));
                }
            }
        }
    }
    max_bus_seen
}

/// Discovers all PCIe devices via ACPI `MCFG` ECAM (plus legacy `0xCF8`/`0xCFC`
/// fallback), maps/decodes their BARs, and logs the bus inventory.
pub fn probe_all(cmdline: &str) {
    if PCI_PROBED.swap(true, Ordering::AcqRel) {
        return;
    }
    if cmdline.split_whitespace().any(|tok| tok == "pci=off") {
        debug!("pcie: skipped probe due to pci=off");
        return;
    }

    init_mmio32_allocator();
    map_ecam_segments();

    // Quick presence check on root complex 00:00.0.
    let host_id = config_read32(
        PciBdf {
            segment: 0,
            bus: 0,
            device: 0,
            function: 0,
        },
        0x00,
    );
    if (host_id & 0xFFFF) == 0xFFFF {
        debug!("pcie: no PCI host bridge at 00:00.0");
        return;
    }

    // Reserve pre-assigned subordinate bus numbers across all functions on bus 0
    // before assigning unconfigured root ports (e.g. multifunction 00:01.2).
    let mut max_preassigned = 0u8;
    for dev in 0..32u8 {
        let bdf0 = PciBdf {
            segment: 0,
            bus: 0,
            device: dev,
            function: 0,
        };
        let id0 = config_read32(bdf0, 0x00);
        if (id0 & 0xFFFF) == 0xFFFF {
            continue;
        }
        let max_fn = if (config_read8(bdf0, 0x0E) & 0x80) != 0 {
            8
        } else {
            1
        };
        for function in 0..max_fn {
            let bdf = PciBdf {
                segment: 0,
                bus: 0,
                device: dev,
                function,
            };
            let id = config_read32(bdf, 0x00);
            if (id & 0xFFFF) != 0xFFFF && switch::is_type1_bridge(config_read8(bdf, 0x0E)) {
                let sub = ((config_read32(bdf, switch::PCI_BUS_NUMBER_REG) >> 16) & 0xFF) as u8;
                if sub > max_preassigned {
                    max_preassigned = sub;
                }
            }
        }
    }
    *NEXT_FREE_BUS.lock_save_irq() = max_preassigned.checked_add(1);

    let mut discovered = Vec::new();
    let mut planner = switch::SwitchPlanner::new(0, switch::DEFAULT_MAX_SWITCH_DEPTH);
    let root_range = switch::BusRange {
        secondary: 0,
        subordinate: u8::MAX,
    };
    let _ = scan_bus(
        0,
        0,
        None,
        root_range,
        None,
        None,
        0,
        &mut planner,
        &mut discovered,
    );

    let bridge_count = discovered
        .iter()
        .filter(|d| d.bridge_header.is_some())
        .count();
    let known_switch_count = discovered
        .iter()
        .filter(|d| d.switch_role.is_some())
        .count();
    info!(
        "pcie: enumerated {} devices ({} bridges, {} known Cyrene switch ports)",
        discovered.len(),
        bridge_count,
        known_switch_count
    );

    for d in &discovered {
        let bar_desc = d.bars.iter().enumerate().find_map(|(i, b)| match b {
            Some(PciBar::Memory {
                base,
                size,
                is_64bit,
                prefetchable,
            }) => Some((i, *base, *size, *is_64bit, *prefetchable)),
            _ => None,
        });
        info!(
            "pcie: {:04x}:{:02x}:{:02x}.{} {:04x}:{:04x} class={:02x}.{:02x}.{:02x} depth={} port={:?} msi={:?} msix={:?} pcie={:?} aer={:?} aspm={:?} bar0={:?}",
            d.bdf.segment,
            d.bdf.bus,
            d.bdf.device,
            d.bdf.function,
            d.vendor_id,
            d.device_id,
            d.class_code,
            d.subclass,
            d.prog_if,
            d.depth,
            d.pcie_port_type,
            d.msi_cap_offset,
            d.msix_cap_offset,
            d.pcie_cap_offset,
            d.aer_cap_offset,
            d.aspm_mode,
            bar_desc,
        );
    }

    *PCI_DEVICES.lock_save_irq() = discovered;
}

/// Returns a snapshot of all discovered PCIe devices.
pub fn devices() -> Vec<PciDevice> {
    PCI_DEVICES.lock_save_irq().clone()
}

/// Returns all discovered Type-1 PCI-to-PCI bridges and switch ports.
pub fn switch_ports() -> Vec<PciDevice> {
    PCI_DEVICES
        .lock_save_irq()
        .iter()
        .filter(|d| d.bridge_header.is_some() || d.switch_role.is_some())
        .cloned()
        .collect()
}

/// Looks up the first discovered device matching `(vendor_id, device_id)`.
pub fn find_device(vendor_id: u16, device_id: u16) -> Option<PciDevice> {
    PCI_DEVICES
        .lock_save_irq()
        .iter()
        .find(|d| d.vendor_id == vendor_id && d.device_id == device_id)
        .cloned()
}

/// Returns all discovered Type-1 bridges whose `[secondary, subordinate]` bus
/// range encloses `bus`.
pub fn bridges_for_bus(bus: u8) -> Vec<PciDevice> {
    PCI_DEVICES
        .lock_save_irq()
        .iter()
        .filter(|d| {
            d.bridge_header
                .and_then(|hdr| hdr.bus_range())
                .is_some_and(|range| range.contains_bus(bus))
        })
        .cloned()
        .collect()
}

/// Returns all discovered AMD Promontory21 (`1022:43F4` upstream / `1022:43F5`
/// downstream) PCIe switch ports in enumeration order.
pub fn prom21_switch_ports() -> Vec<PciDevice> {
    PCI_DEVICES
        .lock_save_irq()
        .iter()
        .filter(|d| d.vendor_id == 0x1022 && matches!(d.device_id, 0x43F4 | 0x43F5))
        .cloned()
        .collect()
}

/// Returns all discovered non-bridge endpoints residing beneath any switch
/// bridge matching `(vendor_id, device_id)` (using its `[secondary, subordinate]`
/// bus window).
pub fn devices_under_switch(vendor_id: u16, device_id: u16) -> Vec<PciDevice> {
    let devs = PCI_DEVICES.lock_save_irq();
    let ranges: Vec<(u16, switch::BusRange)> = devs
        .iter()
        .filter(|d| d.vendor_id == vendor_id && d.device_id == device_id)
        .filter_map(|d| {
            d.bridge_header
                .and_then(|h| h.bus_range())
                .map(|r| (d.bdf.segment, r))
        })
        .collect();
    devs.iter()
        .filter(|d| {
            d.bridge_header.is_none()
                && ranges
                    .iter()
                    .any(|(seg, range)| *seg == d.bdf.segment && range.contains_bus(d.bdf.bus))
        })
        .cloned()
        .collect()
}

/// Maps a PCIe memory BAR using `MemoryType::WC` when prefetchable (`gpu` BAR1)
/// or `MemoryType::UC` otherwise (`NVMe` / control registers).
pub fn map_bar(bar: PciBar) -> Result<(VA, usize)> {
    let PciBar::Memory {
        base,
        size,
        prefetchable,
        ..
    } = bar
    else {
        return Err(KernelError::InvalidValue);
    };
    if base == 0 || size == 0 {
        return Err(KernelError::InvalidValue);
    }
    let phys = PhysMemoryRegion::new(PA::from_value(base as usize), size as usize);
    let mut aspc = X86_64::kern_address_space().lock_save_irq();
    let va = if prefetchable {
        aspc.map_mmio_wc(phys)?
    } else {
        aspc.map_mmio(phys)?
    };
    Ok((va, size as usize))
}

/// Maps a PCIe memory BAR like [`map_bar`] and returns it as a bounds-checked
/// [`MmioRegion`] covering the whole BAR.
pub fn map_bar_region(bar: PciBar) -> Result<MmioRegion> {
    let (va, size) = map_bar(bar)?;
    // SAFETY: `map_bar` just mapped the `size`-byte BAR as read/write device
    // memory (UC, or WC when prefetchable) at `va`, from the kernel's
    // bump-allocated MMIO window, which is never unmapped or reused.
    Ok(unsafe { MmioRegion::new(va, size) })
}

/// Check that firmware enabled BAR access without granting a device DMA access.
pub fn memory_space_enabled(bdf: PciBdf) -> bool {
    let cmd = config_read16(bdf, PCI_COMMAND_OFFSET);
    cmd != u16::MAX && cmd & PCI_CMD_MEMORY_SPACE != 0
}

/// Enables PCI memory space + bus mastering on `bdf`.
pub fn enable_bus_master(bdf: PciBdf) {
    let cmd = config_read16(bdf, PCI_COMMAND_OFFSET);
    config_write16(
        bdf,
        PCI_COMMAND_OFFSET,
        cmd | PCI_CMD_MEMORY_SPACE | PCI_CMD_BUS_MASTER,
    );
}

/// Attempts to configure MSI-X (vector 0 -> BSP APIC ID, `idt_vector`) or MSI,
/// masking legacy INTx when successful.
pub fn configure_msi_or_msix(dev: &PciDevice, handler: Option<fn(u8)>) -> PciInterruptMode {
    enable_bus_master(dev.bdf);

    let bsp_apic = acpi::topology().bsp_apic_id;
    let Some(apic_id_u8) = u8::try_from(bsp_apic).ok() else {
        return PciInterruptMode::Polled;
    };

    if let Some(cap_off) = dev.msix_cap_offset
        && let Some(vec) = apic::alloc_msi_vector(handler)
        && let Some((msg_addr, msg_data)) = encode_x86_msi_message(apic_id_u8, vec)
    {
        let ctl = config_read16(dev.bdf, cap_off as u16 + 2);
        let table_entries = (ctl & 0x07FF) + 1;
        let table_info = config_read32(dev.bdf, cap_off as u16 + 4);
        let bir = (table_info & 0x7) as usize;
        let table_off = (table_info & !0x7) as usize;

        if let Some(Some(PciBar::Memory {
            base,
            size,
            is_64bit,
            ..
        })) = dev.bars.get(bir).copied()
            && (table_off as u64) + 16 <= size
            && let Ok(bar_regs) = map_bar_region(PciBar::Memory {
                base,
                size,
                is_64bit,
                prefetchable: false,
            })
            && let Ok(entry0) = bar_regs.subregion(table_off, 16)
        {
            // Bounds were checked above, so these stores cannot fail.
            let _ = entry0.write::<u32>(0, msg_addr as u32);
            let _ = entry0.write::<u32>(4, (msg_addr >> 32) as u32);
            let _ = entry0.write::<u32>(8, msg_data);
            // Clear vector mask bit (bit 0).
            let _ = entry0.write::<u32>(12, 0);
            // Set MSI-X Enable (bit 15), clear Function Mask (bit 14).
            let new_ctl = (ctl | (1 << 15)) & !(1 << 14);
            config_write16(dev.bdf, cap_off as u16 + 2, new_ctl);
            let cmd = config_read16(dev.bdf, PCI_COMMAND_OFFSET);
            config_write16(dev.bdf, PCI_COMMAND_OFFSET, cmd | PCI_CMD_INTX_DISABLE);
            return PciInterruptMode::MsiX {
                vector: vec,
                table_entries,
            };
        }
    }

    if let Some(cap_off) = dev.msi_cap_offset
        && let Some(vec) = apic::alloc_msi_vector(handler)
        && let Some((msg_addr, msg_data)) = encode_x86_msi_message(apic_id_u8, vec)
    {
        let ctl = config_read16(dev.bdf, cap_off as u16 + 2);
        let is_64bit = (ctl & (1 << 7)) != 0;
        config_write32(dev.bdf, cap_off as u16 + 4, msg_addr as u32);
        if is_64bit {
            config_write32(dev.bdf, cap_off as u16 + 8, (msg_addr >> 32) as u32);
            config_write16(dev.bdf, cap_off as u16 + 12, msg_data as u16);
        } else {
            config_write16(dev.bdf, cap_off as u16 + 8, msg_data as u16);
        }
        // Enable MSI (bit 0) and set Multiple Message Enable = 000b (1 vector).
        let new_ctl = (ctl & !(0b111 << 4)) | 1;
        config_write16(dev.bdf, cap_off as u16 + 2, new_ctl);
        let cmd = config_read16(dev.bdf, PCI_COMMAND_OFFSET);
        config_write16(dev.bdf, PCI_COMMAND_OFFSET, cmd | PCI_CMD_INTX_DISABLE);
        return PciInterruptMode::Msi { vector: vec };
    }

    if dev.irq_line != 0xFF {
        PciInterruptMode::IntX { gsi: dev.irq_line }
    } else {
        PciInterruptMode::Polled
    }
}

#[cfg(test)]
mod tests {
    use super::switch;
    use alloc::vec;
    use libkernel::pci::PciBdf;
    use moss_macros::ktest;

    #[ktest]
    fn cyrene_prom21_switch_hierarchy_decodes_and_validates() {
        let mut planner = switch::SwitchPlanner::new(0, switch::DEFAULT_MAX_SWITCH_DEPTH);
        let root_range = switch::BusRange {
            secondary: 0,
            subordinate: u8::MAX,
        };
        let mut root_siblings = switch::SiblingTracker::new();

        // AMD Promontory21 upstream port on bus 0 -> subordinate window [1..=8]
        let up_role = switch::lookup_known_switch(0x1022, 0x43F4).expect("Prom21 upstream");
        assert_eq!(up_role.role, switch::SwitchPortRole::Upstream);
        let mut up_hdr = switch::decode_type1_bridge(
            0x01,
            0x00_08_01_00, // pri=0, sec=1, sub=8
            0xF0F0_E000,   // mem 0xE000_0000..=0xF0FF_FFFF
            0x0000_FFF0,
            0,
            0,
        )
        .expect("type1 upstream header");
        let up_range = planner
            .validate_and_enter(
                0,
                root_range,
                None,
                None,
                0,
                &mut root_siblings,
                &mut up_hdr,
            )
            .expect("enter Prom21 upstream");
        assert_eq!(up_range.secondary, 1);
        assert_eq!(up_range.subordinate, 8);

        // Two downstream ports on bus 1 -> [2..=3] and [4..=5]
        let dn_role = switch::lookup_known_switch(0x1022, 0x43F5).expect("Prom21 downstream");
        assert_eq!(dn_role.role, switch::SwitchPortRole::Downstream);
        let mut bus1_siblings = switch::SiblingTracker::new();
        for (sec, sub, mem_reg) in [(2u8, 3u8, 0xE3F0_E000u32), (4u8, 5u8, 0xE7F0_E400u32)] {
            let bus_reg = 1u32 | ((sec as u32) << 8) | ((sub as u32) << 16);
            let mut dn_hdr = switch::decode_type1_bridge(0x01, bus_reg, mem_reg, 0x0000_FFF0, 0, 0)
                .expect("type1 downstream header");
            let dn_range = planner
                .validate_and_enter(
                    1,
                    up_range,
                    up_hdr.memory_window,
                    None,
                    1,
                    &mut bus1_siblings,
                    &mut dn_hdr,
                )
                .expect("enter Prom21 downstream");
            assert!(dn_range.contains_bus(sec));
            assert!(dn_range.contains_bus(sub));
        }

        // Overlapping sibling on bus 1 must be rejected fail-closed.
        let mut bad_hdr =
            switch::decode_type1_bridge(0x01, 0x00_04_03_01, 0xE8F0_E800, 0x0000_FFF0, 0, 0)
                .expect("overlap header");
        assert!(
            planner
                .validate_and_enter(
                    1,
                    up_range,
                    up_hdr.memory_window,
                    None,
                    1,
                    &mut bus1_siblings,
                    &mut bad_hdr,
                )
                .is_err()
        );

        // Verify ASMedia ASM4242 USB4/PCIe switch lookup too.
        assert_eq!(
            switch::lookup_known_switch(0x1B21, 0x2421).map(|k| k.role),
            Some(switch::SwitchPortRole::Upstream)
        );
        assert_eq!(
            switch::lookup_known_switch(0x1B21, 0x2423).map(|k| k.role),
            Some(switch::SwitchPortRole::Downstream)
        );
        let _ = vec![PciBdf {
            segment: 0,
            bus: 2,
            device: 0,
            function: 0,
        }];
    }
}
