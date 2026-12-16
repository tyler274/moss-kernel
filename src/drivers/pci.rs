//! x86_64 PCIe root complex enumeration, ACPI `MCFG` ECAM + Port-I/O fallback,
//! 32/64-bit BAR decoding & assignment, PAT `WC`/`UC` MMIO mapping, and
//! MSI/MSI-X interrupt wiring.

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
    virt_base: usize,
}

static ECAM_WINDOWS: SpinLock<Vec<MappedEcam>> = SpinLock::new(Vec::new());
static PCI_DEVICES: SpinLock<Vec<PciDevice>> = SpinLock::new(Vec::new());
static PCI_PROBED: AtomicBool = AtomicBool::new(false);

/// Simple bump allocator for unassigned 32-bit PCI MMIO windows when QEMU PVH /
/// coreboot-free direct-kernel boot leaves bridges or BARs unconfigured.
static NEXT_MMIO32_PHYS: SpinLock<u64> = SpinLock::new(0xD000_0000);
/// Highest already-assigned PCI bus number when assigning downstream bridges.
static NEXT_FREE_BUS: SpinLock<u8> = SpinLock::new(1);

/// Decoded PCIe endpoint / bridge descriptor.
#[derive(Clone, Debug)]
pub struct PciDevice {
    pub bdf: PciBdf,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub header_type: u8,
    pub irq_line: u8,
    pub bars: [Option<PciBar>; 6],
    pub msi_cap_offset: Option<u8>,
    pub msix_cap_offset: Option<u8>,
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
                let va = w.virt_base + delta;
                // SAFETY: `ECAM_WINDOWS` maps the full MCFG ECAM span UC RW.
                return unsafe { core::ptr::with_exposed_provenance::<u32>(va).read_volatile() };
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
                let va = w.virt_base + delta;
                // SAFETY: `ECAM_WINDOWS` maps the full MCFG ECAM span UC RW.
                unsafe {
                    core::ptr::with_exposed_provenance_mut::<u32>(va).write_volatile(val);
                }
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
        match X86_64::kern_address_space()
            .lock_save_irq()
            .map_mmio(PhysMemoryRegion::new(
                PA::from_value(seg.base_phys as usize),
                map_bytes,
            )) {
            Ok(va) => {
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
                    va.value()
                );
                mapped.push(MappedEcam {
                    segment: clamped,
                    virt_base: va.value(),
                });
            }
            Err(e) => {
                warn!("pcie: failed to map MCFG ECAM 0x{:x}: {e}", seg.base_phys);
            }
        }
    }
}

fn find_capabilities(bdf: PciBdf, cap_ptr_off: u16) -> (Option<u8>, Option<u8>) {
    let status = config_read16(bdf, PCI_STATUS_OFFSET);
    if (status & PCI_STATUS_CAP_LIST) == 0 {
        return (None, None);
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

    (msi, msix)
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

fn scan_bus(segment: u16, bus: u8, out: &mut Vec<PciDevice>) {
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
            let header_type = config_read8(bdf, 0x0E) & 0x7F;
            let irq_line = config_read8(bdf, 0x3C);

            let bar_slots = if header_type == 0 { 6 } else { 2 };
            let bars = probe_and_decode_bars(bdf, bar_slots);
            let (msi_cap_offset, msix_cap_offset) = if header_type == 0 {
                find_capabilities(bdf, 0x34)
            } else {
                (None, None)
            };

            let dev = PciDevice {
                bdf,
                vendor_id,
                device_id,
                class_code,
                subclass,
                prog_if,
                header_type,
                irq_line,
                bars,
                msi_cap_offset,
                msix_cap_offset,
            };
            out.push(dev);

            // Traverse PCI-to-PCI / PCIe Root Port bridges (`class=0x06, subclass=0x04`).
            if header_type == 1 && class_code == 0x06 && subclass == 0x04 {
                let mut bus_reg = config_read32(bdf, 0x18);
                let mut sec_bus = ((bus_reg >> 8) & 0xFF) as u8;
                if sec_bus == 0 {
                    let mut next_bus = NEXT_FREE_BUS.lock_save_irq();
                    if *next_bus <= bus {
                        *next_bus = bus.saturating_add(1);
                    }
                    sec_bus = *next_bus;
                    *next_bus = next_bus.saturating_add(1);
                    bus_reg = (bus as u32) | ((sec_bus as u32) << 8) | ((sec_bus as u32) << 16);
                    config_write32(bdf, 0x18, bus_reg);
                    config_write16(
                        bdf,
                        PCI_COMMAND_OFFSET,
                        config_read16(bdf, PCI_COMMAND_OFFSET)
                            | PCI_CMD_IO_SPACE
                            | PCI_CMD_MEMORY_SPACE
                            | PCI_CMD_BUS_MASTER,
                    );
                }
                if sec_bus > bus {
                    scan_bus(segment, sec_bus, out);
                }
            }
        }
    }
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

    // Reserve pre-assigned secondary bus numbers before assigning unassigned root ports.
    let mut max_preassigned = 0u8;
    for dev in 0..32u8 {
        let bdf = PciBdf {
            segment: 0,
            bus: 0,
            device: dev,
            function: 0,
        };
        let id = config_read32(bdf, 0x00);
        if (id & 0xFFFF) != 0xFFFF && (config_read8(bdf, 0x0E) & 0x7F) == 1 {
            let sub = ((config_read32(bdf, 0x18) >> 16) & 0xFF) as u8;
            if sub > max_preassigned {
                max_preassigned = sub;
            }
        }
    }
    *NEXT_FREE_BUS.lock_save_irq() = max_preassigned.saturating_add(1);

    let mut discovered = Vec::new();
    scan_bus(0, 0, &mut discovered);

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
            "pcie: {:04x}:{:02x}:{:02x}.{} {:04x}:{:04x} class={:02x}.{:02x}.{:02x} msi={:?} msix={:?} bar0={:?}",
            d.bdf.segment,
            d.bdf.bus,
            d.bdf.device,
            d.bdf.function,
            d.vendor_id,
            d.device_id,
            d.class_code,
            d.subclass,
            d.prog_if,
            d.msi_cap_offset,
            d.msix_cap_offset,
            bar_desc,
        );
    }

    *PCI_DEVICES.lock_save_irq() = discovered;
}

/// Returns a snapshot of all discovered PCIe devices.
pub fn devices() -> Vec<PciDevice> {
    PCI_DEVICES.lock_save_irq().clone()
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
            && let Ok((bar_va, _)) = map_bar(PciBar::Memory {
                base,
                size,
                is_64bit,
                prefetchable: false,
            })
        {
            let _ = base;
            let entry0 = (bar_va.value() + table_off) as *mut u32;
            // SAFETY: MSI-X table entry 0 is 16 bytes inside `bir` BAR mapped UC RW.
            unsafe {
                entry0.add(0).write_volatile(msg_addr as u32);
                entry0.add(1).write_volatile((msg_addr >> 32) as u32);
                entry0.add(2).write_volatile(msg_data);
                // Clear vector mask bit (bit 0).
                entry0.add(3).write_volatile(0);
            }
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
