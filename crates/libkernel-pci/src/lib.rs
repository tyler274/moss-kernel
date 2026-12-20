//! Architecture-independent PCIe ECAM, BAR decoding, MSI/MSI-X encoding, and
//! NVMe queue/PRP geometry helpers.
//!
//! Pure `no_std` helpers (plus `alloc`-backed switch fabric planning) designed
//! for both runtime drivers and bounded formal verification (`#[kani::proof]`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod amd;
pub mod amd_vi;
pub mod amd_vi_domain;
pub mod gsp_msgq;
pub mod gsp_r620;
pub mod gsp_rm;
pub mod nvidia;
pub mod switch;

use libkernel_core::PAGE_SIZE;

/// Standard PCIe Extended Configuration Access Mechanism (ECAM) size per
/// function (4 KiB).
pub const ECAM_FUNCTION_SIZE: usize = 4096;

/// PCI BAR memory-space indicator bit (bit 0 == 0 means MMIO, 1 means I/O).
pub const BAR_IO_SPACE: u32 = 1 << 0;
/// PCI memory BAR type mask (bits 2:1): `0b00` = 32-bit, `0b10` = 64-bit.
pub const BAR_MEM_TYPE_MASK: u32 = 0b11 << 1;
/// PCI memory BAR 64-bit type value (`0b10 << 1`).
pub const BAR_MEM_TYPE_64: u32 = 0b10 << 1;
/// PCI memory BAR prefetchable bit (bit 3).
pub const BAR_MEM_PREFETCHABLE: u32 = 1 << 3;

/// PCIe Bus/Device/Function address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PciBdf {
    /// PCIe segment group (from ACPI `MCFG`).
    pub segment: u16,
    /// Bus number (`0..=255`).
    pub bus: u8,
    /// Device number (`0..=31`).
    pub device: u8,
    /// Function number (`0..=7`).
    pub function: u8,
}

impl PciBdf {
    /// Creates a new [`PciBdf`], returning `None` if `device >= 32` or
    /// `function >= 8`.
    #[inline]
    pub const fn new(segment: u16, bus: u8, device: u8, function: u8) -> Option<Self> {
        if device < 32 && function < 8 {
            Some(Self {
                segment,
                bus,
                device,
                function,
            })
        } else {
            None
        }
    }
}

/// An ACPI `MCFG` ECAM allocation window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcamSegment {
    /// Base physical address of the ECAM window.
    pub base_phys: u64,
    /// PCI segment group number.
    pub segment: u16,
    /// First bus number covered by this window (inclusive).
    pub start_bus: u8,
    /// Last bus number covered by this window (inclusive).
    pub end_bus: u8,
}

impl EcamSegment {
    /// Computes the physical address of the 32-bit aligned register `offset`
    /// (`0..4096`) for `bdf` inside this ECAM segment, returning `None` on
    /// out-of-range segment/bus/device/function/offset or arithmetic overflow.
    #[inline]
    pub const fn config_phys_addr(&self, bdf: PciBdf, offset: u16) -> Option<u64> {
        if bdf.segment != self.segment
            || bdf.bus < self.start_bus
            || bdf.bus > self.end_bus
            || bdf.device >= 32
            || bdf.function >= 8
            || offset >= 4096
            || (offset & 0x3) != 0
        {
            return None;
        }
        let bus_rel = (bdf.bus - self.start_bus) as u64;
        let rel = (bus_rel << 20)
            | ((bdf.device as u64) << 15)
            | ((bdf.function as u64) << 12)
            | (offset as u64);
        self.base_phys.checked_add(rel)
    }
}

/// Decoded PCI Base Address Register (BAR).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciBar {
    /// Memory-mapped BAR (32-bit or 64-bit).
    Memory {
        /// Base physical address.
        base: u64,
        /// Size in bytes (always a non-zero power of two).
        size: u64,
        /// `true` if 64-bit BAR (occupies two consecutive BAR slots).
        is_64bit: bool,
        /// `true` if prefetchable (eligible for PAT Write-Combining).
        prefetchable: bool,
    },
    /// Port I/O BAR.
    Io {
        /// Base I/O port.
        base: u32,
        /// Size in bytes.
        size: u32,
    },
}

/// Decodes a 32-bit or 64-bit memory BAR from its original register value(s)
/// and size-probe mask value(s) (written as `0xFFFF_FFFF` and read back).
///
/// Returns `None` if the BAR is unimplemented (`size_mask == 0`) or malformed.
#[inline]
pub const fn decode_memory_bar(
    orig_lo: u32,
    orig_hi: u32,
    mask_lo: u32,
    mask_hi: u32,
) -> Option<PciBar> {
    if (orig_lo & BAR_IO_SPACE) != 0 {
        return None;
    }
    let bar_type = orig_lo & BAR_MEM_TYPE_MASK;
    let prefetchable = (orig_lo & BAR_MEM_PREFETCHABLE) != 0;

    if bar_type == BAR_MEM_TYPE_64 {
        let base = ((orig_hi as u64) << 32) | ((orig_lo & !0xFu32) as u64);
        let mask = ((mask_hi as u64) << 32) | ((mask_lo & !0xFu32) as u64);
        if mask == 0 {
            return None;
        }
        let size = (!mask).wrapping_add(1);
        if size == 0 || !size.is_power_of_two() {
            return None;
        }
        Some(PciBar::Memory {
            base,
            size,
            is_64bit: true,
            prefetchable,
        })
    } else if bar_type == 0 {
        let base = (orig_lo & !0xFu32) as u64;
        let mask = mask_lo & !0xFu32;
        if mask == 0 {
            return None;
        }
        let size = ((!mask).wrapping_add(1)) as u64;
        if size == 0 || !size.is_power_of_two() {
            return None;
        }
        Some(PciBar::Memory {
            base,
            size,
            is_64bit: false,
            prefetchable,
        })
    } else {
        None
    }
}

/// Encodes an x86_64 Local APIC MSI / MSI-X message `(msg_addr, msg_data)`
/// targeting `dest_apic_id` with IDT `vector` (edge-triggered, fixed delivery).
///
/// Returns `None` if `vector < 32` or `vector == 255`.
#[inline]
pub const fn encode_x86_msi_message(dest_apic_id: u8, vector: u8) -> Option<(u64, u32)> {
    if vector < 32 || vector == 255 {
        return None;
    }
    // Physical destination mode (DM=0), no redirection hint (RH=0):
    // 0xFEE0_0000 | (dest_apic_id << 12).
    let addr = 0xFEE0_0000_u64 | ((dest_apic_id as u64) << 12);
    // Fixed delivery mode (000b), edge-triggered (TM=0), de-assert (0).
    let data = vector as u32;
    Some((addr, data))
}

/// Pure ring-index state machine for an NVMe Submission/Completion Queue pair
/// of power-of-two depth `depth` (`2..=65536`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvmeQueueRing {
    /// Queue depth (number of entries, power of two >= 2).
    pub depth: u16,
    /// Submission queue tail index (`0..depth`).
    pub sq_tail: u16,
    /// Completion queue head index (`0..depth`).
    pub cq_head: u16,
    /// Expected completion phase tag (`true` initially per NVMe §4.6).
    pub cq_phase: bool,
    /// Next command identifier (CID).
    pub next_cid: u16,
}

impl NvmeQueueRing {
    /// Constructs a fresh NVMe queue ring with `depth` entries (`depth >= 2`
    /// and a power of two).
    #[inline]
    pub const fn new(depth: u16) -> Option<Self> {
        if depth < 2 || !depth.is_power_of_two() {
            return None;
        }
        Some(Self {
            depth,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: true,
            next_cid: 1,
        })
    }

    /// Allocates `(slot_index, cid)` for the next submission and advances
    /// `sq_tail` modulo `depth`.
    #[inline]
    pub const fn alloc_submission(&mut self) -> (u16, u16) {
        let slot = self.sq_tail;
        let cid = self.next_cid;
        self.sq_tail = (self.sq_tail + 1) % self.depth;
        self.next_cid = self.next_cid.wrapping_add(1);
        if self.next_cid == 0 {
            self.next_cid = 1;
        }
        (slot, cid)
    }

    /// Advances `cq_head` modulo `depth`, flipping `cq_phase` on wrap.
    #[inline]
    pub const fn advance_cq_head(&mut self) -> u16 {
        let next = self.cq_head + 1;
        if next >= self.depth {
            self.cq_head = 0;
            self.cq_phase = !self.cq_phase;
        } else {
            self.cq_head = next;
        }
        self.cq_head
    }
}

/// Computes the number of 4 KiB pages spanned by a DMA buffer starting at
/// physical address `phys_addr` with byte length `len`.
///
/// Returns `None` if `len == 0` or `phys_addr + len` overflows `u64`.
#[inline]
pub const fn dma_page_count(phys_addr: u64, len: usize) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let end = match phys_addr.checked_add(len as u64) {
        Some(e) => e,
        None => return None,
    };
    let page_mask = (PAGE_SIZE as u64) - 1;
    let first_page = phys_addr & !page_mask;
    let last_page = (end - 1) & !page_mask;
    let pages = ((last_page - first_page) / (PAGE_SIZE as u64)) + 1;
    if pages > usize::MAX as u64 {
        None
    } else {
        Some(pages as usize)
    }
}

#[cfg(all(test, not(miri)))]
mod proptest_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecam_config_addr_matches_pcie_spec() {
        let seg = EcamSegment {
            base_phys: 0xB000_0000,
            segment: 0,
            start_bus: 0,
            end_bus: 255,
        };
        let bdf = PciBdf::new(0, 1, 0, 0).unwrap();
        assert_eq!(seg.config_phys_addr(bdf, 0x00), Some(0xB010_0000));
        assert_eq!(seg.config_phys_addr(bdf, 0x10), Some(0xB010_0010));
        assert_eq!(seg.config_phys_addr(bdf, 0x100), Some(0xB010_0100));
        assert_eq!(seg.config_phys_addr(bdf, 0x01), None);
        assert_eq!(seg.config_phys_addr(bdf, 4096), None);
    }

    #[test]
    fn decode_64bit_and_32bit_bars() {
        // 64-bit prefetchable 16 MiB BAR at 0x0000_0038_0000_0000
        let bar64 = decode_memory_bar(0x0000_000C, 0x0000_0038, 0xFF00_000C, 0xFFFF_FFFF).unwrap();
        assert_eq!(
            bar64,
            PciBar::Memory {
                base: 0x0000_0038_0000_0000,
                size: 16 * 1024 * 1024,
                is_64bit: true,
                prefetchable: true,
            }
        );

        // 32-bit non-prefetchable 16 KiB NVMe BAR0 at 0xFE80_0000
        let bar32 = decode_memory_bar(0xFE80_0000, 0, 0xFFFF_C000, 0).unwrap();
        assert_eq!(
            bar32,
            PciBar::Memory {
                base: 0xFE80_0000,
                size: 16 * 1024,
                is_64bit: false,
                prefetchable: false,
            }
        );
    }

    #[test]
    fn nvme_queue_ring_wraps_and_flips_phase() {
        let mut ring = NvmeQueueRing::new(4).unwrap();
        assert!(ring.cq_phase);
        for expected_slot in 0..4u16 {
            let (slot, cid) = ring.alloc_submission();
            assert_eq!(slot, expected_slot);
            assert_ne!(cid, 0);
        }
        assert_eq!(ring.sq_tail, 0);

        for _ in 0..3 {
            ring.advance_cq_head();
            assert!(ring.cq_phase);
        }
        assert_eq!(ring.advance_cq_head(), 0);
        assert!(!ring.cq_phase);
    }

    #[test]
    fn dma_page_count_handles_unaligned_spans() {
        assert_eq!(dma_page_count(0x1000, 4096), Some(1));
        assert_eq!(dma_page_count(0x1800, 4096), Some(2));
        assert_eq!(dma_page_count(0x1000, 0), None);
        assert_eq!(dma_page_count(u64::MAX - 10, 32), None);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn ecam_config_addr_is_in_bounds_and_aligned() {
        let base_phys: u64 = kani::any();
        kani::assume(base_phys <= 0x0000_FFFF_0000_0000);
        kani::assume((base_phys & 0xFFF) == 0);
        let start_bus: u8 = kani::any();
        let end_bus: u8 = kani::any();
        kani::assume(start_bus <= end_bus);

        let seg = EcamSegment {
            base_phys,
            segment: 0,
            start_bus,
            end_bus,
        };
        let bdf = PciBdf {
            segment: 0,
            bus: kani::any(),
            device: kani::any(),
            function: kani::any(),
        };
        let offset: u16 = kani::any();

        if let Some(addr) = seg.config_phys_addr(bdf, offset) {
            assert!(addr >= base_phys);
            assert!((addr & 0x3) == 0);
            let max_buses = (end_bus as u64 - start_bus as u64) + 1;
            assert!(addr < base_phys + (max_buses << 20));
        }
    }

    #[kani::proof]
    fn decode_memory_bar_returns_power_of_two_size() {
        let orig_lo: u32 = kani::any();
        let orig_hi: u32 = kani::any();
        let mask_lo: u32 = kani::any();
        let mask_hi: u32 = kani::any();

        if let Some(PciBar::Memory { base, size, .. }) =
            decode_memory_bar(orig_lo, orig_hi, mask_lo, mask_hi)
        {
            assert!(size >= 16);
            assert!(size.is_power_of_two());
            assert!((base & 0xF) == 0);
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn nvme_queue_ring_indices_always_in_bounds() {
        let shift: u32 = kani::any();
        kani::assume((1..=6).contains(&shift));
        let depth = 1u16 << shift;
        let mut ring = NvmeQueueRing::new(depth).unwrap();

        let steps: u8 = kani::any();
        kani::assume(steps <= 8);
        for _ in 0..steps {
            let (slot, cid) = ring.alloc_submission();
            assert!(slot < depth);
            assert!(cid != 0);
            assert!(ring.sq_tail < depth);
            let head = ring.advance_cq_head();
            assert!(head < depth);
        }
    }

    #[kani::proof]
    fn msi_message_vector_is_valid_apic_vector() {
        let apic_id: u8 = kani::any();
        let vector: u8 = kani::any();
        if let Some((addr, data)) = encode_x86_msi_message(apic_id, vector) {
            assert!((addr & 0xFFF0_0000) == 0xFEE0_0000);
            assert!(data >= 32 && data < 255);
        }
    }
}
