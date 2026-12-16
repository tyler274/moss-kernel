//! Stateful and round-trip `proptest` suites for the ECAM, BAR, MSI and NVMe
//! queue helpers (`M7.5a`).

use crate::*;
use proptest::prelude::*;

fn ecam() -> impl Strategy<Value = EcamSegment> {
    (any::<u64>(), any::<u16>(), any::<u8>(), any::<u8>()).prop_map(|(base, segment, a, b)| {
        EcamSegment {
            base_phys: base,
            segment,
            start_bus: a.min(b),
            end_bus: a.max(b),
        }
    })
}

proptest! {
    /// Every in-range access matches the PCIe ECAM formula and is 4 KiB
    /// function-aligned; every out-of-range access is rejected.
    #[test]
    fn ecam_addr_matches_spec_and_rejects_out_of_range(
        seg in ecam(),
        bus in any::<u8>(),
        device in 0u8..40,
        function in 0u8..10,
        offset in 0u16..5000,
        same_segment in any::<bool>(),
    ) {
        let bdf = PciBdf {
            segment: if same_segment { seg.segment } else { seg.segment.wrapping_add(1) },
            bus, device, function,
        };
        let in_range = same_segment
            && (seg.start_bus..=seg.end_bus).contains(&bus)
            && device < 32 && function < 8 && offset < 4096 && offset % 4 == 0;
        let got = seg.config_phys_addr(bdf, offset);
        if in_range {
            let rel = (u64::from(bus - seg.start_bus) << 20)
                | (u64::from(device) << 15)
                | (u64::from(function) << 12)
                | u64::from(offset);
            prop_assert_eq!(got, seg.base_phys.checked_add(rel));
            if let Some(addr) = got {
                prop_assert_eq!((addr - seg.base_phys) & !0xFFF, rel & !0xFFF);
                prop_assert!(addr - seg.base_phys < (u64::from(seg.end_bus - seg.start_bus) + 1) << 20);
            }
        } else {
            prop_assert_eq!(got, None);
        }
    }

    /// `PciBdf::new` accepts exactly device < 32 and function < 8.
    #[test]
    fn bdf_constructor_bounds(seg in any::<u16>(), bus in any::<u8>(), d in any::<u8>(), f in any::<u8>()) {
        prop_assert_eq!(PciBdf::new(seg, bus, d, f).is_some(), d < 32 && f < 8);
    }

    /// A 32-bit memory BAR with a power-of-two window round-trips through the
    /// size-probe decode.
    #[test]
    fn bar32_roundtrip(shift in 4u32..32, slot in any::<u32>(), pf in any::<bool>()) {
        let size = 1u64 << shift;
        let base = (u64::from(slot) & !(size - 1)) & 0xFFFF_FFFF;
        let flags = if pf { BAR_MEM_PREFETCHABLE } else { 0 };
        let orig = (base as u32) | flags;
        let mask = !((size - 1) as u32) | flags;
        prop_assert_eq!(
            decode_memory_bar(orig, 0, mask, 0),
            Some(PciBar::Memory { base, size, is_64bit: false, prefetchable: pf })
        );
    }

    /// A 64-bit memory BAR round-trips for windows up to 2^47 bytes.
    #[test]
    fn bar64_roundtrip(shift in 4u32..48, slot in any::<u64>(), pf in any::<bool>()) {
        let size = 1u64 << shift;
        let base = slot & !(size - 1);
        let flags = BAR_MEM_TYPE_64 | if pf { BAR_MEM_PREFETCHABLE } else { 0 };
        let orig_lo = (base as u32 & !0xF) | flags;
        let mask = !(size - 1);
        let got = decode_memory_bar(orig_lo, (base >> 32) as u32, (mask as u32 & !0xF) | flags, (mask >> 32) as u32);
        prop_assert_eq!(got, Some(PciBar::Memory { base, size, is_64bit: true, prefetchable: pf }));
    }

    /// Arbitrary register contents never panic; any decoded BAR has a
    /// non-zero power-of-two size, and I/O-space BARs are never reported as memory.
    #[test]
    fn bar_decode_never_panics_and_is_well_formed(a in any::<u32>(), b in any::<u32>(), c in any::<u32>(), d in any::<u32>()) {
        match decode_memory_bar(a, b, c, d) {
            Some(PciBar::Memory { size, .. }) => {
                prop_assert!(size.is_power_of_two());
                prop_assert_eq!(a & BAR_IO_SPACE, 0);
            }
            Some(PciBar::Io { .. }) => prop_assert!(false, "memory decoder returned an I/O BAR"),
            None => {}
        }
    }

    /// MSI encoding accepts exactly vectors 32..=254 and embeds the APIC id.
    #[test]
    fn msi_message_encoding(apic in any::<u8>(), vector in any::<u8>()) {
        match encode_x86_msi_message(apic, vector) {
            Some((addr, data)) => {
                prop_assert!((32..255).contains(&vector));
                prop_assert_eq!(addr >> 20, 0xFEE);
                prop_assert_eq!((addr >> 12) & 0xFF, u64::from(apic));
                prop_assert_eq!(data, u32::from(vector));
            }
            None => prop_assert!(vector < 32 || vector == 255),
        }
    }

    /// `NvmeQueueRing` indices always stay inside the ring and the CQ phase
    /// flips exactly once per full lap; CIDs are never zero.
    #[test]
    fn nvme_ring_state_machine(
        log_depth in 1u32..13,
        ops in proptest::collection::vec(any::<bool>(), 0..300),
    ) {
        let depth = 1u16 << log_depth;
        let mut r = NvmeQueueRing::new(depth).unwrap();
        let (mut submitted, mut cq_advances) = (0u64, 0u64);
        for is_submit in ops {
            if is_submit {
                let (slot, cid) = r.alloc_submission();
                prop_assert_eq!(u64::from(slot), submitted % u64::from(depth));
                prop_assert!(cid != 0);
                submitted += 1;
            } else {
                let head = r.advance_cq_head();
                cq_advances += 1;
                prop_assert_eq!(u64::from(head), cq_advances % u64::from(depth));
                prop_assert_eq!(r.cq_phase, (cq_advances / u64::from(depth)) % 2 == 0);
            }
            prop_assert!(r.sq_tail < depth && r.cq_head < depth && r.next_cid != 0);
        }
    }

    /// Queue depth must be a power of two of at least two.
    #[test]
    fn nvme_ring_depth_validation(depth in any::<u16>()) {
        prop_assert_eq!(NvmeQueueRing::new(depth).is_some(), depth >= 2 && depth.is_power_of_two());
    }

    /// `dma_page_count` equals the exact page-span of `[addr, addr+len)`.
    #[test]
    fn dma_page_count_matches_reference(addr in any::<u64>(), len in 0usize..(1 << 24)) {
        let got = dma_page_count(addr, len);
        if len == 0 || addr.checked_add(len as u64).is_none() {
            prop_assert_eq!(got, None);
        } else {
            let ps = PAGE_SIZE as u128;
            let first = u128::from(addr) / ps;
            let last = (u128::from(addr) + len as u128 - 1) / ps;
            prop_assert_eq!(got, Some((last - first + 1) as usize));
        }
    }
}
