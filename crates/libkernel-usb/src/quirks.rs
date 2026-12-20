//! Cyrene xHCI host controller quirk table and USB4 host router markers.
//!
//! Covers all 6 xHCI controllers on the Cyrene platform:
//! - Dual AMD Promontory21 chipset xHCI controllers (`1022:43fd`)
//! - ASMedia `ASM4242` USB 3.2 xHCI controller (`1b21:2426`)
//! - AMD Zen 5 Raphael/Granite Ridge xHCI controllers (`1022:15b6`, `1022:15b7`, `1022:15b8`)
//!
//! Also carries the companion `ASM4242` USB4 host router PCI ID (`1b21:2425`) as a
//! non-xHCI marker so `M8.6d` DMA-guard policy can isolate USB4/Thunderbolt paths.

/// PCI Vendor/Device identifier pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PciId {
    /// PCI Vendor ID (e.g., `0x1022` for AMD, `0x1b21` for ASMedia).
    pub vendor: u16,
    /// PCI Device ID.
    pub device: u16,
}

impl PciId {
    /// Construct a new [`PciId`].
    pub const fn new(vendor: u16, device: u16) -> Self {
        Self { vendor, device }
    }
}

/// Logical classification of a Cyrene USB/USB4 PCI function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControllerKind {
    /// AMD Promontory21 chipset xHCI host controller (`1022:43fd`).
    AmdPromontory21Xhci,
    /// ASMedia `ASM4242` USB 3.2 / USB4 companion xHCI controller (`1b21:2426`).
    AsmediaAsm4242Xhci,
    /// AMD Zen 5 Raphael/Granite Ridge root-complex xHCI controller.
    AmdZen5Xhci,
    /// ASMedia `ASM4242` USB4 host router (NOT an xHCI controller; `M8.6d` DMA guard marker).
    AsmediaAsm4242Usb4Router,
}

/// Bitmask of xHCI controller quirks and security markers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct XhciQuirks(u32);

impl XhciQuirks {
    /// No quirks.
    pub const NONE: Self = Self(0);
    /// Controller requires a full host-controller reset on resume from S3/S4.
    pub const RESET_ON_RESUME: Self = Self(1 << 0);
    /// Controller exhibits Link TRB chaining / cycle-bit errata; always emit explicit
    /// Link TRB with `TC=1` and avoid chained Link TRBs across segment boundaries.
    pub const LINK_TRB_QUIRK: Self = Self(1 << 1);
    /// Controller has broken USB 3.x bulk streams support; disable streams.
    pub const BROKEN_STREAMS: Self = Self(1 << 2);
    /// Controller requires extended timeout waiting for `CNR` / `HCRST` completion.
    pub const SLOW_RESET: Self = Self(1 << 3);
    /// Avoid Block Event Interrupt (`BEI`) on Normal TRBs; use `IOC` directly.
    pub const AVOID_BEI: Self = Self(1 << 4);
    /// Controller operates with 64-byte Slot/Endpoint contexts (`HCCPARAMS1.CSZ=1`).
    pub const FORCE_64BYTE_CONTEXT: Self = Self(1 << 5);
    /// Controller does not support Cold Attach Status (`CAS`) bit reliably.
    pub const MISSING_CAS: Self = Self(1 << 6);
    /// Marker identifying a USB4 / Thunderbolt host router function rather than xHCI.
    pub const USB4_HOST_ROUTER: Self = Self(1 << 7);
    /// Function lies on an external DMA-capable USB4/TB path and must be gated by
    /// the `M8.6d` IOMMU DMA guard policy.
    pub const REQUIRE_IOMMU_DMA_GUARD: Self = Self(1 << 8);

    /// Return the raw `u32` bitmask.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Construct from a raw `u32` bitmask.
    pub const fn from_bits_truncate(bits: u32) -> Self {
        let all = Self::RESET_ON_RESUME.0
            | Self::LINK_TRB_QUIRK.0
            | Self::BROKEN_STREAMS.0
            | Self::SLOW_RESET.0
            | Self::AVOID_BEI.0
            | Self::FORCE_64BYTE_CONTEXT.0
            | Self::MISSING_CAS.0
            | Self::USB4_HOST_ROUTER.0
            | Self::REQUIRE_IOMMU_DMA_GUARD.0;
        Self(bits & all)
    }

    /// Combine two quirk masks.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Check whether all flags in `other` are set.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` when no quirk flags are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// One entry in the Cyrene USB/xHCI quirk table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControllerQuirkEntry {
    /// PCI Vendor/Device ID.
    pub id: PciId,
    /// Human-readable controller name.
    pub name: &'static str,
    /// Controller family classification.
    pub kind: ControllerKind,
    /// Active quirks and policy markers.
    pub quirks: XhciQuirks,
    /// Number of instances expected on the Cyrene board (2 for dual Promontory21).
    pub expected_instances: u8,
    /// `true` for xHCI host controllers; `false` for companion markers like the USB4 router.
    pub is_xhci_host: bool,
}

/// Total number of xHCI host controller instances expected on Cyrene.
pub const CYRENE_XHCI_CONTROLLER_COUNT: usize = 6;

/// PCI ID of the ASMedia `ASM4242` USB4 host router marker (`M8.6d` DMA guard).
pub const CYRENE_USB4_HOST_ROUTER_ID: PciId = PciId::new(0x1b21, 0x2425);

/// Complete Cyrene xHCI quirk table (all 6 xHCI controllers + USB4 host router marker).
pub const CYRENE_XHCI_QUIRKS: &[ControllerQuirkEntry] = &[
    ControllerQuirkEntry {
        id: PciId::new(0x1022, 0x43fd),
        name: "AMD Promontory21 xHCI (dual chipset A/B)",
        kind: ControllerKind::AmdPromontory21Xhci,
        quirks: XhciQuirks::RESET_ON_RESUME
            .union(XhciQuirks::LINK_TRB_QUIRK)
            .union(XhciQuirks::SLOW_RESET),
        expected_instances: 2,
        is_xhci_host: true,
    },
    ControllerQuirkEntry {
        id: PciId::new(0x1b21, 0x2426),
        name: "ASMedia ASM4242 USB 3.2 xHCI",
        kind: ControllerKind::AsmediaAsm4242Xhci,
        quirks: XhciQuirks::RESET_ON_RESUME
            .union(XhciQuirks::SLOW_RESET)
            .union(XhciQuirks::REQUIRE_IOMMU_DMA_GUARD),
        expected_instances: 1,
        is_xhci_host: true,
    },
    ControllerQuirkEntry {
        id: PciId::new(0x1022, 0x15b6),
        name: "AMD Zen 5 Raphael/Granite Ridge xHCI #0",
        kind: ControllerKind::AmdZen5Xhci,
        quirks: XhciQuirks::AVOID_BEI.union(XhciQuirks::MISSING_CAS),
        expected_instances: 1,
        is_xhci_host: true,
    },
    ControllerQuirkEntry {
        id: PciId::new(0x1022, 0x15b7),
        name: "AMD Zen 5 Raphael/Granite Ridge xHCI #1",
        kind: ControllerKind::AmdZen5Xhci,
        quirks: XhciQuirks::AVOID_BEI.union(XhciQuirks::MISSING_CAS),
        expected_instances: 1,
        is_xhci_host: true,
    },
    ControllerQuirkEntry {
        id: PciId::new(0x1022, 0x15b8),
        name: "AMD Zen 5 Raphael/Granite Ridge xHCI #2",
        kind: ControllerKind::AmdZen5Xhci,
        quirks: XhciQuirks::AVOID_BEI.union(XhciQuirks::MISSING_CAS),
        expected_instances: 1,
        is_xhci_host: true,
    },
    ControllerQuirkEntry {
        id: CYRENE_USB4_HOST_ROUTER_ID,
        name: "ASMedia ASM4242 USB4 Host Router (M8.6d DMA guard marker)",
        kind: ControllerKind::AsmediaAsm4242Usb4Router,
        quirks: XhciQuirks::USB4_HOST_ROUTER.union(XhciQuirks::REQUIRE_IOMMU_DMA_GUARD),
        expected_instances: 1,
        is_xhci_host: false,
    },
];

/// Look up a Cyrene quirk entry by PCI Vendor/Device ID.
pub const fn lookup_quirks(vendor: u16, device: u16) -> Option<&'static ControllerQuirkEntry> {
    let mut i = 0;
    while i < CYRENE_XHCI_QUIRKS.len() {
        let entry = &CYRENE_XHCI_QUIRKS[i];
        if entry.id.vendor == vendor && entry.id.device == device {
            return Some(entry);
        }
        i += 1;
    }
    None
}

/// Return the total expected number of xHCI host controller instances across
/// [`CYRENE_XHCI_QUIRKS`] (excluding non-xHCI companion markers).
pub const fn expected_total_xhci_instances() -> usize {
    let mut total = 0usize;
    let mut i = 0usize;
    while i < CYRENE_XHCI_QUIRKS.len() {
        if CYRENE_XHCI_QUIRKS[i].is_xhci_host {
            total += CYRENE_XHCI_QUIRKS[i].expected_instances as usize;
        }
        i += 1;
    }
    total
}

/// Return `true` if `(vendor, device)` is the companion `ASM4242` USB4 host router marker.
pub const fn is_usb4_host_router(vendor: u16, device: u16) -> bool {
    match lookup_quirks(vendor, device) {
        Some(entry) => entry.quirks.contains(XhciQuirks::USB4_HOST_ROUTER),
        None => false,
    }
}

/// Return `true` if `(vendor, device)` requires `M8.6d` IOMMU DMA guard protection.
pub const fn requires_iommu_dma_guard(vendor: u16, device: u16) -> bool {
    match lookup_quirks(vendor, device) {
        Some(entry) => entry.quirks.contains(XhciQuirks::REQUIRE_IOMMU_DMA_GUARD),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyrene_table_has_six_xhci_controllers_and_usb4_marker() {
        assert_eq!(
            expected_total_xhci_instances(),
            CYRENE_XHCI_CONTROLLER_COUNT
        );
        assert_eq!(CYRENE_XHCI_CONTROLLER_COUNT, 6);

        let p21 = lookup_quirks(0x1022, 0x43fd).expect("Promontory21 present");
        assert_eq!(p21.expected_instances, 2);
        assert!(p21.is_xhci_host);
        assert!(p21.quirks.contains(XhciQuirks::RESET_ON_RESUME));
        assert!(p21.quirks.contains(XhciQuirks::LINK_TRB_QUIRK));
        assert!(p21.quirks.contains(XhciQuirks::SLOW_RESET));

        let asm_xhci = lookup_quirks(0x1b21, 0x2426).expect("ASM4242 xHCI present");
        assert!(asm_xhci.is_xhci_host);
        assert_eq!(asm_xhci.kind, ControllerKind::AsmediaAsm4242Xhci);
        assert!(requires_iommu_dma_guard(0x1b21, 0x2426));
        assert!(!is_usb4_host_router(0x1b21, 0x2426));

        for dev in [0x15b6u16, 0x15b7, 0x15b8] {
            let z5 = lookup_quirks(0x1022, dev).expect("Zen 5 xHCI present");
            assert!(z5.is_xhci_host);
            assert_eq!(z5.kind, ControllerKind::AmdZen5Xhci);
            assert_eq!(z5.expected_instances, 1);
            assert!(!is_usb4_host_router(0x1022, dev));
        }

        let router = lookup_quirks(0x1b21, 0x2425).expect("USB4 router marker present");
        assert!(!router.is_xhci_host);
        assert_eq!(router.kind, ControllerKind::AsmediaAsm4242Usb4Router);
        assert!(is_usb4_host_router(0x1b21, 0x2425));
        assert!(requires_iommu_dma_guard(0x1b21, 0x2425));

        assert!(lookup_quirks(0x8086, 0x0000).is_none());
    }

    #[test]
    fn quirk_table_ids_are_unique() {
        for (i, a) in CYRENE_XHCI_QUIRKS.iter().enumerate() {
            for b in CYRENE_XHCI_QUIRKS.iter().skip(i + 1) {
                assert_ne!(a.id, b.id, "duplicate PCI ID in CYRENE_XHCI_QUIRKS");
            }
        }
    }

    #[test]
    fn quirk_bits_roundtrip_and_truncate() {
        let all = XhciQuirks::from_bits_truncate(u32::MAX);
        assert_eq!(
            all.bits(),
            (1u32 << 9) - 1,
            "unknown upper bits must be truncated"
        );
        assert!(XhciQuirks::NONE.is_empty());
        assert!(!all.is_empty());
    }
}
