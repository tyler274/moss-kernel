//! Pure-safe PCIe Type-1 bridge decoding, multi-level switch fabric enumeration
//! planning, and AER / ASPM capability parsing.
//!
//! Designed with `#![forbid(unsafe_code)]` and standalone host-testable logic so
//! switch topology validation, cycle detection, depth guards, and MMIO window
//! checks can be verified independently of hardware config-space access.

#![forbid(unsafe_code)]

use alloc::vec::Vec;

/// PCI header type mask (strips the multi-function indicator bit 7).
pub const PCI_HEADER_TYPE_MASK: u8 = 0x7F;
/// Standard Type-0 endpoint header.
pub const PCI_HEADER_TYPE_ENDPOINT: u8 = 0x00;
/// Type-1 PCI-to-PCI / PCIe bridge header.
pub const PCI_HEADER_TYPE_BRIDGE: u8 = 0x01;
/// PCI class code for bridge devices.
pub const PCI_CLASS_BRIDGE: u8 = 0x06;
/// PCI subclass for PCI-to-PCI bridges (including PCIe Root/Switch ports).
pub const PCI_SUBCLASS_PCI_BRIDGE: u8 = 0x04;

/// Config-space offset for Primary/Secondary/Subordinate bus numbers.
pub const PCI_BUS_NUMBER_REG: u16 = 0x18;
/// Config-space offset for non-prefetchable 32-bit memory base/limit.
pub const PCI_MEM_BASE_LIMIT_REG: u16 = 0x20;
/// Config-space offset for prefetchable memory base/limit (low 16 bits each).
pub const PCI_PREF_MEM_BASE_LIMIT_REG: u16 = 0x24;
/// Config-space offset for prefetchable memory base upper 32 bits.
pub const PCI_PREF_BASE_UPPER32_REG: u16 = 0x28;
/// Config-space offset for prefetchable memory limit upper 32 bits.
pub const PCI_PREF_LIMIT_UPPER32_REG: u16 = 0x2C;

/// PCI status register bit indicating a capability list at offset `0x34`.
pub const PCI_STATUS_CAP_LIST: u16 = 1 << 4;
/// Standard PCI Express capability ID.
pub const PCI_CAP_ID_PCIE: u8 = 0x10;

/// Start offset of PCIe extended capabilities in 4 KiB config space.
pub const PCIE_EXT_CAP_BASE: u16 = 0x100;
/// PCIe extended capability ID for Advanced Error Reporting (AER).
pub const PCIE_EXT_CAP_ID_AER: u16 = 0x0001;

/// Default maximum recursion depth when walking PCIe switch hierarchies.
pub const DEFAULT_MAX_SWITCH_DEPTH: u8 = 16;

/// Role of a known PCIe switch port in the Cyrene platform fabric.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchPortRole {
    /// Upstream switch port facing the CPU Root Complex or parent switch.
    Upstream,
    /// Downstream switch port hosting endpoints or nested switches.
    Downstream,
}

/// Well-known PCIe switch vendor/device entry for platform identification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownSwitchId {
    /// PCI vendor ID.
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
    /// Human-readable switch port name.
    pub name: &'static str,
    /// Upstream or downstream switch port role.
    pub role: SwitchPortRole,
}

/// Well-known PCIe switch port IDs present on Cyrene (AMD Promontory21 +
/// ASMedia ASM4242 USB4/PCIe).
pub const KNOWN_CYRENE_SWITCH_IDS: &[KnownSwitchId] = &[
    KnownSwitchId {
        vendor_id: 0x1022,
        device_id: 0x43F4,
        name: "AMD Promontory21 PCIe Switch Upstream Port",
        role: SwitchPortRole::Upstream,
    },
    KnownSwitchId {
        vendor_id: 0x1022,
        device_id: 0x43F5,
        name: "AMD Promontory21 PCIe Switch Downstream Port",
        role: SwitchPortRole::Downstream,
    },
    KnownSwitchId {
        vendor_id: 0x1B21,
        device_id: 0x2421,
        name: "ASMedia ASM4242 USB4/PCIe Switch Upstream Port",
        role: SwitchPortRole::Upstream,
    },
    KnownSwitchId {
        vendor_id: 0x1B21,
        device_id: 0x2423,
        name: "ASMedia ASM4242 USB4/PCIe Switch Downstream Port",
        role: SwitchPortRole::Downstream,
    },
];

/// Looks up a PCI vendor/device ID in [`KNOWN_CYRENE_SWITCH_IDS`].
pub const fn lookup_known_switch(vendor_id: u16, device_id: u16) -> Option<&'static KnownSwitchId> {
    let mut i = 0;
    while i < KNOWN_CYRENE_SWITCH_IDS.len() {
        let entry = &KNOWN_CYRENE_SWITCH_IDS[i];
        if entry.vendor_id == vendor_id && entry.device_id == device_id {
            return Some(entry);
        }
        i += 1;
    }
    None
}

/// Inclusive bus-number range `[secondary, subordinate]` assigned to a bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BusRange {
    /// Secondary (first downstream) bus number.
    pub secondary: u8,
    /// Subordinate (highest downstream) bus number.
    pub subordinate: u8,
}

impl BusRange {
    /// Creates a valid bus range, returning `None` if `secondary > subordinate`.
    #[inline]
    pub const fn new(secondary: u8, subordinate: u8) -> Option<Self> {
        if secondary <= subordinate {
            Some(Self {
                secondary,
                subordinate,
            })
        } else {
            None
        }
    }

    /// Returns `true` if `bus` falls inside `[secondary, subordinate]`.
    #[inline]
    pub const fn contains_bus(self, bus: u8) -> bool {
        self.secondary <= bus && bus <= self.subordinate
    }

    /// Returns `true` if `self` is strictly nested inside `parent`
    /// (`parent.secondary < self.secondary && self.subordinate <= parent.subordinate`).
    #[inline]
    pub const fn strictly_nested_in(self, parent: BusRange) -> bool {
        parent.secondary < self.secondary && self.subordinate <= parent.subordinate
    }

    /// Returns `true` if `self` and `other` share at least one bus number.
    #[inline]
    pub const fn overlaps(self, other: BusRange) -> bool {
        self.secondary <= other.subordinate && other.secondary <= self.subordinate
    }
}

/// Inclusive bridge memory-window interval `[base, limit]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmioWindow {
    /// Inclusive starting physical address.
    pub base: u64,
    /// Inclusive ending physical address.
    pub limit: u64,
}

impl MmioWindow {
    /// Creates a valid inclusive MMIO window, returning `None` if `base > limit`.
    #[inline]
    pub const fn new(base: u64, limit: u64) -> Option<Self> {
        if base <= limit {
            Some(Self { base, limit })
        } else {
            None
        }
    }

    /// Returns `true` if `addr` lies within `[base, limit]`.
    #[inline]
    pub const fn contains_addr(self, addr: u64) -> bool {
        self.base <= addr && addr <= self.limit
    }

    /// Returns `true` if `child` lies completely within `self`.
    #[inline]
    pub const fn contains(self, child: MmioWindow) -> bool {
        self.base <= child.base && child.limit <= self.limit
    }

    /// Returns `true` if `self` and `other` share at least one address byte.
    #[inline]
    pub const fn overlaps(self, other: MmioWindow) -> bool {
        self.base <= other.limit && other.base <= self.limit
    }

    /// Returns the window size in bytes, or `None` for the full `u64` range.
    #[inline]
    pub const fn size_bytes(self) -> Option<u64> {
        (self.limit - self.base).checked_add(1)
    }
}

/// Decoded PCI Type-1 (PCI-to-PCI bridge) header routing registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Type1BridgeHeader {
    /// Primary (upstream-facing) bus number.
    pub primary_bus: u8,
    /// Secondary (immediately downstream) bus number.
    pub secondary_bus: u8,
    /// Subordinate (maximum downstream) bus number.
    pub subordinate_bus: u8,
    /// 32-bit non-prefetchable MMIO window from offset `0x20`.
    pub memory_window: Option<MmioWindow>,
    /// Prefetchable MMIO window from offsets `0x24` / `0x28` / `0x2C`.
    pub prefetch_window: Option<MmioWindow>,
    /// `true` if the prefetchable window supports 64-bit addressing.
    pub prefetch_is_64bit: bool,
}

impl Type1BridgeHeader {
    /// Returns the validated `[secondary, subordinate]` bus range, or `None`
    /// if the range is inverted.
    #[inline]
    pub const fn bus_range(&self) -> Option<BusRange> {
        BusRange::new(self.secondary_bus, self.subordinate_bus)
    }
}

/// Returns `true` if `header_type` describes a Type-1 bridge (`(h & 0x7f) == 1`).
#[inline]
pub const fn is_type1_bridge(header_type: u8) -> bool {
    (header_type & PCI_HEADER_TYPE_MASK) == PCI_HEADER_TYPE_BRIDGE
}

/// Returns `true` for a Type-1 PCI-to-PCI bridge (`class=0x06, subclass=0x04`).
#[inline]
pub const fn is_pci_to_pci_bridge(header_type: u8, class_code: u8, subclass: u8) -> bool {
    is_type1_bridge(header_type)
        && class_code == PCI_CLASS_BRIDGE
        && subclass == PCI_SUBCLASS_PCI_BRIDGE
}

/// Decodes the 32-bit non-prefetchable memory window from Type-1 offset `0x20`.
#[inline]
pub const fn decode_mmio32_window(mem_base_limit_reg: u32) -> Option<MmioWindow> {
    let base = ((mem_base_limit_reg & 0xFFF0) as u64) << 16;
    let limit = (((mem_base_limit_reg >> 16) & 0xFFF0) as u64) << 16 | 0x000F_FFFF;
    MmioWindow::new(base, limit)
}

/// Decodes the prefetchable memory window from Type-1 offsets `0x24`, `0x28`,
/// and `0x2C`. Returns `(window, is_64bit)`.
#[inline]
pub const fn decode_prefetch_window(
    pref_base_limit_reg: u32,
    pref_base_upper32: u32,
    pref_limit_upper32: u32,
) -> (Option<MmioWindow>, bool) {
    let base_raw = (pref_base_limit_reg & 0xFFFF) as u16;
    let limit_raw = ((pref_base_limit_reg >> 16) & 0xFFFF) as u16;
    let base_cap = base_raw & 0x000F;
    let limit_cap = limit_raw & 0x000F;

    if base_cap != limit_cap || base_cap > 1 {
        return (None, false);
    }

    let is_64bit = base_cap == 1;
    let base_lo = ((base_raw & 0xFFF0) as u64) << 16;
    let limit_lo = (((limit_raw & 0xFFF0) as u64) << 16) | 0x000F_FFFF;

    let (base, limit) = if is_64bit {
        (
            ((pref_base_upper32 as u64) << 32) | base_lo,
            ((pref_limit_upper32 as u64) << 32) | limit_lo,
        )
    } else {
        (base_lo, limit_lo)
    };

    (MmioWindow::new(base, limit), is_64bit)
}

/// Decodes a Type-1 PCI-to-PCI bridge header from raw config-space dwords.
///
/// Returns `None` if `(header_type & 0x7f) != 0x01`.
#[inline]
pub const fn decode_type1_bridge(
    header_type: u8,
    bus_reg: u32,
    mem_base_limit_reg: u32,
    pref_base_limit_reg: u32,
    pref_base_upper32: u32,
    pref_limit_upper32: u32,
) -> Option<Type1BridgeHeader> {
    if !is_type1_bridge(header_type) {
        return None;
    }

    let primary_bus = (bus_reg & 0xFF) as u8;
    let secondary_bus = ((bus_reg >> 8) & 0xFF) as u8;
    let subordinate_bus = ((bus_reg >> 16) & 0xFF) as u8;
    let memory_window = decode_mmio32_window(mem_base_limit_reg);
    let (prefetch_window, prefetch_is_64bit) =
        decode_prefetch_window(pref_base_limit_reg, pref_base_upper32, pref_limit_upper32);

    Some(Type1BridgeHeader {
        primary_bus,
        secondary_bus,
        subordinate_bus,
        memory_window,
        prefetch_window,
        prefetch_is_64bit,
    })
}

/// PCIe Active State Power Management (ASPM) encoding (2-bit field in
/// Link Capabilities bits `[11:10]` and Link Control bits `[1:0]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AspmMode {
    /// ASPM disabled (`0b00`).
    Disabled,
    /// L0s entry enabled (`0b01`).
    L0s,
    /// L1 entry enabled (`0b10`).
    L1,
    /// Both L0s and L1 entry enabled (`0b11`).
    L0sL1,
}

impl AspmMode {
    /// Decodes a 2-bit ASPM field value.
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x3 {
            0b01 => Self::L0s,
            0b10 => Self::L1,
            0b11 => Self::L0sL1,
            _ => Self::Disabled,
        }
    }

    /// Encodes the ASPM mode into its 2-bit hardware representation.
    #[inline]
    pub const fn to_bits(self) -> u16 {
        match self {
            Self::Disabled => 0b00,
            Self::L0s => 0b01,
            Self::L1 => 0b10,
            Self::L0sL1 => 0b11,
        }
    }
}

/// Decoded PCIe Device/Port Type from PCIe Capabilities bits `[7:4]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciePortType {
    /// PCI Express Endpoint (`0x0`).
    Endpoint,
    /// Legacy PCI Express Endpoint (`0x1`).
    LegacyEndpoint,
    /// Root Port of PCI Express Root Complex (`0x4`).
    RootPort,
    /// Upstream Port of PCI Express Switch (`0x5`).
    UpstreamSwitchPort,
    /// Downstream Port of PCI Express Switch (`0x6`).
    DownstreamSwitchPort,
    /// PCI Express to PCI/PCI-X Bridge (`0x7`).
    PcieToPciBridge,
    /// PCI/PCI-X to PCI Express Bridge (`0x8`).
    PciToPcieBridge,
    /// Root Complex Integrated Endpoint (`0x9`).
    RcIntegratedEndpoint,
    /// Root Complex Event Collector (`0xA`).
    RcEventCollector,
    /// Reserved or unrecognized 4-bit port type encoding.
    Unknown(u8),
}

/// Decodes the PCIe Device/Port Type field from the 16-bit PCIe Capabilities
/// register (at `pcie_cap_offset + 0x02`).
#[inline]
pub const fn decode_pcie_port_type(pcie_caps_reg: u16) -> PciePortType {
    match (pcie_caps_reg >> 4) & 0xF {
        0 => PciePortType::Endpoint,
        1 => PciePortType::LegacyEndpoint,
        4 => PciePortType::RootPort,
        5 => PciePortType::UpstreamSwitchPort,
        6 => PciePortType::DownstreamSwitchPort,
        7 => PciePortType::PcieToPciBridge,
        8 => PciePortType::PciToPcieBridge,
        9 => PciePortType::RcIntegratedEndpoint,
        10 => PciePortType::RcEventCollector,
        other => PciePortType::Unknown(other as u8),
    }
}

/// Decoded PCIe Link Capabilities register (`pcie_cap_offset + 0x0C`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcieLinkCaps {
    /// Maximum supported link speed encoding (`bits [3:0]`).
    pub max_link_speed: u8,
    /// Maximum supported link width (`bits [9:4]`).
    pub max_link_width: u8,
    /// Supported Active State Power Management mode (`bits [11:10]`).
    pub aspm_support: AspmMode,
    /// Switch/root port number (`bits [31:24]`).
    pub port_number: u8,
}

/// Decodes the 32-bit PCIe Link Capabilities register.
#[inline]
pub const fn decode_link_caps(link_caps: u32) -> PcieLinkCaps {
    PcieLinkCaps {
        max_link_speed: (link_caps & 0xF) as u8,
        max_link_width: ((link_caps >> 4) & 0x3F) as u8,
        aspm_support: AspmMode::from_bits(((link_caps >> 10) & 0x3) as u8),
        port_number: ((link_caps >> 24) & 0xFF) as u8,
    }
}

/// Decoded PCIe Link Control register (`pcie_cap_offset + 0x10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcieLinkControl {
    /// Active State Power Management control (`bits [1:0]`).
    pub aspm: AspmMode,
    /// Read Completion Boundary: `true` for 128B, `false` for 64B (`bit 3`).
    pub read_completion_boundary_128b: bool,
    /// Link Disable (`bit 4`).
    pub link_disable: bool,
    /// Retrain Link (`bit 5`).
    pub retrain_link: bool,
    /// Common Clock Configuration (`bit 6`).
    pub common_clock_config: bool,
    /// Extended Synch (`bit 7`).
    pub extended_synch: bool,
    /// Enable Clock Power Management (`bit 8`).
    pub clock_pm_enable: bool,
    /// Hardware Autonomous Width Disable (`bit 9`).
    pub hw_auto_width_disable: bool,
    /// Link Bandwidth Management Interrupt Enable (`bit 10`).
    pub link_bw_mgmt_int_en: bool,
    /// Link Autonomous Bandwidth Interrupt Enable (`bit 11`).
    pub link_auto_bw_int_en: bool,
    /// Unmodified 16-bit Link Control register value.
    pub raw: u16,
}

/// Decodes the 16-bit PCIe Link Control register (ASPM and link flags).
#[inline]
pub const fn decode_link_control(link_ctrl: u16) -> PcieLinkControl {
    PcieLinkControl {
        aspm: AspmMode::from_bits((link_ctrl & 0x3) as u8),
        read_completion_boundary_128b: (link_ctrl & (1 << 3)) != 0,
        link_disable: (link_ctrl & (1 << 4)) != 0,
        retrain_link: (link_ctrl & (1 << 5)) != 0,
        common_clock_config: (link_ctrl & (1 << 6)) != 0,
        extended_synch: (link_ctrl & (1 << 7)) != 0,
        clock_pm_enable: (link_ctrl & (1 << 8)) != 0,
        hw_auto_width_disable: (link_ctrl & (1 << 9)) != 0,
        link_bw_mgmt_int_en: (link_ctrl & (1 << 10)) != 0,
        link_auto_bw_int_en: (link_ctrl & (1 << 11)) != 0,
        raw: link_ctrl,
    }
}

/// Decoded PCIe Extended Capability header (dword at `offset >= 0x100`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcieExtCapHeader {
    /// 16-bit PCIe extended capability ID (`bits [15:0]`).
    pub cap_id: u16,
    /// 4-bit capability version (`bits [19:16]`).
    pub version: u8,
    /// Dword-aligned offset of the next extended capability (`0` terminates).
    pub next_offset: u16,
}

/// Decodes a 32-bit PCIe Extended Capability header register.
#[inline]
pub const fn decode_ext_cap_header(reg: u32) -> PcieExtCapHeader {
    PcieExtCapHeader {
        cap_id: (reg & 0xFFFF) as u16,
        version: ((reg >> 16) & 0xF) as u8,
        next_offset: ((reg >> 20) & 0xFFC) as u16,
    }
}

/// Walks the standard PCI capability list (starting at `cap_ptr`, guarded by
/// `PCI_STATUS_CAP_LIST`) and returns the offset of the PCIe capability (`0x10`).
pub fn find_pcie_cap_offset<F>(status: u16, cap_ptr: u8, mut read_u8: F) -> Option<u8>
where
    F: FnMut(u16) -> u8,
{
    if (status & PCI_STATUS_CAP_LIST) == 0 {
        return None;
    }

    let mut ptr = cap_ptr & !0x3;
    let mut visited = [false; 64];
    let mut steps = 0usize;

    while ptr >= 0x40 && steps < 48 {
        let slot = (ptr as usize) / 4;
        if slot >= visited.len() || visited[slot] {
            break;
        }
        visited[slot] = true;

        let id = read_u8(ptr as u16);
        if id == PCI_CAP_ID_PCIE {
            return Some(ptr);
        }
        let next = read_u8(ptr as u16 + 1) & !0x3;
        if next == 0 || next == ptr {
            break;
        }
        ptr = next;
        steps += 1;
    }

    None
}

/// Walks the PCIe extended capability list starting at `0x100` to locate
/// `target_cap_id`, with cycle detection across the entire 4 KiB space.
pub fn find_ext_cap_offset<F>(target_cap_id: u16, mut read_u32: F) -> Option<u16>
where
    F: FnMut(u16) -> u32,
{
    let mut offset = PCIE_EXT_CAP_BASE;
    // Covers all 960 dword-aligned slots in 0x100..0x1000 (128 bytes on stack).
    let mut visited = [0u64; 16];

    while (PCIE_EXT_CAP_BASE..=0xFFC).contains(&offset) && (offset & 0x3) == 0 {
        let idx = ((offset - PCIE_EXT_CAP_BASE) / 4) as usize;
        let word = idx / 64;
        let bit = 1u64 << (idx % 64);
        if word >= visited.len() || (visited[word] & bit) != 0 {
            break;
        }
        visited[word] |= bit;

        let reg = read_u32(offset);
        if reg == 0 || reg == u32::MAX {
            break;
        }

        let hdr = decode_ext_cap_header(reg);
        if hdr.cap_id == target_cap_id {
            return Some(offset);
        }
        if hdr.next_offset < PCIE_EXT_CAP_BASE || hdr.next_offset == offset {
            break;
        }
        offset = hdr.next_offset;
    }

    None
}

/// Locates the PCIe Advanced Error Reporting (AER, `0x0001`) extended
/// capability offset in 4 KiB config space.
#[inline]
pub fn find_aer_cap_offset<F>(read_u32: F) -> Option<u16>
where
    F: FnMut(u16) -> u32,
{
    find_ext_cap_offset(PCIE_EXT_CAP_ID_AER, read_u32)
}

/// Summary snapshot of a PCIe AER extended capability (`0x0001`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AerSummary {
    /// Config-space offset of the AER extended capability header.
    pub cap_offset: u16,
    /// AER extended capability version.
    pub version: u8,
    /// Uncorrectable Error Status register (`+0x04`).
    pub uncorrectable_status: u32,
    /// Correctable Error Status register (`+0x10`).
    pub correctable_status: u32,
    /// Root Error Status register (`+0x30`), present only on Root Ports.
    pub root_error_status: Option<u32>,
}

/// Reads an [`AerSummary`] starting at `aer_offset`, reading Root Error Status
/// (`+0x30`) only when `is_root_port` is `true`.
pub fn read_aer_summary<F>(
    aer_offset: u16,
    is_root_port: bool,
    mut read_u32: F,
) -> Option<AerSummary>
where
    F: FnMut(u16) -> u32,
{
    if !(PCIE_EXT_CAP_BASE..=0xFCC).contains(&aer_offset) || (aer_offset & 0x3) != 0 {
        return None;
    }
    let hdr = decode_ext_cap_header(read_u32(aer_offset));
    if hdr.cap_id != PCIE_EXT_CAP_ID_AER {
        return None;
    }
    let uncorrectable_status = read_u32(aer_offset + 0x04);
    let correctable_status = read_u32(aer_offset + 0x10);
    let root_error_status = if is_root_port {
        Some(read_u32(aer_offset + 0x30))
    } else {
        None
    };

    Some(AerSummary {
        cap_offset: aer_offset,
        version: hdr.version,
        uncorrectable_status,
        correctable_status,
        root_error_status,
    })
}

/// Validation failure returned while planning or traversing a PCIe switch tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchEnumError {
    /// Bridge has `secondary == 0`, `secondary <= bridge_bus`, or `secondary > subordinate`.
    InvalidBusRange {
        /// Bus hosting the invalid bridge.
        bridge_bus: u8,
        /// Bridge secondary bus register value.
        secondary: u8,
        /// Bridge subordinate bus register value.
        subordinate: u8,
    },
    /// Child bus range is not strictly nested within its parent bridge's range.
    BusNotNestedInParent {
        /// Bus hosting the offending child bridge.
        bridge_bus: u8,
        /// Child bridge bus range.
        child: BusRange,
        /// Parent bridge bus range.
        parent: BusRange,
    },
    /// Two sibling bridges on the same bus claim overlapping bus ranges.
    OverlappingBusRange {
        /// Previously registered sibling bus range.
        bus_a: BusRange,
        /// Conflicting sibling bus range.
        bus_b: BusRange,
    },
    /// Two sibling bridges on the same bus claim overlapping 32-bit MMIO windows.
    OverlappingMmioWindow {
        /// Previously registered sibling MMIO window.
        window_a: MmioWindow,
        /// Conflicting sibling MMIO window.
        window_b: MmioWindow,
    },
    /// Two sibling bridges on the same bus claim overlapping prefetchable windows.
    OverlappingPrefetchWindow {
        /// Previously registered sibling prefetchable window.
        window_a: MmioWindow,
        /// Conflicting sibling prefetchable window.
        window_b: MmioWindow,
    },
    /// Child bridge MMIO window escapes its parent bridge's decoded window.
    MmioWindowNotNestedInParent {
        /// Bus hosting the offending child bridge.
        bridge_bus: u8,
        /// Child bridge MMIO window.
        child: MmioWindow,
        /// Parent bridge MMIO window.
        parent: MmioWindow,
    },
    /// Child bridge prefetchable window escapes its parent bridge's decoded window.
    PrefetchWindowNotNestedInParent {
        /// Bus hosting the offending child bridge.
        bridge_bus: u8,
        /// Child bridge prefetchable window.
        child: MmioWindow,
        /// Parent bridge prefetchable window.
        parent: MmioWindow,
    },
    /// Bridge targets a secondary bus that has already been visited.
    CycleDetected {
        /// Repeated secondary bus number.
        bus: u8,
    },
    /// Switch nesting depth exceeds the configured limit.
    MaxDepthExceeded {
        /// Secondary bus rejected at the depth limit.
        bus: u8,
        /// Current traversal depth.
        depth: u8,
        /// Configured maximum depth.
        max_depth: u8,
    },
}

/// Input descriptor for a Type-1 bridge discovered on a scanned bus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeEntry {
    /// PCI device number (`0..32`).
    pub device: u8,
    /// PCI function number (`0..8`).
    pub function: u8,
    /// PCI vendor ID.
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
    /// Decoded Type-1 bridge routing header.
    pub header: Type1BridgeHeader,
}

/// Validated bridge node produced by [`SwitchPlanner`] / [`plan_fabric`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlannedBridge {
    /// Parent bus hosting this bridge.
    pub bus: u8,
    /// PCI device number (`0..32`).
    pub device: u8,
    /// PCI function number (`0..8`).
    pub function: u8,
    /// Switch nesting depth relative to the root bus (`0` for root ports).
    pub depth: u8,
    /// PCI vendor ID.
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
    /// Decoded Type-1 bridge routing header.
    pub header: Type1BridgeHeader,
    /// Matched platform switch port role, if listed in [`KNOWN_CYRENE_SWITCH_IDS`].
    pub known_role: Option<SwitchPortRole>,
}

/// Tracks sibling bus intervals and MMIO windows on a single parent bus to
/// reject overlaps.
#[derive(Clone, Debug, Default)]
pub struct SiblingTracker {
    bus_ranges: Vec<BusRange>,
    memory_windows: Vec<MmioWindow>,
    prefetch_windows: Vec<MmioWindow>,
}

impl SiblingTracker {
    /// Creates an empty sibling tracker.
    pub const fn new() -> Self {
        Self {
            bus_ranges: Vec::new(),
            memory_windows: Vec::new(),
            prefetch_windows: Vec::new(),
        }
    }

    /// Checks `bus_range`, `memory_window`, and `prefetch_window` against all
    /// previously registered siblings and records them on success.
    pub fn check_and_record(
        &mut self,
        bus_range: BusRange,
        memory_window: Option<MmioWindow>,
        prefetch_window: Option<MmioWindow>,
    ) -> Result<(), SwitchEnumError> {
        for &existing in &self.bus_ranges {
            if existing.overlaps(bus_range) {
                return Err(SwitchEnumError::OverlappingBusRange {
                    bus_a: existing,
                    bus_b: bus_range,
                });
            }
        }
        if let Some(mem) = memory_window {
            for &existing in &self.memory_windows {
                if existing.overlaps(mem) {
                    return Err(SwitchEnumError::OverlappingMmioWindow {
                        window_a: existing,
                        window_b: mem,
                    });
                }
            }
        }
        if let Some(pref) = prefetch_window {
            for &existing in &self.prefetch_windows {
                if existing.overlaps(pref) {
                    return Err(SwitchEnumError::OverlappingPrefetchWindow {
                        window_a: existing,
                        window_b: pref,
                    });
                }
            }
        }

        self.bus_ranges.push(bus_range);
        if let Some(mem) = memory_window {
            self.memory_windows.push(mem);
        }
        if let Some(pref) = prefetch_window {
            self.prefetch_windows.push(pref);
        }
        Ok(())
    }
}

/// Stateful cycle- and depth-guarded validator for recursive PCIe switch
/// enumeration. Shared between the runtime scanner in `src/drivers/pci.rs` and
/// standalone topology tests.
#[derive(Clone, Debug)]
pub struct SwitchPlanner {
    max_depth: u8,
    visited: [bool; 256],
}

impl SwitchPlanner {
    /// Creates a new planner starting at `root_bus` with maximum recursion
    /// depth `max_depth`.
    pub fn new(root_bus: u8, max_depth: u8) -> Self {
        let mut visited = [false; 256];
        visited[root_bus as usize] = true;
        Self { max_depth, visited }
    }

    /// Validates a single child bridge on `bridge_bus` under `parent_range` and
    /// marks its `secondary_bus` as visited on success.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_and_enter(
        &mut self,
        bridge_bus: u8,
        parent_range: BusRange,
        parent_mem: Option<MmioWindow>,
        parent_pref: Option<MmioWindow>,
        depth: u8,
        siblings: &mut SiblingTracker,
        header: &Type1BridgeHeader,
    ) -> Result<BusRange, SwitchEnumError> {
        if depth >= self.max_depth {
            return Err(SwitchEnumError::MaxDepthExceeded {
                bus: header.secondary_bus,
                depth,
                max_depth: self.max_depth,
            });
        }

        let sec = header.secondary_bus;
        let sub = header.subordinate_bus;
        if sec == 0 || sec <= bridge_bus || sec > sub {
            return Err(SwitchEnumError::InvalidBusRange {
                bridge_bus,
                secondary: sec,
                subordinate: sub,
            });
        }

        let child_range = BusRange {
            secondary: sec,
            subordinate: sub,
        };
        if !child_range.strictly_nested_in(parent_range) {
            return Err(SwitchEnumError::BusNotNestedInParent {
                bridge_bus,
                child: child_range,
                parent: parent_range,
            });
        }

        if let (Some(pw), Some(cw)) = (parent_mem, header.memory_window)
            && !pw.contains(cw)
        {
            return Err(SwitchEnumError::MmioWindowNotNestedInParent {
                bridge_bus,
                child: cw,
                parent: pw,
            });
        }

        if let (Some(pw), Some(cw)) = (parent_pref, header.prefetch_window)
            && !pw.contains(cw)
        {
            return Err(SwitchEnumError::PrefetchWindowNotNestedInParent {
                bridge_bus,
                child: cw,
                parent: pw,
            });
        }

        if self.visited[sec as usize] {
            return Err(SwitchEnumError::CycleDetected { bus: sec });
        }

        siblings.check_and_record(child_range, header.memory_window, header.prefetch_window)?;
        self.visited[sec as usize] = true;
        Ok(child_range)
    }

    /// Recursively walks the entire switch fabric rooted at `root_bus`,
    /// calling `list_child_bridges(bus)` for each discovered bus.
    pub fn plan_from_root<F>(
        &mut self,
        root_bus: u8,
        mut list_child_bridges: F,
    ) -> Result<Vec<PlannedBridge>, SwitchEnumError>
    where
        F: FnMut(u8) -> Vec<BridgeEntry>,
    {
        let mut out = Vec::new();
        let root_range = BusRange {
            secondary: root_bus,
            subordinate: u8::MAX,
        };
        self.walk_bus(
            root_bus,
            root_range,
            None,
            None,
            0,
            &mut list_child_bridges,
            &mut out,
        )?;
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_bus<F>(
        &mut self,
        bus: u8,
        parent_range: BusRange,
        parent_mem: Option<MmioWindow>,
        parent_pref: Option<MmioWindow>,
        depth: u8,
        list_child_bridges: &mut F,
        out: &mut Vec<PlannedBridge>,
    ) -> Result<(), SwitchEnumError>
    where
        F: FnMut(u8) -> Vec<BridgeEntry>,
    {
        let mut siblings = SiblingTracker::new();
        for entry in list_child_bridges(bus) {
            let child_range = self.validate_and_enter(
                bus,
                parent_range,
                parent_mem,
                parent_pref,
                depth,
                &mut siblings,
                &entry.header,
            )?;
            let known_role = lookup_known_switch(entry.vendor_id, entry.device_id).map(|k| k.role);
            out.push(PlannedBridge {
                bus,
                device: entry.device,
                function: entry.function,
                depth,
                vendor_id: entry.vendor_id,
                device_id: entry.device_id,
                header: entry.header,
                known_role,
            });
            self.walk_bus(
                child_range.secondary,
                child_range,
                entry.header.memory_window,
                entry.header.prefetch_window,
                depth + 1,
                list_child_bridges,
                out,
            )?;
        }
        Ok(())
    }
}

/// Convenience wrapper to plan a switch hierarchy starting at `root_bus`.
pub fn plan_fabric<F>(
    root_bus: u8,
    max_depth: u8,
    list_child_bridges: F,
) -> Result<Vec<PlannedBridge>, SwitchEnumError>
where
    F: FnMut(u8) -> Vec<BridgeEntry>,
{
    let mut planner = SwitchPlanner::new(root_bus, max_depth);
    planner.plan_from_root(root_bus, list_child_bridges)
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;
    use alloc::vec;

    #[allow(clippy::too_many_arguments)]
    fn make_bridge(
        device: u8,
        function: u8,
        vendor_id: u16,
        device_id: u16,
        pri: u8,
        sec: u8,
        sub: u8,
        mem: Option<(u64, u64)>,
        pref: Option<(u64, u64)>,
    ) -> BridgeEntry {
        BridgeEntry {
            device,
            function,
            vendor_id,
            device_id,
            header: Type1BridgeHeader {
                primary_bus: pri,
                secondary_bus: sec,
                subordinate_bus: sub,
                memory_window: mem.map(|(b, l)| MmioWindow { base: b, limit: l }),
                prefetch_window: pref.map(|(b, l)| MmioWindow { base: b, limit: l }),
                prefetch_is_64bit: pref.is_some(),
            },
        }
    }

    #[test]
    fn decode_type1_header_32bit_and_64bit_windows() {
        // Primary=0x03, Secondary=0x04, Subordinate=0x14
        let bus_reg = 0x0014_0403;
        // Mem base=0xF600_0000, limit=0xF7FF_FFFF
        let mem_reg = 0xF7F0_F600;
        // Prefetch 64-bit: base=0x0000_0078_0000_0000, limit=0x0000_0078_3FFF_FFFF
        let pref_reg = 0x3FF1_0001;
        let pref_base_hi = 0x0000_0078;
        let pref_limit_hi = 0x0000_0078;

        let hdr = decode_type1_bridge(
            0x81, // multi-function Type-1 bridge
            bus_reg,
            mem_reg,
            pref_reg,
            pref_base_hi,
            pref_limit_hi,
        )
        .expect("valid Type-1 header");

        assert_eq!(hdr.primary_bus, 0x03);
        assert_eq!(hdr.secondary_bus, 0x04);
        assert_eq!(hdr.subordinate_bus, 0x14);
        assert_eq!(
            hdr.memory_window,
            Some(MmioWindow {
                base: 0xF600_0000,
                limit: 0xF7FF_FFFF,
            })
        );
        assert!(hdr.prefetch_is_64bit);
        assert_eq!(
            hdr.prefetch_window,
            Some(MmioWindow {
                base: 0x0000_0078_0000_0000,
                limit: 0x0000_0078_3FFF_FFFF,
            })
        );
        assert_eq!(
            hdr.bus_range(),
            Some(BusRange {
                secondary: 0x04,
                subordinate: 0x14,
            })
        );

        // Type-0 endpoint rejected.
        assert_eq!(decode_type1_bridge(0x00, bus_reg, mem_reg, 0, 0, 0), None);
        // Disabled window (limit < base) decodes to None.
        assert_eq!(decode_mmio32_window(0x0000_FFF0), None);
    }

    #[test]
    fn decode_cyrene_known_switch_ids() {
        assert_eq!(
            lookup_known_switch(0x1022, 0x43F4).map(|k| k.role),
            Some(SwitchPortRole::Upstream)
        );
        assert_eq!(
            lookup_known_switch(0x1022, 0x43F5).map(|k| k.role),
            Some(SwitchPortRole::Downstream)
        );
        assert_eq!(
            lookup_known_switch(0x1B21, 0x2421).map(|k| k.role),
            Some(SwitchPortRole::Upstream)
        );
        assert_eq!(
            lookup_known_switch(0x1B21, 0x2423).map(|k| k.role),
            Some(SwitchPortRole::Downstream)
        );
        assert_eq!(lookup_known_switch(0x10EC, 0x8126), None);
    }

    #[test]
    fn plan_cyrene_three_level_promontory21_and_asm4242_hierarchy() {
        // Cyrene topology:
        // 00:01.2 -> 03:00.0 -> 04:04.0 -> 08:00.0 (RTL8126)
        //                    -> 04:08.0 -> 0a:00.0 -> 0b:04.0 -> 0c:00.0 (Crucial P310)
        //                                          -> 0b:08.0 -> 11:00.0 (Crucial P310)
        // 00:02.1 -> 16:00.0 -> 17:00.0 (ASM4242 DS) -> 18..1b
        //                    -> 17:01.0 (ASM4242 DS) -> 1c..1f
        let plan = plan_fabric(0x00, DEFAULT_MAX_SWITCH_DEPTH, |bus| match bus {
            0x00 => vec![
                make_bridge(
                    0x01,
                    0x02,
                    0x1022,
                    0x14DB,
                    0x00,
                    0x03,
                    0x14,
                    Some((0xF600_0000, 0xF7FF_FFFF)),
                    Some((0x78_0000_0000, 0x78_3FFF_FFFF)),
                ),
                make_bridge(
                    0x02,
                    0x01,
                    0x1022,
                    0x14DB,
                    0x00,
                    0x16,
                    0x1F,
                    Some((0xF800_0000, 0xF8FF_FFFF)),
                    Some((0x79_0000_0000, 0x79_3FFF_FFFF)),
                ),
            ],
            0x03 => vec![make_bridge(
                0x00,
                0x00,
                0x1022,
                0x43F4,
                0x03,
                0x04,
                0x14,
                Some((0xF600_0000, 0xF7FF_FFFF)),
                Some((0x78_0000_0000, 0x78_3FFF_FFFF)),
            )],
            0x04 => vec![
                make_bridge(
                    0x04,
                    0x00,
                    0x1022,
                    0x43F5,
                    0x04,
                    0x08,
                    0x08,
                    Some((0xF600_0000, 0xF60F_FFFF)),
                    Some((0x78_0000_0000, 0x78_00FF_FFFF)),
                ),
                make_bridge(
                    0x08,
                    0x00,
                    0x1022,
                    0x43F5,
                    0x04,
                    0x0A,
                    0x14,
                    Some((0xF700_0000, 0xF7FF_FFFF)),
                    Some((0x78_1000_0000, 0x78_3FFF_FFFF)),
                ),
            ],
            0x0A => vec![make_bridge(
                0x00,
                0x00,
                0x1022,
                0x43F4,
                0x0A,
                0x0B,
                0x14,
                Some((0xF700_0000, 0xF7FF_FFFF)),
                Some((0x78_1000_0000, 0x78_3FFF_FFFF)),
            )],
            0x0B => vec![
                make_bridge(
                    0x04,
                    0x00,
                    0x1022,
                    0x43F5,
                    0x0B,
                    0x0C,
                    0x0C,
                    Some((0xF700_0000, 0xF70F_FFFF)),
                    Some((0x78_1000_0000, 0x78_10FF_FFFF)),
                ),
                make_bridge(
                    0x08,
                    0x00,
                    0x1022,
                    0x43F5,
                    0x0B,
                    0x11,
                    0x11,
                    Some((0xF710_0000, 0xF71F_FFFF)),
                    Some((0x78_1100_0000, 0x78_11FF_FFFF)),
                ),
            ],
            0x16 => vec![make_bridge(
                0x00,
                0x00,
                0x1B21,
                0x2421,
                0x16,
                0x17,
                0x1F,
                Some((0xF800_0000, 0xF8FF_FFFF)),
                Some((0x79_0000_0000, 0x79_3FFF_FFFF)),
            )],
            0x17 => vec![
                make_bridge(
                    0x00,
                    0x00,
                    0x1B21,
                    0x2423,
                    0x17,
                    0x18,
                    0x1B,
                    Some((0xF800_0000, 0xF87F_FFFF)),
                    Some((0x79_0000_0000, 0x79_1FFF_FFFF)),
                ),
                make_bridge(
                    0x01,
                    0x00,
                    0x1B21,
                    0x2423,
                    0x17,
                    0x1C,
                    0x1F,
                    Some((0xF880_0000, 0xF8FF_FFFF)),
                    Some((0x79_2000_0000, 0x79_3FFF_FFFF)),
                ),
            ],
            _ => Vec::new(),
        })
        .expect("Cyrene switch hierarchy must validate cleanly");

        assert_eq!(plan.len(), 11);

        let buses: Vec<u8> = plan.iter().map(|b| b.header.secondary_bus).collect();
        assert_eq!(
            buses,
            vec![
                0x03, 0x04, 0x08, 0x0A, 0x0B, 0x0C, 0x11, 0x16, 0x17, 0x18, 0x1C
            ]
        );

        let nvme_p310_a = plan
            .iter()
            .find(|b| b.header.secondary_bus == 0x0C)
            .unwrap();
        assert_eq!(nvme_p310_a.depth, 4);
        assert_eq!(nvme_p310_a.known_role, Some(SwitchPortRole::Downstream));

        let nvme_p310_b = plan
            .iter()
            .find(|b| b.header.secondary_bus == 0x11)
            .unwrap();
        assert_eq!(nvme_p310_b.depth, 4);

        let rtl8126 = plan
            .iter()
            .find(|b| b.header.secondary_bus == 0x08)
            .unwrap();
        assert_eq!(rtl8126.depth, 2);

        let asm_up = plan
            .iter()
            .find(|b| b.header.secondary_bus == 0x17)
            .unwrap();
        assert_eq!(asm_up.known_role, Some(SwitchPortRole::Upstream));
        assert_eq!(asm_up.depth, 1);
    }

    #[test]
    fn reject_cycle_back_to_ancestor_bus() {
        let err = plan_fabric(0x00, DEFAULT_MAX_SWITCH_DEPTH, |bus| match bus {
            0x00 => vec![make_bridge(0, 0, 0x1022, 0x43F4, 0, 1, 5, None, None)],
            0x01 => vec![make_bridge(0, 0, 0x1022, 0x43F5, 1, 2, 5, None, None)],
            // Points back to bus 0x01 (rejected as invalid bus range <= bridge_bus).
            0x02 => vec![make_bridge(0, 0, 0x1022, 0x43F5, 2, 1, 5, None, None)],
            _ => Vec::new(),
        })
        .unwrap_err();

        assert_eq!(
            err,
            SwitchEnumError::InvalidBusRange {
                bridge_bus: 2,
                secondary: 1,
                subordinate: 5,
            }
        );

        // Direct CycleDetected check via planner when bus is already marked visited.
        let mut planner = SwitchPlanner::new(0, DEFAULT_MAX_SWITCH_DEPTH);
        planner.visited[3] = true;
        let mut siblings = SiblingTracker::new();
        let hdr = make_bridge(0, 0, 0x1022, 0x43F4, 0, 3, 4, None, None).header;
        assert_eq!(
            planner.validate_and_enter(
                0,
                BusRange {
                    secondary: 0,
                    subordinate: 255
                },
                None,
                None,
                0,
                &mut siblings,
                &hdr,
            ),
            Err(SwitchEnumError::CycleDetected { bus: 3 })
        );
    }

    #[test]
    fn reject_overlapping_sibling_bus_ranges_and_escaped_mmio_windows() {
        let bus_err = plan_fabric(0x00, DEFAULT_MAX_SWITCH_DEPTH, |bus| match bus {
            0x00 => vec![
                make_bridge(1, 0, 0x1022, 0x43F5, 0, 1, 5, None, None),
                make_bridge(2, 0, 0x1022, 0x43F5, 0, 4, 8, None, None),
            ],
            _ => Vec::new(),
        })
        .unwrap_err();
        assert_eq!(
            bus_err,
            SwitchEnumError::OverlappingBusRange {
                bus_a: BusRange {
                    secondary: 1,
                    subordinate: 5,
                },
                bus_b: BusRange {
                    secondary: 4,
                    subordinate: 8,
                },
            }
        );

        let mmio_escape = plan_fabric(0x00, DEFAULT_MAX_SWITCH_DEPTH, |bus| match bus {
            0x00 => vec![make_bridge(
                1,
                0,
                0x1022,
                0x43F4,
                0,
                1,
                4,
                Some((0xF600_0000, 0xF6FF_FFFF)),
                None,
            )],
            0x01 => vec![make_bridge(
                0,
                0,
                0x1022,
                0x43F5,
                1,
                2,
                4,
                Some((0xF600_0000, 0xF7FF_FFFF)),
                None,
            )],
            _ => Vec::new(),
        })
        .unwrap_err();
        assert_eq!(
            mmio_escape,
            SwitchEnumError::MmioWindowNotNestedInParent {
                bridge_bus: 1,
                child: MmioWindow {
                    base: 0xF600_0000,
                    limit: 0xF7FF_FFFF,
                },
                parent: MmioWindow {
                    base: 0xF600_0000,
                    limit: 0xF6FF_FFFF,
                },
            }
        );

        let pref_escape = plan_fabric(0x00, DEFAULT_MAX_SWITCH_DEPTH, |bus| match bus {
            0x00 => vec![make_bridge(
                1,
                0,
                0x1022,
                0x43F4,
                0,
                1,
                4,
                None,
                Some((0x78_0000_0000, 0x78_1FFF_FFFF)),
            )],
            0x01 => vec![make_bridge(
                0,
                0,
                0x1022,
                0x43F5,
                1,
                2,
                4,
                None,
                Some((0x78_0000_0000, 0x78_3FFF_FFFF)),
            )],
            _ => Vec::new(),
        })
        .unwrap_err();
        assert_eq!(
            pref_escape,
            SwitchEnumError::PrefetchWindowNotNestedInParent {
                bridge_bus: 1,
                child: MmioWindow {
                    base: 0x78_0000_0000,
                    limit: 0x78_3FFF_FFFF,
                },
                parent: MmioWindow {
                    base: 0x78_0000_0000,
                    limit: 0x78_1FFF_FFFF,
                },
            }
        );
    }

    #[test]
    fn reject_max_depth_exceeded() {
        let err = plan_fabric(0x00, 2, |bus| match bus {
            0x00 => vec![make_bridge(0, 0, 0x1022, 0x43F4, 0, 1, 10, None, None)],
            0x01 => vec![make_bridge(0, 0, 0x1022, 0x43F5, 1, 2, 10, None, None)],
            0x02 => vec![make_bridge(0, 0, 0x1022, 0x43F4, 2, 3, 10, None, None)],
            _ => Vec::new(),
        })
        .unwrap_err();

        assert_eq!(
            err,
            SwitchEnumError::MaxDepthExceeded {
                bus: 3,
                depth: 2,
                max_depth: 2,
            }
        );
    }

    #[test]
    fn reject_inverted_and_non_nested_bus_ranges() {
        let inverted = plan_fabric(0x00, DEFAULT_MAX_SWITCH_DEPTH, |bus| match bus {
            0x00 => vec![make_bridge(0, 0, 0x1022, 0x43F4, 0, 5, 3, None, None)],
            _ => Vec::new(),
        })
        .unwrap_err();
        assert_eq!(
            inverted,
            SwitchEnumError::InvalidBusRange {
                bridge_bus: 0,
                secondary: 5,
                subordinate: 3,
            }
        );

        let escaped = plan_fabric(0x00, DEFAULT_MAX_SWITCH_DEPTH, |bus| match bus {
            0x00 => vec![make_bridge(0, 0, 0x1022, 0x43F4, 0, 1, 4, None, None)],
            0x01 => vec![make_bridge(0, 0, 0x1022, 0x43F5, 1, 2, 6, None, None)],
            _ => Vec::new(),
        })
        .unwrap_err();
        assert_eq!(
            escaped,
            SwitchEnumError::BusNotNestedInParent {
                bridge_bus: 1,
                child: BusRange {
                    secondary: 2,
                    subordinate: 6
                },
                parent: BusRange {
                    secondary: 1,
                    subordinate: 4
                },
            }
        );
    }

    #[test]
    fn reject_overlapping_sibling_mmio_and_prefetch_windows() {
        let mmio_err = plan_fabric(0x00, DEFAULT_MAX_SWITCH_DEPTH, |bus| match bus {
            0x00 => vec![
                make_bridge(
                    1,
                    0,
                    0x1022,
                    0x43F5,
                    0,
                    1,
                    2,
                    Some((0xF600_0000, 0xF6FF_FFFF)),
                    None,
                ),
                make_bridge(
                    2,
                    0,
                    0x1022,
                    0x43F5,
                    0,
                    3,
                    4,
                    Some((0xF680_0000, 0xF77F_FFFF)),
                    None,
                ),
            ],
            _ => Vec::new(),
        })
        .unwrap_err();

        assert_eq!(
            mmio_err,
            SwitchEnumError::OverlappingMmioWindow {
                window_a: MmioWindow {
                    base: 0xF600_0000,
                    limit: 0xF6FF_FFFF,
                },
                window_b: MmioWindow {
                    base: 0xF680_0000,
                    limit: 0xF77F_FFFF,
                },
            }
        );

        let pref_err = plan_fabric(0x00, DEFAULT_MAX_SWITCH_DEPTH, |bus| match bus {
            0x00 => vec![
                make_bridge(
                    1,
                    0,
                    0x1022,
                    0x43F5,
                    0,
                    1,
                    2,
                    None,
                    Some((0x78_0000_0000, 0x78_1FFF_FFFF)),
                ),
                make_bridge(
                    2,
                    0,
                    0x1022,
                    0x43F5,
                    0,
                    3,
                    4,
                    None,
                    Some((0x78_1000_0000, 0x78_2FFF_FFFF)),
                ),
            ],
            _ => Vec::new(),
        })
        .unwrap_err();

        assert_eq!(
            pref_err,
            SwitchEnumError::OverlappingPrefetchWindow {
                window_a: MmioWindow {
                    base: 0x78_0000_0000,
                    limit: 0x78_1FFF_FFFF,
                },
                window_b: MmioWindow {
                    base: 0x78_1000_0000,
                    limit: 0x78_2FFF_FFFF,
                },
            }
        );
    }

    #[test]
    fn parse_pcie_aspm_and_aer_capabilities() {
        // Synthetic 4 KiB config space.
        let mut cfg = [0u8; 4096];
        // Cap list pointer at 0x34 -> 0x40 (PM cap) -> 0x50 (PCIe cap).
        cfg[0x34] = 0x40;
        cfg[0x40] = 0x01; // PM
        cfg[0x41] = 0x50;
        cfg[0x50] = PCI_CAP_ID_PCIE;
        cfg[0x51] = 0x00;

        let pcie_off =
            find_pcie_cap_offset(PCI_STATUS_CAP_LIST, cfg[0x34], |off| cfg[off as usize]);
        assert_eq!(pcie_off, Some(0x50));

        // Port type = DownstreamSwitchPort (6), Link Caps = Gen4 x4, L1 support, Port 8.
        assert_eq!(
            decode_pcie_port_type(0x0062),
            PciePortType::DownstreamSwitchPort
        );
        let lcaps = decode_link_caps((8 << 24) | (0b10 << 10) | (4 << 4) | 4);
        assert_eq!(lcaps.max_link_speed, 4);
        assert_eq!(lcaps.max_link_width, 4);
        assert_eq!(lcaps.aspm_support, AspmMode::L1);
        assert_eq!(lcaps.port_number, 8);

        let lctrl = decode_link_control(0b0100_0000 | 0b11); // Common clock + L0sL1
        assert_eq!(lctrl.aspm, AspmMode::L0sL1);
        assert!(lctrl.common_clock_config);
        assert!(!lctrl.link_disable);
        assert_eq!(lctrl.aspm.to_bits(), 0b11);

        // Extended cap chain: 0x100 (DSN 0x0003) -> 0x140 (AER 0x0001).
        let write_u32 = |buf: &mut [u8; 4096], off: usize, val: u32| {
            buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
        };
        write_u32(&mut cfg, 0x100, (0x140 << 20) | (1 << 16) | 0x0003);
        write_u32(&mut cfg, 0x140, (2 << 16) | PCIE_EXT_CAP_ID_AER as u32);
        write_u32(&mut cfg, 0x144, 0x0000_0010); // Uncorrectable status
        write_u32(&mut cfg, 0x150, 0x0000_0040); // Correctable status
        write_u32(&mut cfg, 0x170, 0x0000_0005); // Root error status

        let aer_off = find_aer_cap_offset(|off| {
            let i = off as usize;
            u32::from_le_bytes([cfg[i], cfg[i + 1], cfg[i + 2], cfg[i + 3]])
        })
        .expect("AER cap found");
        assert_eq!(aer_off, 0x140);
        let aer = read_aer_summary(aer_off, true, |off| {
            let i = off as usize;
            u32::from_le_bytes([cfg[i], cfg[i + 1], cfg[i + 2], cfg[i + 3]])
        })
        .expect("AER summary");
        assert_eq!(aer.version, 2);
        assert_eq!(aer.uncorrectable_status, 0x10);
        assert_eq!(aer.correctable_status, 0x40);
        assert_eq!(aer.root_error_status, Some(0x05));

        let aer_ep = read_aer_summary(aer_off, false, |off| {
            let i = off as usize;
            u32::from_le_bytes([cfg[i], cfg[i + 1], cfg[i + 2], cfg[i + 3]])
        })
        .expect("AER endpoint summary");
        assert_eq!(aer_ep.root_error_status, None);

        // Self-looping extended capability list terminates cleanly.
        write_u32(&mut cfg, 0x100, (0x100 << 20) | (1 << 16) | 0x0003);
        assert_eq!(
            find_aer_cap_offset(|off| {
                let i = off as usize;
                u32::from_le_bytes([cfg[i], cfg[i + 1], cfg[i + 2], cfg[i + 3]])
            }),
            None
        );
    }
}
