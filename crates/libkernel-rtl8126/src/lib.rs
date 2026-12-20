#![no_std]
#![forbid(unsafe_code)]

//! Pure-safe register model, PHY/MDIO auto-negotiation, firmware validation,
//! and MSI-X TX/RX descriptor ring state machines for the Realtek RTL8126 5GbE
//! NIC (`10ec:8126`).
//!
//! No MMIO, DMA, or vendor firmware blobs live in this crate. Live PCIe
//! probing, BAR mapping, DMA allocation, and `request_firmware` I/O are wired
//! separately on top of these validated state machines.

/// Realtek Semiconductor Corp. PCI vendor ID.
pub const REALTEK_VENDOR_ID: u16 = 0x10EC;
/// Realtek RTL8126 5GbE PCI device ID.
pub const RTL8126_DEVICE_ID: u16 = 0x8126;
/// ASRock Incorporation PCI subsystem vendor ID.
pub const ASROCK_SUBSYSTEM_VENDOR_ID: u16 = 0x1849;
/// ASRock RTL8126 PCI subsystem device ID.
pub const ASROCK_RTL8126_SUBSYSTEM_DEVICE_ID: u16 = 0x8126;

/// Returns `true` when `(vendor_id, device_id)` matches Realtek RTL8126.
#[must_use]
pub const fn is_rtl8126_device(vendor_id: u16, device_id: u16) -> bool {
    vendor_id == REALTEK_VENDOR_ID && device_id == RTL8126_DEVICE_ID
}

/// Returns `true` when subsystem IDs match ASRock's RTL8126 board variant.
#[must_use]
pub const fn is_asrock_rtl8126(subsys_vendor: u16, subsys_device: u16) -> bool {
    subsys_vendor == ASROCK_SUBSYSTEM_VENDOR_ID
        && subsys_device == ASROCK_RTL8126_SUBSYSTEM_DEVICE_ID
}

/// RTL8126 MMIO register offsets and bitfield constants.
pub mod regs {
    pub const MAC0: usize = 0x00;
    pub const MAC4: usize = 0x04;
    pub const MAR0: usize = 0x08;
    pub const MAR4: usize = 0x0C;
    pub const TNPDS_LO: usize = 0x20;
    pub const TNPDS_HI: usize = 0x24;
    pub const INT_CFG0_8125: usize = 0x34;
    pub const CHIP_CMD: usize = 0x37;
    pub const IMR0_8125: usize = 0x38;
    pub const ISR0_8125: usize = 0x3C;
    pub const TX_CONFIG: usize = 0x40;
    pub const RX_CONFIG: usize = 0x44;
    pub const CFG9346: usize = 0x50;
    pub const PHYAR: usize = 0x60;
    pub const PHY_STATUS: usize = 0x6C;
    pub const TP_POLL_8125: usize = 0x90;
    pub const RX_MAX_SIZE: usize = 0xDA;
    pub const RDSAR_LO: usize = 0xE4;
    pub const RDSAR_HI: usize = 0xE8;
    pub const MTPS: usize = 0xEC;
    pub const INTR_MITI_RX_CH0: usize = 0x0A00;
    pub const INTR_MITI_TX_CH0: usize = 0x0A04;

    // `CHIP_CMD` (0x37) bits.
    pub const CR_TE: u8 = 1 << 2;
    pub const CR_RE: u8 = 1 << 3;
    pub const CR_RST: u8 = 1 << 4;

    // `CFG9346` (0x50) values.
    pub const CFG9346_LOCK: u8 = 0x00;
    pub const CFG9346_UNLOCK: u8 = 0xC0;

    // `TP_POLL_8125` (0x90) bits.
    pub const TP_POLL_NPQ: u8 = 1 << 0;

    // `PHYAR` (0x60) bits.
    pub const PHYAR_FLAG: u32 = 1 << 31;
    pub const PHYAR_REG_SHIFT: u32 = 16;
    pub const PHYAR_REG_MASK: u32 = 0x1F;
    pub const PHYAR_DATA_MASK: u32 = 0xFFFF;

    // `PHY_STATUS` (0x6C) bits (RTL8125/RTL8126 extended speed layout).
    pub const PHY_STS_FULL_DUP: u32 = 1 << 0;
    pub const PHY_STS_LINK: u32 = 1 << 1;
    pub const PHY_STS_10M: u32 = 1 << 2;
    pub const PHY_STS_100M: u32 = 1 << 3;
    pub const PHY_STS_1000M: u32 = 1 << 4;
    pub const PHY_STS_2500M: u32 = 1 << 10;
    pub const PHY_STS_5000M: u32 = 1 << 11;

    // `IMR0_8125` / `ISR0_8125` bits.
    pub const INTR_ROK: u32 = 1 << 0;
    pub const INTR_RER: u32 = 1 << 1;
    pub const INTR_TOK: u32 = 1 << 2;
    pub const INTR_TER: u32 = 1 << 3;
    pub const INTR_RX_OVERFLOW: u32 = 1 << 4;
    pub const INTR_LINK_CHG: u32 = 1 << 5;
}

/// Common descriptor control flags (`opts1`).
pub const DESC_OWN: u32 = 1 << 31;
pub const DESC_EOR: u32 = 1 << 30;
pub const DESC_FS: u32 = 1 << 29;
pub const DESC_LS: u32 = 1 << 28;

/// TX descriptor `opts1` bits (non-overlapping with common flags).
pub const TX_LGSEND_V4: u32 = 1 << 27;
pub const TX_LGSEND_V6: u32 = 1 << 26;
pub const TX_LEN_MASK: u32 = 0xFFFF;

/// TX descriptor `opts2` bits (non-overlapping layout).
pub const TX_VLAN_TAG_MASK: u32 = 0xFFFF;
pub const TX_VLAN_PRESENT: u32 = 1 << 16;
pub const TX_IPV6_CS: u32 = 1 << 17;
pub const TX_MSS_SHIFT: u32 = 18;
pub const TX_MSS_MASK: u32 = 0x7FF;
pub const TX_IPV4_CS: u32 = 1 << 29;
pub const TX_TCP_CS: u32 = 1 << 30;
pub const TX_UDP_CS: u32 = 1 << 31;

/// RX descriptor `opts1` bits.
pub const RX_ERR_SUMMARY: u32 = 1 << 21;
pub const RX_LEN_MASK: u32 = 0x3FFF;

/// RX descriptor `opts2` bits.
pub const RX_VLAN_TAG_MASK: u32 = 0xFFFF;
pub const RX_VLAN_PRESENT: u32 = 1 << 16;
pub const RX_IP_CS_OK: u32 = 1 << 17;
pub const RX_L4_CS_OK: u32 = 1 << 18;
pub const RX_PROTO_IPV4: u32 = 1 << 19;
pub const RX_PROTO_IPV6: u32 = 1 << 20;
pub const RX_PROTO_TCP: u32 = 1 << 21;
pub const RX_PROTO_UDP: u32 = 1 << 22;

/// Minimum supported IPv4 MTU.
pub const MIN_MTU: usize = 68;
/// Default Ethernet MTU.
pub const DEFAULT_MTU: usize = 1500;
/// Maximum jumbo frame MTU.
pub const MAX_MTU: usize = 9000;
/// Ethernet header (14B) + optional 802.1Q VLAN tag (4B).
pub const ETH_OVERHEAD_BYTES: usize = 18;
/// Upper bound on hardware `TX_MSS` (11-bit descriptor field).
pub const MAX_TSO_MSS: u16 = TX_MSS_MASK as u16;
/// Bounded poll limit waiting for `CR_RST` to clear.
pub const MAX_RESET_POLLS: u32 = 1000;

/// Synthetic container header magic for Moss's `request_firmware` validation contract.
///
/// This module does not contain or decode proprietary vendor firmware blobs.
pub const FW_MAGIC: [u8; 8] = *b"R8126FW\0";
pub const FW_HEADER_LEN: usize = 24;
pub const FW_FORMAT_VERSION: u16 = 1;
pub const FW_MAX_PAYLOAD_LEN: usize = 256 * 1024;

/// Errors returned by pure-safe RTL8126 state machines and validators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rtl8126Error {
    InvalidRingCapacity { capacity: usize },
    InvalidMtu { mtu: usize },
    ResetTimeout { polls: u32 },
    ResetNotPending,
    ResetInProgress,
    InvalidMdioRegister { reg: u8 },
    InvalidDmaAddress,
    EmptyFrame,
    FrameTooLarge { len: usize, max_len: usize },
    InvalidMss { mss: u16 },
    InvalidOffload,
    RingFull,
    RingEmpty,
    DescriptorOwnedByHardware,
    InvalidSlot { slot: usize },
    InvalidMsixVector { vector: u8 },
    Firmware(FirmwareError),
}

/// Errors produced by [`validate_firmware`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareError {
    TruncatedHeader { len: usize },
    BadMagic,
    UnsupportedVersion { version: u16 },
    ChipRevisionMismatch { expected: u16, actual: u16 },
    EmptyPayload,
    PayloadTooLarge { len: usize },
    LengthMismatch { declared: usize, actual: usize },
    ReservedNonZero,
    ChecksumMismatch { expected: u32, actual: u32 },
}

impl From<FirmwareError> for Rtl8126Error {
    fn from(err: FirmwareError) -> Self {
        Self::Firmware(err)
    }
}

/// Negotiated Ethernet link speed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LinkSpeed {
    Speed100M,
    Speed1G,
    Speed2500M,
    Speed5G,
}

impl LinkSpeed {
    /// Returns the speed in Mbit/s.
    #[must_use]
    pub const fn mbps(self) -> u32 {
        match self {
            Self::Speed100M => 100,
            Self::Speed1G => 1000,
            Self::Speed2500M => 2500,
            Self::Speed5G => 5000,
        }
    }
}

/// Link duplex mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Duplex {
    Half,
    Full,
}

/// Auto-negotiation capability advertisement bitmask (`5G`/`2.5G`/`1G`/`100M`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoNegCaps(u8);

impl AutoNegCaps {
    pub const ADV_100M: u8 = 1 << 0;
    pub const ADV_1G: u8 = 1 << 1;
    pub const ADV_2500M: u8 = 1 << 2;
    pub const ADV_5G: u8 = 1 << 3;

    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & (Self::ADV_100M | Self::ADV_1G | Self::ADV_2500M | Self::ADV_5G))
    }

    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Advertises all RTL8126 speeds (`5G`, `2.5G`, `1G`, `100M`).
    #[must_use]
    pub const fn default_5g() -> Self {
        Self(Self::ADV_100M | Self::ADV_1G | Self::ADV_2500M | Self::ADV_5G)
    }

    /// Resolves the highest mutually advertised link speed.
    #[must_use]
    pub const fn negotiate(self, partner: Self) -> Option<LinkSpeed> {
        let common = self.0 & partner.0;
        if common & Self::ADV_5G != 0 {
            Some(LinkSpeed::Speed5G)
        } else if common & Self::ADV_2500M != 0 {
            Some(LinkSpeed::Speed2500M)
        } else if common & Self::ADV_1G != 0 {
            Some(LinkSpeed::Speed1G)
        } else if common & Self::ADV_100M != 0 {
            Some(LinkSpeed::Speed100M)
        } else {
            None
        }
    }
}

/// Decoded contents of the `PHY_STATUS` (`0x6C`) register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhyStatus {
    pub link_up: bool,
    pub speed: Option<LinkSpeed>,
    pub duplex: Duplex,
}

/// Decodes a raw `PHY_STATUS` register snapshot.
#[must_use]
pub const fn decode_phy_status(raw: u32) -> PhyStatus {
    let link_up = raw & regs::PHY_STS_LINK != 0;
    let duplex = if raw & regs::PHY_STS_FULL_DUP != 0 {
        Duplex::Full
    } else {
        Duplex::Half
    };
    let speed = if !link_up {
        None
    } else if raw & regs::PHY_STS_5000M != 0 {
        Some(LinkSpeed::Speed5G)
    } else if raw & regs::PHY_STS_2500M != 0 {
        Some(LinkSpeed::Speed2500M)
    } else if raw & regs::PHY_STS_1000M != 0 {
        Some(LinkSpeed::Speed1G)
    } else if raw & regs::PHY_STS_100M != 0 {
        Some(LinkSpeed::Speed100M)
    } else {
        None
    };
    PhyStatus {
        link_up,
        speed,
        duplex,
    }
}

/// Link-state transition emitted when PHY state changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkEvent {
    Up { speed: LinkSpeed, duplex: Duplex },
    Down,
}

/// Tracks PHY link state and emits transition events on change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinkStateTracker {
    current: Option<(LinkSpeed, Duplex)>,
}

impl LinkStateTracker {
    #[must_use]
    pub const fn new() -> Self {
        Self { current: None }
    }

    #[must_use]
    pub const fn current(&self) -> Option<(LinkSpeed, Duplex)> {
        self.current
    }

    /// Applies a decoded `PHY_STATUS` reading and returns any transition event.
    pub fn update(&mut self, status: PhyStatus) -> Option<LinkEvent> {
        let next = match (status.link_up, status.speed) {
            (true, Some(speed)) => Some((speed, status.duplex)),
            _ => None,
        };
        if next == self.current {
            return None;
        }
        self.current = next;
        Some(match next {
            Some((speed, duplex)) => LinkEvent::Up { speed, duplex },
            None => LinkEvent::Down,
        })
    }

    /// Clears link state during chip reset, emitting `Down` if it was up.
    pub fn reset(&mut self) -> Option<LinkEvent> {
        self.current.take().map(|_| LinkEvent::Down)
    }
}

/// Encodes an MDIO read transaction for `PHYAR` (`0x60`).
pub const fn encode_phyar_read(reg: u8) -> Result<u32, Rtl8126Error> {
    if reg as u32 > regs::PHYAR_REG_MASK {
        return Err(Rtl8126Error::InvalidMdioRegister { reg });
    }
    Ok((reg as u32) << regs::PHYAR_REG_SHIFT)
}

/// Encodes an MDIO write transaction for `PHYAR` (`0x60`).
pub const fn encode_phyar_write(reg: u8, data: u16) -> Result<u32, Rtl8126Error> {
    if reg as u32 > regs::PHYAR_REG_MASK {
        return Err(Rtl8126Error::InvalidMdioRegister { reg });
    }
    Ok(regs::PHYAR_FLAG | ((reg as u32) << regs::PHYAR_REG_SHIFT) | (data as u32))
}

/// Decodes a completed MDIO read from `PHYAR` (`Some` once `PHYAR_FLAG` sets).
#[must_use]
pub const fn decode_phyar_read(raw: u32) -> Option<u16> {
    if raw & regs::PHYAR_FLAG != 0 {
        Some((raw & regs::PHYAR_DATA_MASK) as u16)
    } else {
        None
    }
}

/// Returns `true` when hardware has cleared `PHYAR_FLAG` after an MDIO write.
#[must_use]
pub const fn phyar_write_complete(raw: u32) -> bool {
    raw & regs::PHYAR_FLAG == 0
}

/// Validated firmware container view returned by [`validate_firmware`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedFirmware<'a> {
    pub format_version: u16,
    pub chip_rev: u16,
    pub crc32: u32,
    pub payload: &'a [u8],
}

/// Computes standard IEEE 802.3 CRC-32 without heap allocation or tables.
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Validates a firmware image container under the `request_firmware` contract.
///
/// Header layout (24 bytes, little-endian):
/// - `0..8`: magic (`R8126FW\0`)
/// - `8..10`: format version (`1`)
/// - `10..12`: target chip revision
/// - `12..16`: payload length in bytes
/// - `16..20`: IEEE 802.3 CRC-32 of payload
/// - `20..24`: reserved (must be zero)
pub fn validate_firmware(
    image: &[u8],
    expected_chip_rev: u16,
) -> Result<ValidatedFirmware<'_>, FirmwareError> {
    if image.len() < FW_HEADER_LEN {
        return Err(FirmwareError::TruncatedHeader { len: image.len() });
    }
    if image[0..8] != FW_MAGIC {
        return Err(FirmwareError::BadMagic);
    }
    let format_version = u16::from_le_bytes([image[8], image[9]]);
    if format_version != FW_FORMAT_VERSION {
        return Err(FirmwareError::UnsupportedVersion {
            version: format_version,
        });
    }
    let chip_rev = u16::from_le_bytes([image[10], image[11]]);
    if chip_rev != expected_chip_rev {
        return Err(FirmwareError::ChipRevisionMismatch {
            expected: expected_chip_rev,
            actual: chip_rev,
        });
    }
    let declared_len = u32::from_le_bytes([image[12], image[13], image[14], image[15]]) as usize;
    if declared_len == 0 {
        return Err(FirmwareError::EmptyPayload);
    }
    if declared_len > FW_MAX_PAYLOAD_LEN {
        return Err(FirmwareError::PayloadTooLarge { len: declared_len });
    }
    let expected_crc = u32::from_le_bytes([image[16], image[17], image[18], image[19]]);
    let reserved = u32::from_le_bytes([image[20], image[21], image[22], image[23]]);
    if reserved != 0 {
        return Err(FirmwareError::ReservedNonZero);
    }
    let payload = &image[FW_HEADER_LEN..];
    if payload.len() != declared_len {
        return Err(FirmwareError::LengthMismatch {
            declared: declared_len,
            actual: payload.len(),
        });
    }
    let actual_crc = crc32_ieee(payload);
    if actual_crc != expected_crc {
        return Err(FirmwareError::ChecksumMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }
    Ok(ValidatedFirmware {
        format_version,
        chip_rev,
        crc32: actual_crc,
        payload,
    })
}

/// 16-byte RTL8126 hardware descriptor (`opts1`, `opts2`, 64-bit DMA `addr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct HwDesc {
    pub opts1: u32,
    pub opts2: u32,
    pub addr: u64,
}

impl HwDesc {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            opts1: 0,
            opts2: 0,
            addr: 0,
        }
    }

    #[must_use]
    pub const fn is_owned(&self) -> bool {
        self.opts1 & DESC_OWN != 0
    }

    #[must_use]
    pub const fn is_eor(&self) -> bool {
        self.opts1 & DESC_EOR != 0
    }

    #[must_use]
    pub const fn addr_lo(&self) -> u32 {
        self.addr as u32
    }

    #[must_use]
    pub const fn addr_hi(&self) -> u32 {
        (self.addr >> 32) as u32
    }

    /// Serializes the descriptor into little-endian wire order.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; 16] {
        let o1 = self.opts1.to_le_bytes();
        let o2 = self.opts2.to_le_bytes();
        let a = self.addr.to_le_bytes();
        [
            o1[0], o1[1], o1[2], o1[3], o2[0], o2[1], o2[2], o2[3], a[0], a[1], a[2], a[3], a[4],
            a[5], a[6], a[7],
        ]
    }

    /// Decodes a little-endian 16-byte wire descriptor.
    #[must_use]
    pub const fn from_le_bytes(b: [u8; 16]) -> Self {
        Self {
            opts1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            opts2: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            addr: u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        }
    }
}

/// TX checksum, TSO, and VLAN offload configuration for a packet descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxOffload {
    pub ipv4_csum: bool,
    pub ipv6_csum: bool,
    pub tcp_csum: bool,
    pub udp_csum: bool,
    pub tso_v4: bool,
    pub tso_v6: bool,
    pub mss: u16,
    pub vlan_tag: Option<u16>,
}

/// Validates and encodes TX offload flags into `(opts1_extra, opts2)`.
pub const fn encode_tx_offload(offload: TxOffload) -> Result<(u32, u32), Rtl8126Error> {
    if offload.tso_v4 && offload.tso_v6 {
        return Err(Rtl8126Error::InvalidOffload);
    }
    if offload.tcp_csum && offload.udp_csum {
        return Err(Rtl8126Error::InvalidOffload);
    }
    let mut opts1 = 0u32;
    let mut opts2 = 0u32;
    if offload.tso_v4 || offload.tso_v6 {
        if offload.mss == 0 || offload.mss > MAX_TSO_MSS {
            return Err(Rtl8126Error::InvalidMss { mss: offload.mss });
        }
        if offload.udp_csum {
            return Err(Rtl8126Error::InvalidOffload);
        }
        opts1 |= if offload.tso_v4 {
            TX_LGSEND_V4
        } else {
            TX_LGSEND_V6
        };
        opts2 |= (offload.mss as u32) << TX_MSS_SHIFT;
    } else if offload.mss != 0 {
        return Err(Rtl8126Error::InvalidMss { mss: offload.mss });
    }
    if offload.ipv4_csum {
        opts2 |= TX_IPV4_CS;
    }
    if offload.ipv6_csum {
        opts2 |= TX_IPV6_CS;
    }
    if offload.tcp_csum {
        opts2 |= TX_TCP_CS;
    }
    if offload.udp_csum {
        opts2 |= TX_UDP_CS;
    }
    if let Some(tag) = offload.vlan_tag {
        opts2 |= TX_VLAN_PRESENT | (tag as u32 & TX_VLAN_TAG_MASK);
    }
    Ok((opts1, opts2))
}

/// Decodes TX offload flags from descriptor `(opts1, opts2)`.
#[must_use]
pub const fn decode_tx_offload(opts1: u32, opts2: u32) -> TxOffload {
    TxOffload {
        ipv4_csum: opts2 & TX_IPV4_CS != 0,
        ipv6_csum: opts2 & TX_IPV6_CS != 0,
        tcp_csum: opts2 & TX_TCP_CS != 0,
        udp_csum: opts2 & TX_UDP_CS != 0,
        tso_v4: opts1 & TX_LGSEND_V4 != 0,
        tso_v6: opts1 & TX_LGSEND_V6 != 0,
        mss: ((opts2 >> TX_MSS_SHIFT) & TX_MSS_MASK) as u16,
        vlan_tag: if opts2 & TX_VLAN_PRESENT != 0 {
            Some((opts2 & TX_VLAN_TAG_MASK) as u16)
        } else {
            None
        },
    }
}

/// Decoded RX checksum, protocol, and VLAN status from `opts1`/`opts2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RxOffloadResult {
    pub error: bool,
    pub ip_csum_ok: bool,
    pub l4_csum_ok: bool,
    pub is_ipv4: bool,
    pub is_ipv6: bool,
    pub is_tcp: bool,
    pub is_udp: bool,
    pub vlan_tag: Option<u16>,
}

impl RxOffloadResult {
    #[must_use]
    pub const fn to_opts2(self) -> u32 {
        let mut opts2 = 0u32;
        if self.ip_csum_ok {
            opts2 |= RX_IP_CS_OK;
        }
        if self.l4_csum_ok {
            opts2 |= RX_L4_CS_OK;
        }
        if self.is_ipv4 {
            opts2 |= RX_PROTO_IPV4;
        }
        if self.is_ipv6 {
            opts2 |= RX_PROTO_IPV6;
        }
        if self.is_tcp {
            opts2 |= RX_PROTO_TCP;
        }
        if self.is_udp {
            opts2 |= RX_PROTO_UDP;
        }
        if let Some(tag) = self.vlan_tag {
            opts2 |= RX_VLAN_PRESENT | (tag as u32 & RX_VLAN_TAG_MASK);
        }
        opts2
    }

    #[must_use]
    pub const fn from_opts(opts1: u32, opts2: u32) -> Self {
        Self {
            error: opts1 & RX_ERR_SUMMARY != 0,
            ip_csum_ok: opts2 & RX_IP_CS_OK != 0,
            l4_csum_ok: opts2 & RX_L4_CS_OK != 0,
            is_ipv4: opts2 & RX_PROTO_IPV4 != 0,
            is_ipv6: opts2 & RX_PROTO_IPV6 != 0,
            is_tcp: opts2 & RX_PROTO_TCP != 0,
            is_udp: opts2 & RX_PROTO_UDP != 0,
            vlan_tag: if opts2 & RX_VLAN_PRESENT != 0 {
                Some((opts2 & RX_VLAN_TAG_MASK) as u16)
            } else {
                None
            },
        }
    }
}

/// Receive Side Scaling (RSS) hash classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RssHashType {
    #[default]
    None,
    Ipv4,
    Ipv4Tcp,
    Ipv4Udp,
    Ipv6,
    Ipv6Tcp,
    Ipv6Udp,
}

/// Completed TX descriptor returned by [`TxRing::complete_one`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxCompletion {
    pub slot: usize,
    pub dma_addr: u64,
    pub len: usize,
    pub offload: TxOffload,
}

/// Completed RX descriptor returned by [`RxRing::poll_one`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxCompletion {
    pub slot: usize,
    pub dma_addr: u64,
    pub len: usize,
    pub first_seg: bool,
    pub last_seg: bool,
    pub offload: RxOffloadResult,
    pub rss_hash: u32,
    pub rss_type: RssHashType,
}

/// Summary returned when chip reset finishes cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetReport {
    pub polls: u32,
    pub tx_reclaimed: usize,
    pub rx_reclaimed: usize,
}

/// MSI-X vector identity for a queue or link-change event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsixVector {
    TxQueue(u8),
    RxQueue(u8),
    LinkChange,
}

/// Per-vector MSI-X mask and pending state machine for `Q` TX/RX queue pairs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsixState<const Q: usize> {
    tx_masked: [bool; Q],
    tx_pending: [bool; Q],
    rx_masked: [bool; Q],
    rx_pending: [bool; Q],
    link_masked: bool,
    link_pending: bool,
}

impl<const Q: usize> MsixState<Q> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tx_masked: [true; Q],
            tx_pending: [false; Q],
            rx_masked: [true; Q],
            rx_pending: [false; Q],
            link_masked: true,
            link_pending: false,
        }
    }

    pub fn set_masked(&mut self, vec: MsixVector, masked: bool) -> Result<(), Rtl8126Error> {
        match vec {
            MsixVector::TxQueue(q) if (q as usize) < Q => self.tx_masked[q as usize] = masked,
            MsixVector::RxQueue(q) if (q as usize) < Q => self.rx_masked[q as usize] = masked,
            MsixVector::LinkChange => self.link_masked = masked,
            MsixVector::TxQueue(q) | MsixVector::RxQueue(q) => {
                return Err(Rtl8126Error::InvalidMsixVector { vector: q });
            }
        }
        Ok(())
    }

    /// Raises an interrupt event; returns `true` if the vector is unmasked.
    pub fn raise(&mut self, vec: MsixVector) -> Result<bool, Rtl8126Error> {
        match vec {
            MsixVector::TxQueue(q) if (q as usize) < Q => {
                self.tx_pending[q as usize] = true;
                Ok(!self.tx_masked[q as usize])
            }
            MsixVector::RxQueue(q) if (q as usize) < Q => {
                self.rx_pending[q as usize] = true;
                Ok(!self.rx_masked[q as usize])
            }
            MsixVector::LinkChange => {
                self.link_pending = true;
                Ok(!self.link_masked)
            }
            MsixVector::TxQueue(q) | MsixVector::RxQueue(q) => {
                Err(Rtl8126Error::InvalidMsixVector { vector: q })
            }
        }
    }

    /// Acknowledges and clears a pending vector, returning whether it was set.
    pub fn ack(&mut self, vec: MsixVector) -> Result<bool, Rtl8126Error> {
        let was_pending = match vec {
            MsixVector::TxQueue(q) if (q as usize) < Q => {
                core::mem::replace(&mut self.tx_pending[q as usize], false)
            }
            MsixVector::RxQueue(q) if (q as usize) < Q => {
                core::mem::replace(&mut self.rx_pending[q as usize], false)
            }
            MsixVector::LinkChange => core::mem::replace(&mut self.link_pending, false),
            MsixVector::TxQueue(q) | MsixVector::RxQueue(q) => {
                return Err(Rtl8126Error::InvalidMsixVector { vector: q });
            }
        };
        Ok(was_pending)
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

impl<const Q: usize> Default for MsixState<Q> {
    fn default() -> Self {
        Self::new()
    }
}

const fn validate_mtu(mtu: usize) -> Result<(), Rtl8126Error> {
    if mtu < MIN_MTU || mtu > MAX_MTU {
        Err(Rtl8126Error::InvalidMtu { mtu })
    } else {
        Ok(())
    }
}

const fn validate_ring_cap<const N: usize>() -> Result<(), Rtl8126Error> {
    if N < 2 || !N.is_power_of_two() {
        Err(Rtl8126Error::InvalidRingCapacity { capacity: N })
    } else {
        Ok(())
    }
}

/// Pure-safe TX descriptor ring state machine with `EOR` wrap handling.
#[derive(Debug, Clone)]
pub struct TxRing<const N: usize> {
    descs: [HwDesc; N],
    producer: usize,
    consumer: usize,
    in_flight: usize,
    mtu: usize,
    pub total_submitted: u64,
    pub total_completed: u64,
    pub wrap_count: u64,
}

impl<const N: usize> TxRing<N> {
    pub fn new(mtu: usize) -> Result<Self, Rtl8126Error> {
        validate_ring_cap::<N>()?;
        validate_mtu(mtu)?;
        let mut descs = [HwDesc::empty(); N];
        descs[N - 1].opts1 = DESC_EOR;
        Ok(Self {
            descs,
            producer: 0,
            consumer: 0,
            in_flight: 0,
            mtu,
            total_submitted: 0,
            total_completed: 0,
            wrap_count: 0,
        })
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    #[must_use]
    pub const fn producer(&self) -> usize {
        self.producer
    }

    #[must_use]
    pub const fn consumer(&self) -> usize {
        self.consumer
    }

    #[must_use]
    pub const fn in_flight(&self) -> usize {
        self.in_flight
    }

    #[must_use]
    pub const fn mtu(&self) -> usize {
        self.mtu
    }

    #[must_use]
    pub const fn descriptor(&self, slot: usize) -> Option<HwDesc> {
        if slot < N {
            Some(self.descs[slot])
        } else {
            None
        }
    }

    /// Submits a single-segment TX descriptor with optional offload flags.
    pub fn submit(
        &mut self,
        dma_addr: u64,
        len: usize,
        offload: TxOffload,
    ) -> Result<usize, Rtl8126Error> {
        if self.in_flight >= N {
            return Err(Rtl8126Error::RingFull);
        }
        if dma_addr == 0 {
            return Err(Rtl8126Error::InvalidDmaAddress);
        }
        if len == 0 {
            return Err(Rtl8126Error::EmptyFrame);
        }
        let is_tso = offload.tso_v4 || offload.tso_v6;
        let max_len = if is_tso {
            TX_LEN_MASK as usize
        } else {
            self.mtu + ETH_OVERHEAD_BYTES
        };
        if len > max_len {
            return Err(Rtl8126Error::FrameTooLarge { len, max_len });
        }
        let (offload_o1, offload_o2) = encode_tx_offload(offload)?;

        let slot = self.producer;
        let eor = if slot == N - 1 { DESC_EOR } else { 0 };
        self.descs[slot] = HwDesc {
            opts1: DESC_OWN | eor | DESC_FS | DESC_LS | offload_o1 | (len as u32 & TX_LEN_MASK),
            opts2: offload_o2,
            addr: dma_addr,
        };
        if slot == N - 1 {
            self.producer = 0;
            self.wrap_count = self.wrap_count.saturating_add(1);
        } else {
            self.producer += 1;
        }
        self.in_flight += 1;
        self.total_submitted = self.total_submitted.saturating_add(1);
        Ok(slot)
    }

    /// Marks an in-flight slot complete (clears `OWN`), modeling hardware writeback.
    pub fn mark_hw_complete(&mut self, slot: usize) -> Result<(), Rtl8126Error> {
        if slot >= N {
            return Err(Rtl8126Error::InvalidSlot { slot });
        }
        if !self.descs[slot].is_owned() {
            return Err(Rtl8126Error::RingEmpty);
        }
        self.descs[slot].opts1 &= !DESC_OWN;
        Ok(())
    }

    /// Reclaims the next completed descriptor at `consumer`.
    pub fn complete_one(&mut self) -> Result<Option<TxCompletion>, Rtl8126Error> {
        if self.in_flight == 0 {
            return Ok(None);
        }
        let slot = self.consumer;
        let desc = self.descs[slot];
        if desc.is_owned() {
            return Ok(None);
        }
        let completion = TxCompletion {
            slot,
            dma_addr: desc.addr,
            len: (desc.opts1 & TX_LEN_MASK) as usize,
            offload: decode_tx_offload(desc.opts1, desc.opts2),
        };
        let eor = if slot == N - 1 { DESC_EOR } else { 0 };
        self.descs[slot] = HwDesc {
            opts1: eor,
            opts2: 0,
            addr: 0,
        };
        self.consumer = if slot == N - 1 { 0 } else { slot + 1 };
        self.in_flight -= 1;
        self.total_completed = self.total_completed.saturating_add(1);
        Ok(Some(completion))
    }

    /// Reclaims all in-flight descriptors with zero leak and restores `EOR`.
    pub fn reset(&mut self) -> usize {
        let reclaimed = self.in_flight;
        self.descs = [HwDesc::empty(); N];
        self.descs[N - 1].opts1 = DESC_EOR;
        self.producer = 0;
        self.consumer = 0;
        self.in_flight = 0;
        reclaimed
    }
}

/// Per-slot RSS writeback metadata tracked alongside the 16-byte RX descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct RxRssMeta {
    hash: u32,
    hash_type: RssHashType,
}

/// Pure-safe RX descriptor ring state machine with `EOR` wrap and RSS metadata.
#[derive(Debug, Clone)]
pub struct RxRing<const N: usize> {
    descs: [HwDesc; N],
    rss: [RxRssMeta; N],
    producer: usize,
    consumer: usize,
    in_flight: usize,
    mtu: usize,
    pub total_posted: u64,
    pub total_received: u64,
    pub wrap_count: u64,
}

impl<const N: usize> RxRing<N> {
    pub fn new(mtu: usize) -> Result<Self, Rtl8126Error> {
        validate_ring_cap::<N>()?;
        validate_mtu(mtu)?;
        let mut descs = [HwDesc::empty(); N];
        descs[N - 1].opts1 = DESC_EOR;
        Ok(Self {
            descs,
            rss: [RxRssMeta::default(); N],
            producer: 0,
            consumer: 0,
            in_flight: 0,
            mtu,
            total_posted: 0,
            total_received: 0,
            wrap_count: 0,
        })
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    #[must_use]
    pub const fn producer(&self) -> usize {
        self.producer
    }

    #[must_use]
    pub const fn consumer(&self) -> usize {
        self.consumer
    }

    #[must_use]
    pub const fn in_flight(&self) -> usize {
        self.in_flight
    }

    #[must_use]
    pub const fn mtu(&self) -> usize {
        self.mtu
    }

    #[must_use]
    pub const fn descriptor(&self, slot: usize) -> Option<HwDesc> {
        if slot < N {
            Some(self.descs[slot])
        } else {
            None
        }
    }

    /// Posts an empty DMA receive buffer to the next slot owned by hardware.
    pub fn post_buffer(&mut self, dma_addr: u64, buf_len: usize) -> Result<usize, Rtl8126Error> {
        if self.in_flight >= N {
            return Err(Rtl8126Error::RingFull);
        }
        if dma_addr == 0 {
            return Err(Rtl8126Error::InvalidDmaAddress);
        }
        if buf_len == 0 {
            return Err(Rtl8126Error::EmptyFrame);
        }
        let max_len = RX_LEN_MASK as usize;
        if buf_len > max_len {
            return Err(Rtl8126Error::FrameTooLarge {
                len: buf_len,
                max_len,
            });
        }

        let slot = self.producer;
        let eor = if slot == N - 1 { DESC_EOR } else { 0 };
        self.descs[slot] = HwDesc {
            opts1: DESC_OWN | eor | (buf_len as u32 & RX_LEN_MASK),
            opts2: 0,
            addr: dma_addr,
        };
        self.rss[slot] = RxRssMeta::default();
        if slot == N - 1 {
            self.producer = 0;
            self.wrap_count = self.wrap_count.saturating_add(1);
        } else {
            self.producer += 1;
        }
        self.in_flight += 1;
        self.total_posted = self.total_posted.saturating_add(1);
        Ok(slot)
    }

    /// Models hardware DMA delivery into an `OWN`ed RX slot with checksum/RSS metadata.
    pub fn hw_deliver(
        &mut self,
        slot: usize,
        frame_len: usize,
        offload: RxOffloadResult,
        rss_hash: u32,
        rss_type: RssHashType,
    ) -> Result<(), Rtl8126Error> {
        if slot >= N {
            return Err(Rtl8126Error::InvalidSlot { slot });
        }
        if !self.descs[slot].is_owned() {
            return Err(Rtl8126Error::RingEmpty);
        }
        if frame_len == 0 {
            return Err(Rtl8126Error::EmptyFrame);
        }
        let buf_len = (self.descs[slot].opts1 & RX_LEN_MASK) as usize;
        if frame_len > buf_len {
            return Err(Rtl8126Error::FrameTooLarge {
                len: frame_len,
                max_len: buf_len,
            });
        }
        let eor = self.descs[slot].opts1 & DESC_EOR;
        let err_bit = if offload.error { RX_ERR_SUMMARY } else { 0 };
        self.descs[slot].opts1 =
            eor | DESC_FS | DESC_LS | err_bit | (frame_len as u32 & RX_LEN_MASK);
        self.descs[slot].opts2 = offload.to_opts2();
        self.rss[slot] = RxRssMeta {
            hash: rss_hash,
            hash_type: rss_type,
        };
        Ok(())
    }

    /// Polls the next completed RX descriptor at `consumer`.
    ///
    /// Oversized frames are rejected with `FrameTooLarge` while still
    /// reclaiming the descriptor slot so no buffer leaks.
    pub fn poll_one(&mut self) -> Result<Option<RxCompletion>, Rtl8126Error> {
        if self.in_flight == 0 {
            return Ok(None);
        }
        let slot = self.consumer;
        let desc = self.descs[slot];
        if desc.is_owned() {
            return Ok(None);
        }
        let rss = self.rss[slot];
        let len = (desc.opts1 & RX_LEN_MASK) as usize;
        let max_len = self.mtu + ETH_OVERHEAD_BYTES;
        let completion = RxCompletion {
            slot,
            dma_addr: desc.addr,
            len,
            first_seg: desc.opts1 & DESC_FS != 0,
            last_seg: desc.opts1 & DESC_LS != 0,
            offload: RxOffloadResult::from_opts(desc.opts1, desc.opts2),
            rss_hash: rss.hash,
            rss_type: rss.hash_type,
        };

        let eor = if slot == N - 1 { DESC_EOR } else { 0 };
        self.descs[slot] = HwDesc {
            opts1: eor,
            opts2: 0,
            addr: 0,
        };
        self.rss[slot] = RxRssMeta::default();
        self.consumer = if slot == N - 1 { 0 } else { slot + 1 };
        self.in_flight -= 1;

        if len > max_len {
            return Err(Rtl8126Error::FrameTooLarge { len, max_len });
        }
        self.total_received = self.total_received.saturating_add(1);
        Ok(Some(completion))
    }

    /// Reclaims all posted/completed descriptors with zero leak and restores `EOR`.
    pub fn reset(&mut self) -> usize {
        let reclaimed = self.in_flight;
        self.descs = [HwDesc::empty(); N];
        self.descs[N - 1].opts1 = DESC_EOR;
        self.rss = [RxRssMeta::default(); N];
        self.producer = 0;
        self.consumer = 0;
        self.in_flight = 0;
        reclaimed
    }
}

/// Chip reset lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetState {
    Idle,
    Pending { polls: u32 },
    Complete,
}

/// Combined pure-safe controller model for a single RTL8126 queue pair.
#[derive(Debug, Clone)]
pub struct Rtl8126Core<const TX_N: usize, const RX_N: usize, const Q: usize = 1> {
    pub tx: TxRing<TX_N>,
    pub rx: RxRing<RX_N>,
    pub msix: MsixState<Q>,
    pub link: LinkStateTracker,
    pub advertised: AutoNegCaps,
    reset_state: ResetState,
}

impl<const TX_N: usize, const RX_N: usize, const Q: usize> Rtl8126Core<TX_N, RX_N, Q> {
    pub fn new(mtu: usize) -> Result<Self, Rtl8126Error> {
        Ok(Self {
            tx: TxRing::new(mtu)?,
            rx: RxRing::new(mtu)?,
            msix: MsixState::new(),
            link: LinkStateTracker::new(),
            advertised: AutoNegCaps::default_5g(),
            reset_state: ResetState::Idle,
        })
    }

    #[must_use]
    pub const fn reset_state(&self) -> ResetState {
        self.reset_state
    }

    /// Starts a chip reset and returns the `CHIP_CMD` byte to write (`CR_RST`).
    pub fn begin_reset(&mut self) -> u8 {
        self.reset_state = ResetState::Pending { polls: 0 };
        regs::CR_RST
    }

    /// Polls `CHIP_CMD` until `CR_RST` clears or `MAX_RESET_POLLS` is reached.
    ///
    /// On completion, both rings, MSI-X state, and link state are reset cleanly
    /// with zero leaked descriptors.
    pub fn poll_reset(&mut self, chip_cmd: u8) -> Result<Option<ResetReport>, Rtl8126Error> {
        let ResetState::Pending { mut polls } = self.reset_state else {
            return Err(Rtl8126Error::ResetNotPending);
        };
        polls = polls.saturating_add(1);
        if chip_cmd & regs::CR_RST != 0 {
            if polls >= MAX_RESET_POLLS {
                self.reset_state = ResetState::Idle;
                return Err(Rtl8126Error::ResetTimeout { polls });
            }
            self.reset_state = ResetState::Pending { polls };
            return Ok(None);
        }
        let tx_reclaimed = self.tx.reset();
        let rx_reclaimed = self.rx.reset();
        self.msix.reset();
        let _ = self.link.reset();
        self.reset_state = ResetState::Complete;
        Ok(Some(ResetReport {
            polls,
            tx_reclaimed,
            rx_reclaimed,
        }))
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    const MOCK_POOL_SLOTS: usize = 8;
    const MOCK_BUF_SIZE: usize = 2048;

    #[derive(Clone)]
    struct MockDmaPool {
        base_addr: u64,
        bufs: [[u8; MOCK_BUF_SIZE]; MOCK_POOL_SLOTS],
        lens: [usize; MOCK_POOL_SLOTS],
    }

    impl MockDmaPool {
        const fn new(base_addr: u64) -> Self {
            Self {
                base_addr,
                bufs: [[0u8; MOCK_BUF_SIZE]; MOCK_POOL_SLOTS],
                lens: [0usize; MOCK_POOL_SLOTS],
            }
        }

        const fn addr_of(&self, idx: usize) -> u64 {
            self.base_addr + (idx * MOCK_BUF_SIZE) as u64
        }

        fn idx_of(&self, addr: u64) -> usize {
            ((addr - self.base_addr) as usize) / MOCK_BUF_SIZE
        }

        fn write_frame(&mut self, idx: usize, data: &[u8]) {
            self.bufs[idx][..data.len()].copy_from_slice(data);
            self.lens[idx] = data.len();
        }

        fn read_frame(&self, addr: u64, len: usize) -> &[u8] {
            let idx = self.idx_of(addr);
            &self.bufs[idx][..len]
        }
    }

    fn build_fw_image(chip_rev: u16, payload: &[u8], out: &mut [u8]) -> usize {
        let total = FW_HEADER_LEN + payload.len();
        out[0..8].copy_from_slice(&FW_MAGIC);
        out[8..10].copy_from_slice(&FW_FORMAT_VERSION.to_le_bytes());
        out[10..12].copy_from_slice(&chip_rev.to_le_bytes());
        out[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        out[16..20].copy_from_slice(&crc32_ieee(payload).to_le_bytes());
        out[20..24].copy_from_slice(&0u32.to_le_bytes());
        out[FW_HEADER_LEN..total].copy_from_slice(payload);
        total
    }

    #[test]
    fn device_ids_match_realtek_and_asrock() {
        assert!(is_rtl8126_device(0x10EC, 0x8126));
        assert!(!is_rtl8126_device(0x10EC, 0x8125));
        assert!(!is_rtl8126_device(0x8086, 0x8126));
        assert!(is_asrock_rtl8126(0x1849, 0x8126));
        assert!(!is_asrock_rtl8126(0x1849, 0x8125));
    }

    #[test]
    fn tx_rx_packet_round_trip_mock_dma() {
        let mut core = Rtl8126Core::<4, 4, 2>::new(DEFAULT_MTU).unwrap();
        let mut tx_pool = MockDmaPool::new(0x1_0000_0000);
        let mut rx_pool = MockDmaPool::new(0x2_0000_0000);

        let frame = b"\xff\xff\xff\xff\xff\xff\x02\x11\x22\x33\x44\x55\x08\x00hello-5gbe!";
        tx_pool.write_frame(0, frame);

        let tx_slot = core
            .tx
            .submit(
                tx_pool.addr_of(0),
                frame.len(),
                TxOffload {
                    ipv4_csum: true,
                    tcp_csum: true,
                    ..TxOffload::default()
                },
            )
            .unwrap();
        let rx_slot = core.rx.post_buffer(rx_pool.addr_of(0), 1536).unwrap();

        // Simulate hardware loopback DMA transfer.
        let tx_desc = core.tx.descriptor(tx_slot).unwrap();
        let wire_bytes = tx_desc.to_le_bytes();
        let decoded_desc = HwDesc::from_le_bytes(wire_bytes);
        assert_eq!(decoded_desc, tx_desc);
        assert_eq!(decoded_desc.addr_hi(), 1);
        assert_eq!(decoded_desc.addr_lo(), 0);

        let tx_data = tx_pool.read_frame(
            decoded_desc.addr,
            (decoded_desc.opts1 & TX_LEN_MASK) as usize,
        );
        rx_pool.write_frame(0, tx_data);

        core.tx.mark_hw_complete(tx_slot).unwrap();
        core.rx
            .hw_deliver(
                rx_slot,
                tx_data.len(),
                RxOffloadResult {
                    ip_csum_ok: true,
                    l4_csum_ok: true,
                    is_ipv4: true,
                    is_tcp: true,
                    ..RxOffloadResult::default()
                },
                0xCAFE_BABE,
                RssHashType::Ipv4Tcp,
            )
            .unwrap();

        core.msix.set_masked(MsixVector::TxQueue(0), false).unwrap();
        core.msix.set_masked(MsixVector::RxQueue(0), false).unwrap();
        assert!(core.msix.raise(MsixVector::TxQueue(0)).unwrap());
        assert!(core.msix.raise(MsixVector::RxQueue(0)).unwrap());
        assert!(core.msix.ack(MsixVector::TxQueue(0)).unwrap());
        assert!(core.msix.ack(MsixVector::RxQueue(0)).unwrap());

        let tx_done = core.tx.complete_one().unwrap().unwrap();
        assert_eq!(tx_done.slot, tx_slot);
        assert_eq!(tx_done.dma_addr, tx_pool.addr_of(0));
        assert!(tx_done.offload.ipv4_csum && tx_done.offload.tcp_csum);

        let rx_done = core.rx.poll_one().unwrap().unwrap();
        assert_eq!(rx_done.slot, rx_slot);
        assert_eq!(rx_done.rss_hash, 0xCAFE_BABE);
        assert_eq!(rx_done.rss_type, RssHashType::Ipv4Tcp);
        assert!(rx_done.first_seg && rx_done.last_seg);
        assert!(rx_done.offload.ip_csum_ok && rx_done.offload.l4_csum_ok);
        assert_eq!(rx_pool.read_frame(rx_done.dma_addr, rx_done.len), frame);
        assert_eq!(core.tx.in_flight(), 0);
        assert_eq!(core.rx.in_flight(), 0);
    }

    #[test]
    fn eor_ring_wraparound_multiple_laps() {
        let mut tx = TxRing::<4>::new(DEFAULT_MTU).unwrap();
        let mut rx = RxRing::<4>::new(DEFAULT_MTU).unwrap();

        for i in 0..20usize {
            let expected_slot = i % 4;
            let addr = 0x4000_0000 + (i as u64) * 2048;
            let t_slot = tx.submit(addr, 128 + i, TxOffload::default()).unwrap();
            let r_slot = rx.post_buffer(addr, 1536).unwrap();
            assert_eq!(t_slot, expected_slot);
            assert_eq!(r_slot, expected_slot);
            assert_eq!(tx.descriptor(t_slot).unwrap().is_eor(), t_slot == 3);
            assert_eq!(rx.descriptor(r_slot).unwrap().is_eor(), r_slot == 3);
            for s in 0..3 {
                assert!(!tx.descriptor(s).unwrap().is_eor());
                assert!(!rx.descriptor(s).unwrap().is_eor());
            }
            assert!(tx.descriptor(3).unwrap().is_eor());
            assert!(rx.descriptor(3).unwrap().is_eor());

            tx.mark_hw_complete(t_slot).unwrap();
            rx.hw_deliver(
                r_slot,
                128 + i,
                RxOffloadResult::default(),
                i as u32,
                RssHashType::Ipv4,
            )
            .unwrap();
            assert_eq!(tx.complete_one().unwrap().unwrap().slot, expected_slot);
            assert_eq!(rx.poll_one().unwrap().unwrap().rss_hash, i as u32);
            assert_eq!(tx.in_flight(), 0);
            assert_eq!(rx.in_flight(), 0);
        }

        assert_eq!(tx.wrap_count, 5);
        assert_eq!(rx.wrap_count, 5);
        assert_eq!(tx.total_submitted, 20);
        assert_eq!(tx.total_completed, 20);
        assert_eq!(rx.total_posted, 20);
        assert_eq!(rx.total_received, 20);
    }

    #[test]
    fn checksum_tso_and_rss_descriptor_flags() {
        let mut tx = TxRing::<4>::new(DEFAULT_MTU).unwrap();

        let tso4 = TxOffload {
            ipv4_csum: true,
            tcp_csum: true,
            tso_v4: true,
            mss: 1460,
            vlan_tag: Some(42),
            ..TxOffload::default()
        };
        let s0 = tx.submit(0x1000, 16384, tso4).unwrap();
        let d0 = tx.descriptor(s0).unwrap();
        assert_eq!(decode_tx_offload(d0.opts1, d0.opts2), tso4);

        let tso6 = TxOffload {
            ipv6_csum: true,
            tcp_csum: true,
            tso_v6: true,
            mss: 1440,
            ..TxOffload::default()
        };
        let s1 = tx.submit(0x2000, 32768, tso6).unwrap();
        let d1 = tx.descriptor(s1).unwrap();
        assert_eq!(decode_tx_offload(d1.opts1, d1.opts2), tso6);

        let udp = TxOffload {
            ipv4_csum: true,
            udp_csum: true,
            ..TxOffload::default()
        };
        let s2 = tx.submit(0x3000, 512, udp).unwrap();
        let d2 = tx.descriptor(s2).unwrap();
        assert_eq!(decode_tx_offload(d2.opts1, d2.opts2), udp);

        // Invalid combinations rejected.
        assert_eq!(
            tx.submit(
                0x4000,
                4096,
                TxOffload {
                    tso_v4: true,
                    tso_v6: true,
                    mss: 1460,
                    ..TxOffload::default()
                },
            ),
            Err(Rtl8126Error::InvalidOffload)
        );
        assert_eq!(
            tx.submit(
                0x4000,
                4096,
                TxOffload {
                    tso_v4: true,
                    mss: 0,
                    ..TxOffload::default()
                },
            ),
            Err(Rtl8126Error::InvalidMss { mss: 0 })
        );
        assert_eq!(
            tx.submit(
                0x4000,
                4096,
                TxOffload {
                    tso_v4: true,
                    mss: MAX_TSO_MSS + 1,
                    ..TxOffload::default()
                },
            ),
            Err(Rtl8126Error::InvalidMss {
                mss: MAX_TSO_MSS + 1
            })
        );

        let mut rx = RxRing::<4>::new(DEFAULT_MTU).unwrap();
        let rs = rx.post_buffer(0x5000, 2048).unwrap();
        let rx_offload = RxOffloadResult {
            error: false,
            ip_csum_ok: true,
            l4_csum_ok: true,
            is_ipv6: true,
            is_udp: true,
            vlan_tag: Some(77),
            ..RxOffloadResult::default()
        };
        rx.hw_deliver(rs, 256, rx_offload, 0xDEAD_BEEF, RssHashType::Ipv6Udp)
            .unwrap();
        let got = rx.poll_one().unwrap().unwrap();
        assert_eq!(got.offload, rx_offload);
        assert_eq!(got.rss_hash, 0xDEAD_BEEF);
        assert_eq!(got.rss_type, RssHashType::Ipv6Udp);
    }

    #[test]
    fn autoneg_and_link_state_events() {
        let local = AutoNegCaps::default_5g();
        let cases = [
            (
                AutoNegCaps::ADV_5G,
                regs::PHY_STS_5000M,
                LinkSpeed::Speed5G,
                5000,
            ),
            (
                AutoNegCaps::ADV_2500M,
                regs::PHY_STS_2500M,
                LinkSpeed::Speed2500M,
                2500,
            ),
            (
                AutoNegCaps::ADV_1G,
                regs::PHY_STS_1000M,
                LinkSpeed::Speed1G,
                1000,
            ),
            (
                AutoNegCaps::ADV_100M,
                regs::PHY_STS_100M,
                LinkSpeed::Speed100M,
                100,
            ),
        ];

        let mut tracker = LinkStateTracker::new();
        assert_eq!(tracker.update(decode_phy_status(0)), None);

        for (adv, status_bit, expected_speed, expected_mbps) in cases {
            let negotiated = local.negotiate(AutoNegCaps::from_bits(adv));
            assert_eq!(negotiated, Some(expected_speed));
            assert_eq!(expected_speed.mbps(), expected_mbps);

            let raw_up = regs::PHY_STS_LINK | regs::PHY_STS_FULL_DUP | status_bit;
            let event = tracker.update(decode_phy_status(raw_up));
            assert_eq!(
                event,
                Some(LinkEvent::Up {
                    speed: expected_speed,
                    duplex: Duplex::Full,
                })
            );
            // Duplicate status produces no spurious event.
            assert_eq!(tracker.update(decode_phy_status(raw_up)), None);
            // Link drop emits Down.
            assert_eq!(tracker.update(decode_phy_status(0)), Some(LinkEvent::Down));
        }

        // No common advertised speed.
        let only_100m = AutoNegCaps::from_bits(AutoNegCaps::ADV_100M);
        let only_5g = AutoNegCaps::from_bits(AutoNegCaps::ADV_5G);
        assert_eq!(only_100m.negotiate(only_5g), None);

        // MDIO register encoding/decoding.
        let rd = encode_phyar_read(0x1F).unwrap();
        assert_eq!(rd, 0x001F_0000);
        assert_eq!(decode_phyar_read(rd), None);
        assert_eq!(decode_phyar_read(regs::PHYAR_FLAG | 0x1234), Some(0x1234));
        let wr = encode_phyar_write(0x04, 0x0DE1).unwrap();
        assert!(!phyar_write_complete(wr));
        assert!(phyar_write_complete(wr & !regs::PHYAR_FLAG));
        assert_eq!(
            encode_phyar_read(0x20),
            Err(Rtl8126Error::InvalidMdioRegister { reg: 0x20 })
        );
    }

    #[test]
    fn reset_reclaims_all_in_flight_and_enforces_timeout() {
        let mut core = Rtl8126Core::<4, 4, 2>::new(DEFAULT_MTU).unwrap();
        for i in 0..3 {
            core.tx
                .submit(0x1000 + i * 2048, 512, TxOffload::default())
                .unwrap();
            core.rx.post_buffer(0x9000 + i * 2048, 2048).unwrap();
        }
        let _ = core.link.update(decode_phy_status(
            regs::PHY_STS_LINK | regs::PHY_STS_FULL_DUP | regs::PHY_STS_5000M,
        ));
        core.msix.set_masked(MsixVector::TxQueue(0), false).unwrap();
        let _ = core.msix.raise(MsixVector::TxQueue(0)).unwrap();

        assert_eq!(core.begin_reset(), regs::CR_RST);
        assert_eq!(core.poll_reset(regs::CR_RST), Ok(None));
        let report = core.poll_reset(0).unwrap().unwrap();
        assert_eq!(report.polls, 2);
        assert_eq!(report.tx_reclaimed, 3);
        assert_eq!(report.rx_reclaimed, 3);
        assert_eq!(core.tx.in_flight(), 0);
        assert_eq!(core.rx.in_flight(), 0);
        assert_eq!(core.tx.producer(), 0);
        assert_eq!(core.tx.consumer(), 0);
        assert_eq!(core.rx.producer(), 0);
        assert_eq!(core.rx.consumer(), 0);
        assert_eq!(core.link.current(), None);
        assert!(!core.msix.ack(MsixVector::TxQueue(0)).unwrap());
        assert!(core.tx.descriptor(3).unwrap().is_eor());
        assert!(core.rx.descriptor(3).unwrap().is_eor());
        assert_eq!(core.reset_state(), ResetState::Complete);

        // Bounded timeout when CR_RST stays stuck.
        let _ = core.begin_reset();
        for _ in 0..(MAX_RESET_POLLS - 1) {
            assert_eq!(core.poll_reset(regs::CR_RST), Ok(None));
        }
        assert_eq!(
            core.poll_reset(regs::CR_RST),
            Err(Rtl8126Error::ResetTimeout {
                polls: MAX_RESET_POLLS
            })
        );
    }

    #[test]
    fn oversized_mtu_and_invalid_ring_rejected() {
        assert!(TxRing::<3>::new(DEFAULT_MTU).is_err());
        assert!(RxRing::<1>::new(DEFAULT_MTU).is_err());
        assert_eq!(
            TxRing::<4>::new(MAX_MTU + 1).unwrap_err(),
            Rtl8126Error::InvalidMtu { mtu: MAX_MTU + 1 }
        );

        let mut tx = TxRing::<4>::new(DEFAULT_MTU).unwrap();
        let max_frame = DEFAULT_MTU + ETH_OVERHEAD_BYTES;
        assert_eq!(
            tx.submit(0x1000, max_frame + 1, TxOffload::default()),
            Err(Rtl8126Error::FrameTooLarge {
                len: max_frame + 1,
                max_len: max_frame,
            })
        );
        assert_eq!(
            tx.submit(0, 64, TxOffload::default()),
            Err(Rtl8126Error::InvalidDmaAddress)
        );
        assert_eq!(
            tx.submit(0x1000, 0, TxOffload::default()),
            Err(Rtl8126Error::EmptyFrame)
        );

        // RX rejects oversized delivered frames while still reclaiming the slot.
        let mut rx = RxRing::<4>::new(DEFAULT_MTU).unwrap();
        let slot = rx.post_buffer(0x2000, 2048).unwrap();
        rx.hw_deliver(
            slot,
            max_frame + 10,
            RxOffloadResult::default(),
            0,
            RssHashType::None,
        )
        .unwrap();
        assert_eq!(
            rx.poll_one(),
            Err(Rtl8126Error::FrameTooLarge {
                len: max_frame + 10,
                max_len: max_frame,
            })
        );
        assert_eq!(rx.in_flight(), 0);
    }

    #[test]
    fn firmware_validation_accepts_valid_and_rejects_malformed() {
        let payload = b"synthetic-rtl8126-test-payload";
        let mut buf = [0u8; FW_HEADER_LEN + 64];
        let total = build_fw_image(0x0041, payload, &mut buf);

        let ok = validate_firmware(&buf[..total], 0x0041).unwrap();
        assert_eq!(ok.format_version, FW_FORMAT_VERSION);
        assert_eq!(ok.chip_rev, 0x0041);
        assert_eq!(ok.payload, payload);

        // Truncated header.
        assert_eq!(
            validate_firmware(&buf[..FW_HEADER_LEN - 1], 0x0041),
            Err(FirmwareError::TruncatedHeader {
                len: FW_HEADER_LEN - 1
            })
        );

        // Bad magic.
        let mut bad = buf;
        bad[0] ^= 0xFF;
        assert_eq!(
            validate_firmware(&bad[..total], 0x0041),
            Err(FirmwareError::BadMagic)
        );

        // Unsupported version.
        let mut bad = buf;
        bad[8..10].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            validate_firmware(&bad[..total], 0x0041),
            Err(FirmwareError::UnsupportedVersion { version: 2 })
        );

        // Chip revision mismatch.
        assert_eq!(
            validate_firmware(&buf[..total], 0x0042),
            Err(FirmwareError::ChipRevisionMismatch {
                expected: 0x0042,
                actual: 0x0041
            })
        );

        // Empty payload.
        let mut bad = buf;
        bad[12..16].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            validate_firmware(&bad[..total], 0x0041),
            Err(FirmwareError::EmptyPayload)
        );

        // Oversized declared payload.
        let mut bad = buf;
        bad[12..16].copy_from_slice(&((FW_MAX_PAYLOAD_LEN + 1) as u32).to_le_bytes());
        assert_eq!(
            validate_firmware(&bad[..total], 0x0041),
            Err(FirmwareError::PayloadTooLarge {
                len: FW_MAX_PAYLOAD_LEN + 1
            })
        );

        // Reserved field non-zero.
        let mut bad = buf;
        bad[20..24].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            validate_firmware(&bad[..total], 0x0041),
            Err(FirmwareError::ReservedNonZero)
        );

        // Length mismatch.
        assert_eq!(
            validate_firmware(&buf[..total - 1], 0x0041),
            Err(FirmwareError::LengthMismatch {
                declared: payload.len(),
                actual: payload.len() - 1
            })
        );

        // Corrupted payload checksum.
        let mut bad = buf;
        bad[FW_HEADER_LEN] ^= 0x01;
        let expected_crc = crc32_ieee(payload);
        let actual_crc = crc32_ieee(&bad[FW_HEADER_LEN..total]);
        assert_eq!(
            validate_firmware(&bad[..total], 0x0041),
            Err(FirmwareError::ChecksumMismatch {
                expected: expected_crc,
                actual: actual_crc
            })
        );
    }

    #[test]
    fn tx_rx_wire_codec_and_multi_packet_loopback() {
        let mut core = Rtl8126Core::<4, 4, 1>::new(DEFAULT_MTU).unwrap();
        let mut tx_pool = MockDmaPool::new(0x2000_0000);
        let mut rx_pool = MockDmaPool::new(0x3000_0000);

        for i in 0..4 {
            let slot = core
                .rx
                .post_buffer(rx_pool.addr_of(i), MOCK_BUF_SIZE)
                .unwrap();
            let raw = core.rx.descriptor(slot).unwrap().to_le_bytes();
            let decoded = HwDesc::from_le_bytes(raw);
            assert_eq!(decoded, core.rx.descriptor(slot).unwrap());
            assert_eq!(decoded.is_eor(), slot == 3);
            assert!(decoded.is_owned());
        }

        for seq in 0..10u8 {
            let payload = [0xA0u8.wrapping_add(seq); 64];
            let tx_idx = (seq as usize) % MOCK_POOL_SLOTS;
            tx_pool.write_frame(tx_idx, &payload);

            let offload = TxOffload {
                ipv4_csum: true,
                udp_csum: seq % 2 == 0,
                tcp_csum: seq % 2 == 1,
                vlan_tag: Some(100 + seq as u16),
                ..TxOffload::default()
            };
            let tx_slot = core
                .tx
                .submit(tx_pool.addr_of(tx_idx), payload.len(), offload)
                .unwrap();
            let tx_wire = core.tx.descriptor(tx_slot).unwrap().to_le_bytes();
            let tx_hw = HwDesc::from_le_bytes(tx_wire);
            assert_eq!(tx_hw.addr, tx_pool.addr_of(tx_idx));
            assert_eq!(tx_hw.is_eor(), tx_slot == 3);

            let rx_slot = core.rx.consumer();
            let rx_addr = core.rx.descriptor(rx_slot).unwrap().addr;
            let frame = tx_pool.read_frame(tx_hw.addr, payload.len()).to_vec();
            let rx_idx = rx_pool.idx_of(rx_addr);
            rx_pool.write_frame(rx_idx, &frame);
            let rx_offload = RxOffloadResult {
                error: false,
                ip_csum_ok: true,
                l4_csum_ok: true,
                is_ipv4: true,
                is_ipv6: false,
                is_tcp: offload.tcp_csum,
                is_udp: offload.udp_csum,
                vlan_tag: offload.vlan_tag,
            };
            core.rx
                .hw_deliver(
                    rx_slot,
                    frame.len(),
                    rx_offload,
                    0x1234_0000 + seq as u32,
                    RssHashType::Ipv4Udp,
                )
                .unwrap();

            core.tx.mark_hw_complete(tx_slot).unwrap();
            let tx_done = core.tx.complete_one().unwrap().unwrap();
            assert_eq!(tx_done.slot, tx_slot);
            assert_eq!(tx_done.len, payload.len());
            assert_eq!(tx_done.offload.vlan_tag, offload.vlan_tag);

            let rx_done = core.rx.poll_one().unwrap().unwrap();
            assert_eq!(rx_done.slot, rx_slot);
            assert_eq!(rx_done.len, payload.len());
            assert_eq!(rx_done.offload, rx_offload);
            assert_eq!(rx_done.rss_hash, 0x1234_0000 + seq as u32);
            assert_eq!(rx_pool.read_frame(rx_done.dma_addr, rx_done.len), &payload);

            let reposted = core
                .rx
                .post_buffer(rx_done.dma_addr, MOCK_BUF_SIZE)
                .unwrap();
            assert_eq!(reposted, rx_slot);
            assert_eq!(
                core.rx.descriptor(reposted).unwrap().is_eor(),
                reposted == 3
            );
        }

        assert_eq!(core.tx.in_flight(), 0);
        assert_eq!(core.tx.total_submitted, 10);
        assert_eq!(core.tx.total_completed, 10);
        assert_eq!(core.tx.wrap_count, 2);
        assert_eq!(core.rx.in_flight(), 4);
        assert_eq!(core.rx.total_received, 10);
        // 1 wrap from initial pre-post of 4 slots + 2 wraps across 10 reposts.
        assert_eq!(core.rx.wrap_count, 3);
    }
}
