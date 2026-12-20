//! MediaTek `MT7925` Wi-Fi 7 (`14c3:0717`) pure-safe protocol and state machines.
//!
//! Covers MCU command/event packet framing, 16-byte WFDMA TX/RX descriptors,
//! bounded producer/consumer rings, firmware-header bounds validation (without
//! bundling any firmware binary), and the IEEE 802.11be station lifecycle.

/// MediaTek PCI vendor ID (`14c3`).
pub const MT7925_PCI_VENDOR: u16 = 0x14c3;
/// MediaTek MT7925 Wi-Fi 7 PCI device ID (`0717`).
pub const MT7925_PCI_DEVICE: u16 = 0x0717;
/// PCI class code for Network controller / Other network controller (`0x0280`).
pub const MT7925_PCI_CLASS_CODE: u16 = 0x0280;

/// Fixed MCU TXD/RXD header size in bytes (Connac3 compact header layout).
pub const MCU_HEADER_BYTES: usize = 32;
/// Maximum payload bytes accepted in a single MCU command/event frame.
pub const MCU_MAX_PAYLOAD_BYTES: usize = 4096;
/// Fixed WFDMA ring descriptor size in bytes.
pub const WFDMA_DESC_BYTES: usize = 16;
/// Maximum number of MLO (Multi-Link Operation) links modeled per station.
pub const MAX_MLO_LINKS: u8 = 3;

/// MediaTek Connac3 firmware header magic (`b"MT79"` little-endian).
pub const MT7925_FW_MAGIC: u32 = u32::from_le_bytes(*b"MT79");
/// Fixed size of the validated firmware container header in bytes.
pub const FW_HEADER_BYTES: usize = 32;
/// Maximum firmware image size accepted by the header validator (64 MiB).
pub const FW_MAX_IMAGE_BYTES: u32 = 64 * 1024 * 1024;
/// Maximum number of loadable regions declared in a firmware header.
pub const FW_MAX_REGIONS: u16 = 32;

/// Descriptor control flag indicating DMA transfer completion.
pub const WFDMA_CTRL_DMA_DONE: u32 = 1 << 31;
/// Descriptor control flag marking the last segment of a frame.
pub const WFDMA_CTRL_LAST_SEC0: u32 = 1 << 30;
/// Bit mask for the 16-bit buffer length stored in `ctrl[15:0]`.
pub const WFDMA_CTRL_LEN0_MASK: u32 = 0x0000_ffff;

/// Errors returned by MT7925 packet, ring, firmware, and station helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WirelessError {
    /// Input buffer is shorter than the required header or frame length.
    BufferTooShort,
    /// Output buffer cannot hold the encoded header and payload.
    BufferTooSmall,
    /// Declared payload length exceeds [`MCU_MAX_PAYLOAD_BYTES`].
    PayloadTooLarge,
    /// Encoded enum discriminant is unrecognized.
    InvalidValue,
    /// Declared total frame length does not match header + payload.
    LengthMismatch,
    /// WFDMA ring has no free slots for enqueue.
    RingFull,
    /// WFDMA ring has no entries ready to complete.
    RingEmpty,
    /// Firmware header magic, version, or region layout is invalid.
    InvalidFirmwareHeader,
    /// Firmware region offset/size overflows or exceeds container bounds.
    FirmwareBoundsError,
    /// Requested station state transition is illegal in the current state.
    InvalidStateTransition,
    /// Operation rejected because `rfkill` blocks transmission.
    RadioBlocked,
    /// Multi-link configuration bitmap is empty or exceeds hardware limits.
    InvalidMloConfig,
}

/// MCU packet type discriminator in the Connac3 header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum McuPacketType {
    /// Host-to-device command frame.
    Command = 0x20,
    /// Device-to-host event frame.
    Event = 0x21,
}

impl McuPacketType {
    fn from_byte(raw: u8) -> Result<Self, WirelessError> {
        match raw {
            0x20 => Ok(Self::Command),
            0x21 => Ok(Self::Event),
            _ => Err(WirelessError::InvalidValue),
        }
    }
}

/// MCU command operation mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SetQuery {
    /// Query current firmware state.
    Query = 0x00,
    /// Modify firmware state.
    Set = 0x01,
}

impl SetQuery {
    fn from_byte(raw: u8) -> Result<Self, WirelessError> {
        match raw {
            0x00 => Ok(Self::Query),
            0x01 => Ok(Self::Set),
            _ => Err(WirelessError::InvalidValue),
        }
    }
}

/// 32-byte MediaTek Connac3 MCU command/event packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McuHeader {
    /// Length of the payload following this header, in bytes.
    pub payload_len: u16,
    /// Queue identifier (`pq_id`).
    pub pq_id: u16,
    /// Command identifier (`cid`).
    pub cid: u8,
    /// Extended command identifier (`ext_cid`).
    pub ext_cid: u8,
    /// Packet type (`Command` or `Event`).
    pub pkt_type: McuPacketType,
    /// Whether this command queries or mutates firmware state.
    pub set_query: SetQuery,
    /// Monotonic command/event sequence number.
    pub seq: u8,
    /// Source-to-destination routing index (host/WM/WA).
    pub s2d_index: u8,
    /// Whether the firmware must send an acknowledgement event.
    pub need_rsp: bool,
    /// Option flags word carried in the extended header area.
    pub option: u32,
}

impl McuHeader {
    /// Encodes this header and `payload` into `out`, returning total bytes written.
    pub fn encode_frame(&self, payload: &[u8], out: &mut [u8]) -> Result<usize, WirelessError> {
        if payload.len() > MCU_MAX_PAYLOAD_BYTES {
            return Err(WirelessError::PayloadTooLarge);
        }
        let expected_len = usize::from(self.payload_len);
        if payload.len() != expected_len {
            return Err(WirelessError::LengthMismatch);
        }
        let total = MCU_HEADER_BYTES
            .checked_add(payload.len())
            .ok_or(WirelessError::PayloadTooLarge)?;
        if out.len() < total {
            return Err(WirelessError::BufferTooSmall);
        }

        let total_u16 = u16::try_from(total).map_err(|_| WirelessError::PayloadTooLarge)?;
        out[..MCU_HEADER_BYTES].fill(0);
        out[0..2].copy_from_slice(&total_u16.to_le_bytes());
        out[2..4].copy_from_slice(&self.pq_id.to_le_bytes());
        out[4] = self.cid;
        out[5] = self.pkt_type as u8;
        out[6] = self.set_query as u8;
        out[7] = self.seq;
        out[8] = self.s2d_index;
        out[9] = self.ext_cid;
        out[10] = u8::from(self.need_rsp);
        out[12..16].copy_from_slice(&self.option.to_le_bytes());
        out[MCU_HEADER_BYTES..total].copy_from_slice(payload);
        Ok(total)
    }

    /// Decodes a header and validates its payload slice within `frame`.
    pub fn decode_frame(frame: &[u8]) -> Result<(Self, &[u8]), WirelessError> {
        if frame.len() < MCU_HEADER_BYTES {
            return Err(WirelessError::BufferTooShort);
        }
        let declared_total = usize::from(u16::from_le_bytes([frame[0], frame[1]]));
        if declared_total < MCU_HEADER_BYTES {
            return Err(WirelessError::LengthMismatch);
        }
        let payload_len = declared_total - MCU_HEADER_BYTES;
        if payload_len > MCU_MAX_PAYLOAD_BYTES {
            return Err(WirelessError::PayloadTooLarge);
        }
        if frame.len() < declared_total {
            return Err(WirelessError::BufferTooShort);
        }
        if frame.len() != declared_total {
            return Err(WirelessError::LengthMismatch);
        }

        let pkt_type = McuPacketType::from_byte(frame[5])?;
        let set_query = SetQuery::from_byte(frame[6])?;
        let need_rsp = match frame[10] {
            0 => false,
            1 => true,
            _ => return Err(WirelessError::InvalidValue),
        };
        let header = Self {
            payload_len: u16::try_from(payload_len).map_err(|_| WirelessError::PayloadTooLarge)?,
            pq_id: u16::from_le_bytes([frame[2], frame[3]]),
            cid: frame[4],
            pkt_type,
            set_query,
            seq: frame[7],
            s2d_index: frame[8],
            ext_cid: frame[9],
            need_rsp,
            option: u32::from_le_bytes([frame[12], frame[13], frame[14], frame[15]]),
        };
        Ok((header, &frame[MCU_HEADER_BYTES..declared_total]))
    }
}

/// 16-byte WFDMA TX/RX ring descriptor (`buf0`, `ctrl`, `buf1`, `info`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct WfdmaDesc {
    /// Lower 32 bits of the primary DMA buffer address.
    pub buf0: u32,
    /// Control and length word (`DMA_DONE`, `LAST_SEC0`, `LEN0`).
    pub ctrl: u32,
    /// Optional secondary buffer address or upper DMA address bits.
    pub buf1: u32,
    /// Driver/hardware metadata word (e.g. token ID or RX checksum info).
    pub info: u32,
}

impl WfdmaDesc {
    /// Builds a TX/RX descriptor with `len` in `ctrl[15:0]`.
    pub const fn new(buf0: u32, len: u16, last_sec: bool, info: u32) -> Self {
        let ctrl = (len as u32) | if last_sec { WFDMA_CTRL_LAST_SEC0 } else { 0 };
        Self {
            buf0,
            ctrl,
            buf1: 0,
            info,
        }
    }

    /// Returns the 16-bit primary buffer length encoded in `ctrl`.
    pub const fn len0(&self) -> u16 {
        (self.ctrl & WFDMA_CTRL_LEN0_MASK) as u16
    }

    /// Returns `true` if hardware marked this descriptor complete (`DMA_DONE`).
    pub const fn is_dma_done(&self) -> bool {
        (self.ctrl & WFDMA_CTRL_DMA_DONE) != 0
    }

    /// Returns `true` if this descriptor terminates the current frame.
    pub const fn is_last_sec0(&self) -> bool {
        (self.ctrl & WFDMA_CTRL_LAST_SEC0) != 0
    }

    /// Encodes this descriptor as 16 little-endian bytes.
    pub const fn to_bytes(self) -> [u8; WFDMA_DESC_BYTES] {
        let b0 = self.buf0.to_le_bytes();
        let c = self.ctrl.to_le_bytes();
        let b1 = self.buf1.to_le_bytes();
        let inf = self.info.to_le_bytes();
        [
            b0[0], b0[1], b0[2], b0[3], c[0], c[1], c[2], c[3], b1[0], b1[1], b1[2], b1[3], inf[0],
            inf[1], inf[2], inf[3],
        ]
    }

    /// Decodes a descriptor from 16 little-endian bytes.
    pub const fn from_bytes(bytes: [u8; WFDMA_DESC_BYTES]) -> Self {
        Self {
            buf0: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            ctrl: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            buf1: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            info: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        }
    }
}

/// Bounded allocation-free WFDMA producer/consumer ring state machine.
#[derive(Clone, Debug)]
pub struct WfdmaRing<const N: usize> {
    slots: [WfdmaDesc; N],
    head: usize,
    tail: usize,
    queued: usize,
}

impl<const N: usize> Default for WfdmaRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> WfdmaRing<N> {
    /// Creates an empty ring of capacity `N` (use `N >= 1`).
    pub const fn new() -> Self {
        Self {
            slots: [WfdmaDesc {
                buf0: 0,
                ctrl: 0,
                buf1: 0,
                info: 0,
            }; N],
            head: 0,
            tail: 0,
            queued: 0,
        }
    }

    /// Number of descriptors currently owned by the hardware.
    pub const fn len(&self) -> usize {
        self.queued
    }

    /// Returns `true` when no descriptors are pending.
    pub const fn is_empty(&self) -> bool {
        self.queued == 0
    }

    /// Returns `true` when all `N` descriptor slots are in flight.
    pub const fn is_full(&self) -> bool {
        self.queued == N
    }

    /// Returns the number of free descriptor slots available for enqueue.
    pub const fn free_slots(&self) -> usize {
        N - self.queued
    }

    /// Current producer index (`head`).
    pub const fn head(&self) -> usize {
        self.head
    }

    /// Current consumer index (`tail`).
    pub const fn tail(&self) -> usize {
        self.tail
    }

    /// Enqueues `desc` at `head`, returning the assigned slot index.
    pub fn enqueue(&mut self, desc: WfdmaDesc) -> Result<usize, WirelessError> {
        if N == 0 || self.is_full() {
            return Err(WirelessError::RingFull);
        }
        let idx = self.head;
        self.slots[idx] = desc;
        self.head = (self.head + 1) % N;
        self.queued += 1;
        Ok(idx)
    }

    /// Completes the oldest in-flight descriptor at `tail`.
    pub fn complete_next(&mut self) -> Result<WfdmaDesc, WirelessError> {
        if N == 0 || self.is_empty() {
            return Err(WirelessError::RingEmpty);
        }
        let idx = self.tail;
        let mut desc = self.slots[idx];
        desc.ctrl |= WFDMA_CTRL_DMA_DONE;
        self.slots[idx] = WfdmaDesc::default();
        self.tail = (self.tail + 1) % N;
        self.queued -= 1;
        Ok(desc)
    }

    /// Resets indices and clears all descriptor slots (e.g. on firmware reset).
    pub fn reset(&mut self) {
        self.slots.fill(WfdmaDesc::default());
        self.head = 0;
        self.tail = 0;
        self.queued = 0;
    }
}

/// Validated metadata header for an externally supplied MT7925 firmware image.
///
/// No firmware blobs are stored in this repository; this parser validates
/// untrusted container headers before DMA transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirmwareHeader {
    /// Magic value ([`MT7925_FW_MAGIC`]).
    pub magic: u32,
    /// Firmware container format version.
    pub format_version: u16,
    /// Number of loadable memory regions.
    pub region_count: u16,
    /// Total image byte size declared in the header.
    pub total_size: u32,
    /// Expected chip ID (`0x7925` for MT7925).
    pub chip_id: u32,
}

impl FirmwareHeader {
    /// Parses and validates a 32-byte firmware container header against `actual_len`.
    pub fn parse_and_validate(bytes: &[u8], actual_len: usize) -> Result<Self, WirelessError> {
        if bytes.len() < FW_HEADER_BYTES {
            return Err(WirelessError::BufferTooShort);
        }
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let format_version = u16::from_le_bytes([bytes[4], bytes[5]]);
        let region_count = u16::from_le_bytes([bytes[6], bytes[7]]);
        let total_size = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let chip_id = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);

        if magic != MT7925_FW_MAGIC
            || format_version == 0
            || region_count == 0
            || region_count > FW_MAX_REGIONS
            || chip_id != 0x7925
            || total_size < FW_HEADER_BYTES as u32
            || total_size > FW_MAX_IMAGE_BYTES
        {
            return Err(WirelessError::InvalidFirmwareHeader);
        }
        if usize::try_from(total_size).ok() != Some(actual_len) {
            return Err(WirelessError::FirmwareBoundsError);
        }

        Ok(Self {
            magic,
            format_version,
            region_count,
            total_size,
            chip_id,
        })
    }
}

/// Validates that a firmware load region `[offset, offset + size)` fits strictly
/// after the header and inside `total_size` without arithmetic overflow.
pub fn validate_firmware_region(
    total_size: u32,
    offset: u32,
    size: u32,
) -> Result<(), WirelessError> {
    if offset < FW_HEADER_BYTES as u32 || size == 0 {
        return Err(WirelessError::FirmwareBoundsError);
    }
    let end = offset
        .checked_add(size)
        .ok_or(WirelessError::FirmwareBoundsError)?;
    if end > total_size {
        return Err(WirelessError::FirmwareBoundsError);
    }
    Ok(())
}

/// IEEE 802.11be Multi-Link Operation (MLO) configuration for a station link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MloConfig {
    /// Bitmask of active links (bit 0 = 2.4 GHz, bit 1 = 5 GHz, bit 2 = 6 GHz).
    pub link_mask: u8,
    /// Primary link index selected within `link_mask`.
    pub primary_link: u8,
}

impl MloConfig {
    /// Validates that `link_mask` is non-empty, within [`MAX_MLO_LINKS`], and contains `primary_link`.
    pub fn new(link_mask: u8, primary_link: u8) -> Result<Self, WirelessError> {
        let valid_bits = (1u8 << MAX_MLO_LINKS) - 1;
        if link_mask == 0 || (link_mask & !valid_bits) != 0 {
            return Err(WirelessError::InvalidMloConfig);
        }
        if primary_link >= MAX_MLO_LINKS || (link_mask & (1u8 << primary_link)) == 0 {
            return Err(WirelessError::InvalidMloConfig);
        }
        Ok(Self {
            link_mask,
            primary_link,
        })
    }
}

/// Station lifecycle state for MT7925 Wi-Fi 7 (IEEE 802.11be).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StationState {
    /// Interface is down or radio-blocked.
    Down,
    /// Loading RAM/patch firmware into the adapter.
    FirmwareLoading,
    /// Firmware initialized and idle; ready to scan or connect.
    Ready,
    /// Active or passive channel scan in progress.
    Scanning,
    /// IEEE 802.11 authentication in flight.
    Authenticating,
    /// IEEE 802.11 association / MLO setup in flight.
    Associating,
    /// WPA3/SAE or RSNA 4-way handshake in progress.
    FourWayHandshake,
    /// Connected and permitted to transmit data frames.
    Connected(MloConfig),
    /// Graceful deauthentication/disassociation in progress.
    Disconnecting,
    /// Fatal firmware or bus fault; requires reset to return to `Down`.
    Fault,
}

/// Pure-safe IEEE 802.11be station state machine respecting `rfkill`.
#[derive(Clone, Debug)]
pub struct StationStateMachine {
    state: StationState,
}

impl Default for StationStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl StationStateMachine {
    /// Creates a new station state machine in [`StationState::Down`].
    pub const fn new() -> Self {
        Self {
            state: StationState::Down,
        }
    }

    /// Returns the current station state.
    pub const fn state(&self) -> StationState {
        self.state
    }

    /// Returns `true` only when fully connected and authorized for data TX.
    pub const fn is_connected(&self) -> bool {
        matches!(self.state, StationState::Connected(_))
    }

    /// Begins firmware loading (rejected when `rfkill` blocks Wi-Fi).
    pub fn start_fw_load(&mut self, radio_allowed: bool) -> Result<(), WirelessError> {
        if !radio_allowed {
            return Err(WirelessError::RadioBlocked);
        }
        if self.state != StationState::Down {
            return Err(WirelessError::InvalidStateTransition);
        }
        self.state = StationState::FirmwareLoading;
        Ok(())
    }

    /// Marks firmware ready after successful download and MCU boot.
    pub fn finish_fw_load(&mut self) -> Result<(), WirelessError> {
        if self.state != StationState::FirmwareLoading {
            return Err(WirelessError::InvalidStateTransition);
        }
        self.state = StationState::Ready;
        Ok(())
    }

    /// Starts scanning from `Ready`.
    pub fn start_scan(&mut self, radio_allowed: bool) -> Result<(), WirelessError> {
        if !radio_allowed {
            return Err(WirelessError::RadioBlocked);
        }
        if self.state != StationState::Ready {
            return Err(WirelessError::InvalidStateTransition);
        }
        self.state = StationState::Scanning;
        Ok(())
    }

    /// Ends a scan and returns to `Ready`.
    pub fn finish_scan(&mut self) -> Result<(), WirelessError> {
        if self.state != StationState::Scanning {
            return Err(WirelessError::InvalidStateTransition);
        }
        self.state = StationState::Ready;
        Ok(())
    }

    /// Begins authentication from `Ready` or `Scanning`.
    pub fn begin_auth(&mut self, radio_allowed: bool) -> Result<(), WirelessError> {
        if !radio_allowed {
            return Err(WirelessError::RadioBlocked);
        }
        if !matches!(self.state, StationState::Ready | StationState::Scanning) {
            return Err(WirelessError::InvalidStateTransition);
        }
        self.state = StationState::Authenticating;
        Ok(())
    }

    /// Advances `Authenticating -> Associating`.
    pub fn begin_assoc(&mut self) -> Result<(), WirelessError> {
        if self.state != StationState::Authenticating {
            return Err(WirelessError::InvalidStateTransition);
        }
        self.state = StationState::Associating;
        Ok(())
    }

    /// Advances `Associating -> FourWayHandshake`.
    pub fn begin_handshake(&mut self) -> Result<(), WirelessError> {
        if self.state != StationState::Associating {
            return Err(WirelessError::InvalidStateTransition);
        }
        self.state = StationState::FourWayHandshake;
        Ok(())
    }

    /// Completes connection with the validated 802.11be MLO link set.
    pub fn complete_connection(
        &mut self,
        mlo: MloConfig,
        radio_allowed: bool,
    ) -> Result<(), WirelessError> {
        if !radio_allowed {
            self.state = StationState::Down;
            return Err(WirelessError::RadioBlocked);
        }
        if self.state != StationState::FourWayHandshake {
            return Err(WirelessError::InvalidStateTransition);
        }
        self.state = StationState::Connected(mlo);
        Ok(())
    }

    /// Initiates graceful disconnect from any active link setup or connected state.
    pub fn begin_disconnect(&mut self) -> Result<(), WirelessError> {
        match self.state {
            StationState::Authenticating
            | StationState::Associating
            | StationState::FourWayHandshake
            | StationState::Connected(_) => {
                self.state = StationState::Disconnecting;
                Ok(())
            }
            _ => Err(WirelessError::InvalidStateTransition),
        }
    }

    /// Finishes disconnect and returns to `Ready`.
    pub fn finish_disconnect(&mut self) -> Result<(), WirelessError> {
        if self.state != StationState::Disconnecting {
            return Err(WirelessError::InvalidStateTransition);
        }
        self.state = StationState::Ready;
        Ok(())
    }

    /// Enforces an immediate `rfkill` radio block, forcing the station to `Down`.
    pub fn enforce_rfkill_block(&mut self) {
        self.state = StationState::Down;
    }

    /// Records a fatal firmware/DMA fault.
    pub fn enter_fault(&mut self) {
        self.state = StationState::Fault;
    }

    /// Recovers from `Fault` (or any state) back to `Down` after hardware reset.
    pub fn reset(&mut self) {
        self.state = StationState::Down;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcu_header_roundtrip_and_errors() {
        let hdr = McuHeader {
            payload_len: 4,
            pq_id: 0x8000,
            cid: 0x12,
            ext_cid: 0x34,
            pkt_type: McuPacketType::Command,
            set_query: SetQuery::Set,
            seq: 7,
            s2d_index: 2,
            need_rsp: true,
            option: 0xdead_beef,
        };
        let payload = [0xaa, 0xbb, 0xcc, 0xdd];
        let mut buf = [0u8; 64];
        let n = hdr.encode_frame(&payload, &mut buf).unwrap();
        assert_eq!(n, MCU_HEADER_BYTES + 4);

        let (dec, dec_payload) = McuHeader::decode_frame(&buf[..n]).unwrap();
        assert_eq!(dec, hdr);
        assert_eq!(dec_payload, &payload);

        assert_eq!(
            McuHeader::decode_frame(&buf[..MCU_HEADER_BYTES - 1]),
            Err(WirelessError::BufferTooShort)
        );
        assert_eq!(
            McuHeader::decode_frame(&buf[..n - 1]),
            Err(WirelessError::BufferTooShort)
        );
        let mut bad = buf;
        bad[5] = 0xff;
        assert_eq!(
            McuHeader::decode_frame(&bad[..n]),
            Err(WirelessError::InvalidValue)
        );
    }

    #[test]
    fn wfdma_descriptor_and_ring_wraparound() {
        let d = WfdmaDesc::new(0x1234_5000, 1500, true, 42);
        let raw = d.to_bytes();
        let dec = WfdmaDesc::from_bytes(raw);
        assert_eq!(dec, d);
        assert_eq!(dec.len0(), 1500);
        assert!(dec.is_last_sec0());
        assert!(!dec.is_dma_done());

        let mut ring = WfdmaRing::<4>::new();
        assert!(ring.is_empty());
        assert_eq!(ring.complete_next(), Err(WirelessError::RingEmpty));
        for i in 0..4u32 {
            assert_eq!(
                ring.enqueue(WfdmaDesc::new(i * 64, 64, true, i)),
                Ok(i as usize)
            );
        }
        assert!(ring.is_full());
        assert_eq!(
            ring.enqueue(WfdmaDesc::new(0, 16, true, 99)),
            Err(WirelessError::RingFull)
        );

        let done0 = ring.complete_next().unwrap();
        assert!(done0.is_dma_done());
        assert_eq!(done0.info, 0);
        assert_eq!(ring.enqueue(WfdmaDesc::new(0x100, 32, false, 4)), Ok(0));
        assert_eq!(ring.complete_next().unwrap().info, 1);
        ring.reset();
        assert!(ring.is_empty());
        assert_eq!(ring.head(), 0);
        assert_eq!(ring.tail(), 0);
    }

    #[test]
    fn firmware_header_and_region_validation() {
        let mut hdr = [0u8; FW_HEADER_BYTES];
        hdr[0..4].copy_from_slice(&MT7925_FW_MAGIC.to_le_bytes());
        hdr[4..6].copy_from_slice(&1u16.to_le_bytes());
        hdr[6..8].copy_from_slice(&2u16.to_le_bytes());
        hdr[8..12].copy_from_slice(&1024u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&0x7925u32.to_le_bytes());

        let parsed = FirmwareHeader::parse_and_validate(&hdr, 1024).unwrap();
        assert_eq!(parsed.region_count, 2);
        assert_eq!(validate_firmware_region(1024, 32, 992), Ok(()));
        assert_eq!(
            validate_firmware_region(1024, 32, 993),
            Err(WirelessError::FirmwareBoundsError)
        );
        assert_eq!(
            validate_firmware_region(1024, u32::MAX, 1),
            Err(WirelessError::FirmwareBoundsError)
        );
        assert_eq!(
            FirmwareHeader::parse_and_validate(&hdr, 2048),
            Err(WirelessError::FirmwareBoundsError)
        );
        hdr[0] = b'X';
        assert_eq!(
            FirmwareHeader::parse_and_validate(&hdr, 1024),
            Err(WirelessError::InvalidFirmwareHeader)
        );
    }

    #[test]
    fn station_lifecycle_and_rfkill() {
        let mut sm = StationStateMachine::new();
        assert_eq!(sm.start_fw_load(false), Err(WirelessError::RadioBlocked));
        assert_eq!(sm.begin_assoc(), Err(WirelessError::InvalidStateTransition));

        sm.start_fw_load(true).unwrap();
        sm.finish_fw_load().unwrap();
        sm.start_scan(true).unwrap();
        sm.begin_auth(true).unwrap();
        sm.begin_assoc().unwrap();
        sm.begin_handshake().unwrap();

        let mlo = MloConfig::new(0b110, 1).unwrap();
        assert_eq!(MloConfig::new(0, 0), Err(WirelessError::InvalidMloConfig));
        assert_eq!(
            MloConfig::new(0b010, 0),
            Err(WirelessError::InvalidMloConfig)
        );
        assert_eq!(
            MloConfig::new(0b1000, 0),
            Err(WirelessError::InvalidMloConfig)
        );

        sm.complete_connection(mlo, true).unwrap();
        assert!(sm.is_connected());
        sm.enforce_rfkill_block();
        assert_eq!(sm.state(), StationState::Down);
        assert!(!sm.is_connected());
    }
}
