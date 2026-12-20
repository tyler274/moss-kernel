//! MediaTek USB Bluetooth (`0e8d:0717`, `btusb`/`btmtk`) pure-safe framing and patch FSM.
//!
//! Provides HCI command/event framing, WMT-over-HCI vendor command helpers,
//! the patch-download state machine (no firmware blobs bundled), and the
//! device quirk table targeting Cyrene's MT7925 Bluetooth combo radio.

/// MediaTek USB vendor ID (`0e8d`).
pub const MT7925_BT_USB_VENDOR: u16 = 0x0e8d;
/// MediaTek MT7925 Bluetooth USB product ID (`0717`).
pub const MT7925_BT_USB_PRODUCT: u16 = 0x0717;

/// Vendor-specific HCI opcode used by MediaTek WMT-over-HCI (`OGF=0x3f, OCF=0x006f`).
pub const WMT_HCI_OPCODE: u16 = 0xfc6f;
/// Vendor-specific HCI event code returned for MediaTek WMT responses.
pub const WMT_HCI_EVENT_CODE: u8 = 0xe4;
/// Maximum patch chunk payload carried in a single WMT download command.
pub const WMT_MAX_PATCH_CHUNK: usize = 240;

/// Errors returned by HCI framing and WMT patch-download helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HciError {
    /// Input buffer is shorter than the header or declared parameter length.
    BufferTooShort,
    /// Output buffer cannot hold the encoded packet.
    BufferTooSmall,
    /// Packet type or header byte is unrecognized.
    InvalidPacketType,
    /// Parameter length does not match the slice length or exceeds limits.
    InvalidLength,
    /// WMT vendor event header or status byte is malformed.
    InvalidWmtEvent,
    /// State-machine operation is invalid in the current patch phase.
    InvalidState,
    /// Patch chunk size is zero or exceeds [`WMT_MAX_PATCH_CHUNK`].
    InvalidChunkSize,
    /// Patch chunk sequence number does not match the expected monotonic value.
    SequenceMismatch,
    /// Patch bytes exceed the declared total size.
    SizeOverflow,
}

/// HCI transport packet indicator byte (Bluetooth Core Specification H:4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HciPacketType {
    /// HCI command packet (host -> controller).
    Command = 0x01,
    /// Asynchronous connection-less data packet.
    AclData = 0x02,
    /// Synchronous connection-oriented audio packet.
    ScoData = 0x03,
    /// HCI event packet (controller -> host).
    Event = 0x04,
    /// Isochronous data packet (LE Audio).
    IsoData = 0x05,
}

impl HciPacketType {
    /// Parses an H:4 packet indicator byte.
    pub const fn from_byte(raw: u8) -> Result<Self, HciError> {
        match raw {
            0x01 => Ok(Self::Command),
            0x02 => Ok(Self::AclData),
            0x03 => Ok(Self::ScoData),
            0x04 => Ok(Self::Event),
            0x05 => Ok(Self::IsoData),
            _ => Err(HciError::InvalidPacketType),
        }
    }
}

/// Packs a 6-bit OGF and 10-bit OCF into a 16-bit HCI opcode.
pub const fn pack_opcode(ogf: u8, ocf: u16) -> u16 {
    (((ogf & 0x3f) as u16) << 10) | (ocf & 0x03ff)
}

/// Splits a 16-bit HCI opcode into `(ogf, ocf)`.
pub const fn unpack_opcode(opcode: u16) -> (u8, u16) {
    (((opcode >> 10) & 0x3f) as u8, opcode & 0x03ff)
}

/// Decoded HCI command header (`opcode`, `param_len`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HciCommand {
    /// 16-bit command opcode (`OGF << 10 | OCF`).
    pub opcode: u16,
    /// Parameter length byte following the header.
    pub param_len: u8,
}

impl HciCommand {
    /// Encodes an H:4-prefixed HCI command packet into `out`.
    pub fn encode(&self, params: &[u8], out: &mut [u8]) -> Result<usize, HciError> {
        if params.len() != usize::from(self.param_len) {
            return Err(HciError::InvalidLength);
        }
        let total = 4usize
            .checked_add(params.len())
            .ok_or(HciError::InvalidLength)?;
        if out.len() < total {
            return Err(HciError::BufferTooSmall);
        }
        out[0] = HciPacketType::Command as u8;
        out[1..3].copy_from_slice(&self.opcode.to_le_bytes());
        out[3] = self.param_len;
        out[4..total].copy_from_slice(params);
        Ok(total)
    }

    /// Decodes an H:4-prefixed HCI command packet and returns its parameter slice.
    pub fn decode(packet: &[u8]) -> Result<(Self, &[u8]), HciError> {
        if packet.len() < 4 {
            return Err(HciError::BufferTooShort);
        }
        if packet[0] != HciPacketType::Command as u8 {
            return Err(HciError::InvalidPacketType);
        }
        let opcode = u16::from_le_bytes([packet[1], packet[2]]);
        let param_len = packet[3];
        let total = 4 + usize::from(param_len);
        if packet.len() < total {
            return Err(HciError::BufferTooShort);
        }
        if packet.len() != total {
            return Err(HciError::InvalidLength);
        }
        Ok((Self { opcode, param_len }, &packet[4..total]))
    }
}

/// Decoded HCI event header (`event_code`, `param_len`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HciEvent {
    /// HCI event code byte.
    pub event_code: u8,
    /// Parameter length byte following the header.
    pub param_len: u8,
}

impl HciEvent {
    /// Encodes an H:4-prefixed HCI event packet into `out`.
    pub fn encode(&self, params: &[u8], out: &mut [u8]) -> Result<usize, HciError> {
        if params.len() != usize::from(self.param_len) {
            return Err(HciError::InvalidLength);
        }
        let total = 3usize
            .checked_add(params.len())
            .ok_or(HciError::InvalidLength)?;
        if out.len() < total {
            return Err(HciError::BufferTooSmall);
        }
        out[0] = HciPacketType::Event as u8;
        out[1] = self.event_code;
        out[2] = self.param_len;
        out[3..total].copy_from_slice(params);
        Ok(total)
    }

    /// Decodes an H:4-prefixed HCI event packet and returns its parameter slice.
    pub fn decode(packet: &[u8]) -> Result<(Self, &[u8]), HciError> {
        if packet.len() < 3 {
            return Err(HciError::BufferTooShort);
        }
        if packet[0] != HciPacketType::Event as u8 {
            return Err(HciError::InvalidPacketType);
        }
        let event_code = packet[1];
        let param_len = packet[2];
        let total = 3 + usize::from(param_len);
        if packet.len() < total {
            return Err(HciError::BufferTooShort);
        }
        if packet.len() != total {
            return Err(HciError::InvalidLength);
        }
        Ok((
            Self {
                event_code,
                param_len,
            },
            &packet[3..total],
        ))
    }
}

/// Parsed MediaTek WMT-over-HCI vendor event header (`event_code = 0xe4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WmtEvent {
    /// WMT sub-opcode echoed by the controller.
    pub wmt_op: u8,
    /// Status code (`0x00` indicates success).
    pub status: u8,
}

impl WmtEvent {
    /// Parses a WMT vendor event from decoded [`HciEvent`] header and parameters.
    pub fn parse(event: &HciEvent, params: &[u8]) -> Result<Self, HciError> {
        if event.event_code != WMT_HCI_EVENT_CODE || params.len() < 4 {
            return Err(HciError::InvalidWmtEvent);
        }
        // MediaTek WMT event prefix: `0x04` (HCI vendor subtype), `wmt_op`, payload len LE16, status.
        if params[0] != 0x04 {
            return Err(HciError::InvalidWmtEvent);
        }
        let declared_len = usize::from(u16::from_le_bytes([params[2], params[3]]));
        if params.len() < 4 + declared_len || declared_len == 0 {
            return Err(HciError::InvalidWmtEvent);
        }
        Ok(Self {
            wmt_op: params[1],
            status: params[4],
        })
    }
}

/// Phase of the MediaTek WMT Bluetooth firmware patch download lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchPhase {
    /// Controller freshly probed or reset.
    Idle,
    /// Querying chip ROM/patch version.
    QueryVersion,
    /// Streaming patch chunks sequentially over WMT-over-HCI.
    Downloading {
        /// Total expected patch size in bytes.
        total_bytes: u32,
        /// Bytes accepted so far (`sent_bytes <= total_bytes`).
        sent_bytes: u32,
        /// Expected sequence counter for the next chunk.
        next_chunk_seq: u16,
    },
    /// Activating the uploaded patch image.
    Activating,
    /// Issuing WMT `FUNC_CTRL` power-on.
    FuncOn,
    /// Controller operational and ready for HCI traffic.
    Ready,
    /// Fatal error encountered; must call `reset()`.
    Failed,
}

/// Pure-safe WMT patch-download and bring-up state machine for `btmtk`.
#[derive(Clone, Debug)]
pub struct PatchStateMachine {
    phase: PatchPhase,
}

impl Default for PatchStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl PatchStateMachine {
    /// Creates a new state machine in [`PatchPhase::Idle`].
    pub const fn new() -> Self {
        Self {
            phase: PatchPhase::Idle,
        }
    }

    /// Returns the current patch phase.
    pub const fn phase(&self) -> PatchPhase {
        self.phase
    }

    /// Transitions `Idle -> QueryVersion`.
    pub fn begin_query_version(&mut self) -> Result<(), HciError> {
        if self.phase != PatchPhase::Idle {
            return Err(HciError::InvalidState);
        }
        self.phase = PatchPhase::QueryVersion;
        Ok(())
    }

    /// Transitions `QueryVersion -> Downloading`.
    pub fn begin_download(&mut self, total_bytes: u32) -> Result<(), HciError> {
        if self.phase != PatchPhase::QueryVersion {
            return Err(HciError::InvalidState);
        }
        if total_bytes == 0 {
            return Err(HciError::InvalidLength);
        }
        self.phase = PatchPhase::Downloading {
            total_bytes,
            sent_bytes: 0,
            next_chunk_seq: 0,
        };
        Ok(())
    }

    /// Records one transmitted patch chunk, enforcing bounds and sequence monotonicity.
    pub fn push_chunk(&mut self, seq: u16, chunk_len: usize) -> Result<(), HciError> {
        let PatchPhase::Downloading {
            total_bytes,
            sent_bytes,
            next_chunk_seq,
        } = self.phase
        else {
            return Err(HciError::InvalidState);
        };
        if seq != next_chunk_seq {
            return Err(HciError::SequenceMismatch);
        }
        if chunk_len == 0 || chunk_len > WMT_MAX_PATCH_CHUNK {
            return Err(HciError::InvalidChunkSize);
        }
        let chunk_u32 = u32::try_from(chunk_len).map_err(|_| HciError::InvalidChunkSize)?;
        let new_sent = sent_bytes
            .checked_add(chunk_u32)
            .ok_or(HciError::SizeOverflow)?;
        if new_sent > total_bytes {
            return Err(HciError::SizeOverflow);
        }
        self.phase = PatchPhase::Downloading {
            total_bytes,
            sent_bytes: new_sent,
            next_chunk_seq: next_chunk_seq.wrapping_add(1),
        };
        Ok(())
    }

    /// Activates the patch once all `total_bytes` have been transmitted.
    pub fn activate_patch(&mut self) -> Result<(), HciError> {
        let PatchPhase::Downloading {
            total_bytes,
            sent_bytes,
            ..
        } = self.phase
        else {
            return Err(HciError::InvalidState);
        };
        if sent_bytes != total_bytes {
            return Err(HciError::InvalidLength);
        }
        self.phase = PatchPhase::Activating;
        Ok(())
    }

    /// Advances `Activating -> FuncOn`.
    pub fn begin_func_on(&mut self) -> Result<(), HciError> {
        if self.phase != PatchPhase::Activating {
            return Err(HciError::InvalidState);
        }
        self.phase = PatchPhase::FuncOn;
        Ok(())
    }

    /// Advances `FuncOn -> Ready`.
    pub fn mark_ready(&mut self) -> Result<(), HciError> {
        if self.phase != PatchPhase::FuncOn {
            return Err(HciError::InvalidState);
        }
        self.phase = PatchPhase::Ready;
        Ok(())
    }

    /// Marks a fatal failure; call [`Self::reset`] to recover.
    pub fn mark_failed(&mut self) {
        self.phase = PatchPhase::Failed;
    }

    /// Resets the controller state machine back to [`PatchPhase::Idle`].
    pub fn reset(&mut self) {
        self.phase = PatchPhase::Idle;
    }
}

/// Feature and reset quirks for a MediaTek USB Bluetooth controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtMtkQuirks {
    /// Controller uses WMT-over-HCI (`0xfc6f` / `0xe4`) for firmware bring-up.
    pub wmt_over_hci: bool,
    /// Requires USB interface reset / alt-setting toggle on recovery.
    pub reset_via_usb_alt: bool,
    /// Requires explicit WMT `FUNC_CTRL` power-on before normal HCI traffic.
    pub requires_func_ctrl: bool,
    /// Supports Bluetooth LE Audio.
    pub supports_le_audio: bool,
    /// Supports USB isochronous audio channels.
    pub supports_iso_channels: bool,
}

/// Device table entry mapping a USB `VID:PID` to [`BtMtkQuirks`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtMtkQuirkEntry {
    /// USB Vendor ID.
    pub vendor: u16,
    /// USB Product ID.
    pub product: u16,
    /// Quirk flags for this adapter.
    pub quirks: BtMtkQuirks,
}

/// Known MediaTek `btmtk` USB Bluetooth adapters.
pub const BTMTK_QUIRKS: &[BtMtkQuirkEntry] = &[BtMtkQuirkEntry {
    vendor: MT7925_BT_USB_VENDOR,
    product: MT7925_BT_USB_PRODUCT,
    quirks: BtMtkQuirks {
        wmt_over_hci: true,
        reset_via_usb_alt: true,
        requires_func_ctrl: true,
        supports_le_audio: true,
        supports_iso_channels: true,
    },
}];

/// Looks up quirk flags for a MediaTek USB Bluetooth device by `VID:PID`.
pub fn lookup_btmtk_quirks(vendor: u16, product: u16) -> Option<BtMtkQuirks> {
    let mut i = 0;
    while i < BTMTK_QUIRKS.len() {
        let entry = BTMTK_QUIRKS[i];
        if entry.vendor == vendor && entry.product == product {
            return Some(entry.quirks);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hci_command_and_event_roundtrip() {
        let opcode = pack_opcode(0x3f, 0x006f);
        assert_eq!(opcode, WMT_HCI_OPCODE);
        assert_eq!(unpack_opcode(opcode), (0x3f, 0x006f));

        let cmd = HciCommand {
            opcode,
            param_len: 3,
        };
        let mut buf = [0u8; 16];
        let n = cmd.encode(&[0x01, 0x02, 0x03], &mut buf).unwrap();
        let (dec, params) = HciCommand::decode(&buf[..n]).unwrap();
        assert_eq!(dec, cmd);
        assert_eq!(params, &[0x01, 0x02, 0x03]);
        assert_eq!(HciCommand::decode(&buf[..2]), Err(HciError::BufferTooShort));

        let evt = HciEvent {
            event_code: WMT_HCI_EVENT_CODE,
            param_len: 5,
        };
        let ev_params = [0x04, 0x01, 0x01, 0x00, 0x00];
        let m = evt.encode(&ev_params, &mut buf).unwrap();
        let (dec_ev, dec_p) = HciEvent::decode(&buf[..m]).unwrap();
        assert_eq!(dec_ev, evt);
        let wmt = WmtEvent::parse(&dec_ev, dec_p).unwrap();
        assert_eq!(wmt.wmt_op, 0x01);
        assert_eq!(wmt.status, 0x00);
    }

    #[test]
    fn patch_download_lifecycle_and_guards() {
        let mut sm = PatchStateMachine::new();
        assert_eq!(sm.activate_patch(), Err(HciError::InvalidState));
        sm.begin_query_version().unwrap();
        assert_eq!(sm.begin_download(0), Err(HciError::InvalidLength));
        sm.begin_download(300).unwrap();
        assert_eq!(sm.push_chunk(1, 100), Err(HciError::SequenceMismatch));
        assert_eq!(sm.push_chunk(0, 0), Err(HciError::InvalidChunkSize));
        assert_eq!(
            sm.push_chunk(0, WMT_MAX_PATCH_CHUNK + 1),
            Err(HciError::InvalidChunkSize)
        );
        sm.push_chunk(0, 200).unwrap();
        assert_eq!(sm.activate_patch(), Err(HciError::InvalidLength));
        assert_eq!(sm.push_chunk(1, 101), Err(HciError::SizeOverflow));
        sm.push_chunk(1, 100).unwrap();
        sm.activate_patch().unwrap();
        sm.begin_func_on().unwrap();
        sm.mark_ready().unwrap();
        assert_eq!(sm.phase(), PatchPhase::Ready);

        sm.mark_failed();
        assert_eq!(sm.phase(), PatchPhase::Failed);
        sm.reset();
        assert_eq!(sm.phase(), PatchPhase::Idle);
    }

    #[test]
    fn btmtk_quirks_lookup() {
        let q = lookup_btmtk_quirks(MT7925_BT_USB_VENDOR, MT7925_BT_USB_PRODUCT).unwrap();
        assert!(q.wmt_over_hci);
        assert!(q.requires_func_ctrl);
        assert!(q.supports_le_audio);
        assert_eq!(lookup_btmtk_quirks(0x1234, 0x5678), None);
    }
}
