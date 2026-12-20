//! GSP-RM shared message queue (`msgq` v0) layout, element framing, and the
//! host side of the boot handshake.
//!
//! Pure, allocation-free, `#![forbid(unsafe_code)]` logic over byte slices so
//! that every parser here can be exercised on the host with synthetic queues
//! and bounded with Kani. Nothing in this module touches MMIO, starts
//! firmware, or proves that a real GSP answered.
//!
//! Layout follows the MIT-licensed `open-gpu-kernel-modules` r535 sources
//! (`msgq_priv.h`, `message_queue_priv.h`, `message_queue_cpu.c`) as also
//! consumed by Nouveau (`nvkm/subdev/gsp/r535.c`):
//!
//! ```text
//! queue backing store (one per direction, page aligned)
//!   0x0000  msgqTxHeader  (32 bytes, written by the producer)
//!   0x0020  msgqRxHeader  (4 bytes,  readPtr written by the consumer)
//!   entryOff (0x1000) .. size: msgCount entries of msgSize (0x1000) bytes
//!
//! element (one or more consecutive entries)
//!   0x00  authTagBuffer[16]
//!   0x10  aadBuffer[16]
//!   0x20  checkSum   (xor-fold of all u64 words in the element == 0)
//!   0x24  seqNum
//!   0x28  elemCount  (number of 4 KiB entries this element spans)
//!   0x2C  pad
//!   0x30  rpc_message_header_v + payload
//! ```

use crate::nvidia::{
    GspEventCode, GspRpcHeader, NV_VGPU_MSG_HEADER_VERSION, NV_VGPU_MSG_SIGNATURE_VALID,
};

/// `msgq` protocol version understood by r535 firmware.
pub const MSGQ_VERSION: u32 = 0;
/// Serialized `msgqTxHeader` size.
pub const MSGQ_TX_HEADER_SIZE: usize = 32;
/// Byte offset of `msgqRxHeader::readPtr` inside a queue backing store.
pub const MSGQ_RX_HEADER_OFFSET: u32 = MSGQ_TX_HEADER_SIZE as u32;
/// Queue entry size and alignment (`GSP_MSG_QUEUE_ELEMENT_SIZE_MIN`).
pub const GSP_MSG_ENTRY_SIZE: usize = 0x1000;
/// Largest element (`GSP_MSG_QUEUE_ELEMENT_SIZE_MAX`, 16 entries).
pub const GSP_MSG_ELEMENT_MAX: usize = GSP_MSG_ENTRY_SIZE * 16;
/// Size of the element header preceding the RPC header.
pub const GSP_MSG_ELEMENT_HDR_SIZE: usize = 0x30;
/// Largest RPC (`rpc_message_header_v` + payload) that fits in one element.
pub const GSP_MSG_RPC_MAX: usize = GSP_MSG_ELEMENT_MAX - GSP_MSG_ELEMENT_HDR_SIZE;
/// Largest ring accepted (a 4 GiB backing store of 4 KiB entries).
pub const MAX_RING_ENTRIES: u32 = 1 << 20;
/// `msgqTxHeader::flags` bit asking the peer to swap RX headers.
pub const MSGQ_FLAGS_SWAP_RX: u32 = 1;

/// `NV_VGPU_MSG_FUNCTION_CONTINUATION_RECORD`.
pub const NV_VGPU_MSG_FUNCTION_CONTINUATION_RECORD: u32 = 71;
/// `NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO`.
pub const NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO: u32 = 72;
/// `NV_VGPU_MSG_FUNCTION_SET_REGISTRY`.
pub const NV_VGPU_MSG_FUNCTION_SET_REGISTRY: u32 = 73;
/// `NV_VGPU_MSG_EVENT_GSP_INIT_DONE`.
pub const NV_VGPU_MSG_EVENT_GSP_INIT_DONE: u32 = 0x1001;
/// `NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER`.
pub const NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER: u32 = 0x1002;
/// `NV_VGPU_MSG_EVENT_OS_ERROR_LOG`.
pub const NV_VGPU_MSG_EVENT_OS_ERROR_LOG: u32 = 0x1006;
/// `NV_VGPU_MSG_EVENT_UCODE_LIBOS_PRINT`.
pub const NV_VGPU_MSG_EVENT_UCODE_LIBOS_PRINT: u32 = 0x100c;
/// `NV_VGPU_MSG_EVENT_GSP_LOCKDOWN_NOTICE`.
pub const NV_VGPU_MSG_EVENT_GSP_LOCKDOWN_NOTICE: u32 = 0x101d;

/// Size of `rpc_message_header_v` on the wire (the last word is the
/// `spare`/`cpuRmGfid` union in r535, not a CRC).
pub const RPC_HEADER_SIZE: usize = GspRpcHeader::WIRE_SIZE;

/// Errors from validating queue headers, elements, and handshake progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsgqError {
    /// Backing store or element is shorter than a declared length.
    Truncated,
    /// `msgqTxHeader` fields are inconsistent with the backing store.
    BadQueueHeader,
    /// A ring pointer is outside `0..msgCount`.
    PointerOutOfRange,
    /// Not enough free entries to enqueue the element.
    QueueFull,
    /// Element `elemCount` is zero, too large, or exceeds available entries.
    BadElementCount,
    /// Element xor-fold checksum is not zero.
    Checksum,
    /// Element `seqNum` does not match the expected receive sequence.
    Sequence {
        /// Sequence the consumer expected next.
        expected: u32,
        /// Sequence carried by the element.
        found: u32,
    },
    /// RPC header has the wrong version or signature.
    BadRpcHeader,
    /// RPC `length` is smaller than the header or larger than the element.
    BadRpcLength,
    /// Payload too large to fit a single element.
    TooLarge,
    /// A cursor's ring size does not match the queue it is used with.
    CursorMismatch,
    /// A CPU sequencer command has an unknown opcode.
    SeqOpcode(u32),
    /// A sequencer `REG_STORE` names a save slot `>= SEQ_SAVE_SLOTS`.
    SeqSaveSlot(u32),
}

/// Producer-owned `msgqTxHeader` (little-endian, 32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsgqTxHeader {
    /// Protocol version ([`MSGQ_VERSION`]).
    pub version: u32,
    /// Backing store size in bytes (page aligned).
    pub size: u32,
    /// Entry size in bytes.
    pub msg_size: u32,
    /// Number of entries in the ring.
    pub msg_count: u32,
    /// Producer write pointer (`0..msg_count`).
    pub write_ptr: u32,
    /// [`MSGQ_FLAGS_SWAP_RX`] when the peer owns our RX header.
    pub flags: u32,
    /// Offset of `msgqRxHeader` from the start of the backing store.
    pub rx_hdr_off: u32,
    /// Offset of the first entry from the start of the backing store.
    pub entry_off: u32,
}

fn rd32(buf: &[u8], off: usize) -> Result<u32, MsgqError> {
    buf.get(off..off.checked_add(4).ok_or(MsgqError::Truncated)?)
        .and_then(|s| s.first_chunk::<4>())
        .map(|b| u32::from_le_bytes(*b))
        .ok_or(MsgqError::Truncated)
}

fn wr32(buf: &mut [u8], off: usize, v: u32) -> Result<(), MsgqError> {
    buf.get_mut(off..off.checked_add(4).ok_or(MsgqError::Truncated)?)
        .ok_or(MsgqError::Truncated)?
        .copy_from_slice(&v.to_le_bytes());
    Ok(())
}

impl MsgqTxHeader {
    /// Layout used by the CPU for a `size`-byte queue: one header page, then
    /// 4 KiB entries. Returns `None` unless `size` is page aligned and holds at
    /// least two entries.
    pub const fn for_queue(size: u32) -> Option<Self> {
        let entry = GSP_MSG_ENTRY_SIZE as u32;
        if !size.is_multiple_of(entry) || size < 3 * entry {
            return None;
        }
        Some(Self {
            version: MSGQ_VERSION,
            size,
            msg_size: entry,
            msg_count: (size - entry) / entry,
            write_ptr: 0,
            flags: MSGQ_FLAGS_SWAP_RX,
            rx_hdr_off: MSGQ_RX_HEADER_OFFSET,
            entry_off: entry,
        })
    }

    /// Serializes to the 32-byte wire layout.
    pub fn to_le_bytes(&self) -> [u8; MSGQ_TX_HEADER_SIZE] {
        let mut out = [0u8; MSGQ_TX_HEADER_SIZE];
        let fields = [
            self.version,
            self.size,
            self.msg_size,
            self.msg_count,
            self.write_ptr,
            self.flags,
            self.rx_hdr_off,
            self.entry_off,
        ];
        for (chunk, v) in out.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// Parses and validates a peer-written header against the `backing_len`
    /// bytes actually shared with it. Every entry must lie inside the store.
    pub fn parse(buf: &[u8], backing_len: usize) -> Result<Self, MsgqError> {
        let h = Self {
            version: rd32(buf, 0)?,
            size: rd32(buf, 4)?,
            msg_size: rd32(buf, 8)?,
            msg_count: rd32(buf, 12)?,
            write_ptr: rd32(buf, 16)?,
            flags: rd32(buf, 20)?,
            rx_hdr_off: rd32(buf, 24)?,
            entry_off: rd32(buf, 28)?,
        };
        h.validate(backing_len)?;
        Ok(h)
    }

    fn validate(&self, backing_len: usize) -> Result<(), MsgqError> {
        let entries_end = (self.msg_count as u64) * (self.msg_size as u64) + self.entry_off as u64;
        if self.version != MSGQ_VERSION
            || self.msg_size as usize != GSP_MSG_ENTRY_SIZE
            || self.msg_count < 2
            || !(self.entry_off as usize).is_multiple_of(GSP_MSG_ENTRY_SIZE)
            || (self.entry_off as usize) < MSGQ_TX_HEADER_SIZE + 4
            || self.size as usize > backing_len
            || entries_end > self.size as u64
            || (self.rx_hdr_off as u64) + 4 > self.entry_off as u64
            || (self.rx_hdr_off as usize) < MSGQ_TX_HEADER_SIZE
        {
            return Err(MsgqError::BadQueueHeader);
        }
        if self.write_ptr >= self.msg_count {
            return Err(MsgqError::PointerOutOfRange);
        }
        Ok(())
    }

    /// Returns `true` when [`MSGQ_FLAGS_SWAP_RX`] is set in `flags`.
    pub const fn has_swap_rx(&self) -> bool {
        (self.flags & MSGQ_FLAGS_SWAP_RX) != 0
    }

    /// Byte range of `slot` in the backing store.
    pub fn entry_range(&self, slot: u32) -> core::ops::Range<usize> {
        let start = self.entry_off as usize + slot as usize * GSP_MSG_ENTRY_SIZE;
        start..start + GSP_MSG_ENTRY_SIZE
    }
}

/// xor-fold of every little-endian `u64` word in `data`, folded to 32 bits.
/// A trailing partial word is zero-padded, matching `_checkSum32`.
pub fn xor_fold_checksum(data: &[u8]) -> u32 {
    let (words, tail) = data.as_chunks::<8>();
    let mut acc = words
        .iter()
        .fold(0u64, |acc, w| acc ^ u64::from_le_bytes(*w));
    if !tail.is_empty() {
        let mut last = [0u8; 8];
        last[..tail.len()].copy_from_slice(tail);
        acc ^= u64::from_le_bytes(last);
    }
    ((acc >> 32) as u32) ^ (acc as u32)
}

/// RPC header for r535 queues. Unlike [`GspRpcHeader::build`], the last word
/// is the `spare` union (zero), not a CRC; integrity comes from the element
/// checksum. `rpc_result` fields start at `0xffffffff` like the reference
/// driver so an unanswered command never reads as `NV_OK`.
pub fn rpc_header(function: u32, payload_len: usize) -> Result<[u8; RPC_HEADER_SIZE], MsgqError> {
    if payload_len > GSP_MSG_RPC_MAX - RPC_HEADER_SIZE {
        return Err(MsgqError::TooLarge);
    }
    let fields = [
        NV_VGPU_MSG_HEADER_VERSION,
        NV_VGPU_MSG_SIGNATURE_VALID,
        (RPC_HEADER_SIZE + payload_len) as u32,
        function,
        u32::MAX,
        u32::MAX,
        0,
        0,
    ];
    let mut out = [0u8; RPC_HEADER_SIZE];
    for (chunk, v) in out.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
        chunk.copy_from_slice(&v.to_le_bytes());
    }
    Ok(out)
}

/// Number of 4 KiB entries an RPC of `rpc_len` bytes occupies.
pub const fn element_entries(rpc_len: usize) -> usize {
    (GSP_MSG_ELEMENT_HDR_SIZE + rpc_len).div_ceil(GSP_MSG_ENTRY_SIZE)
}

/// Encodes one complete element (`header + rpc + payload`, zero padded to a
/// whole number of entries) into `out`, returning the entry count.
///
/// `out` must be at least `element_entries(..) * 4 KiB`; trailing bytes up to
/// that length are zeroed so stale data never leaks into the checksum.
pub fn encode_element(
    out: &mut [u8],
    seq: u32,
    function: u32,
    payload: &[u8],
) -> Result<u32, MsgqError> {
    let rpc = rpc_header(function, payload.len())?;
    let rpc_len = RPC_HEADER_SIZE + payload.len();
    let entries = element_entries(rpc_len);
    let len = entries * GSP_MSG_ENTRY_SIZE;
    let elem = out.get_mut(..len).ok_or(MsgqError::Truncated)?;
    elem.fill(0);
    wr32(elem, 0x24, seq)?;
    wr32(elem, 0x28, entries as u32)?;
    let body = GSP_MSG_ELEMENT_HDR_SIZE;
    elem[body..body + RPC_HEADER_SIZE].copy_from_slice(&rpc);
    elem[body + RPC_HEADER_SIZE..body + rpc_len].copy_from_slice(payload);
    let csum = xor_fold_checksum(elem);
    wr32(elem, 0x20, csum)?;
    Ok(entries as u32)
}

/// A validated, decoded inbound RPC borrowed from an owned element copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboundRpc<'a> {
    /// Element sequence number.
    pub seq: u32,
    /// Entries consumed by this element.
    pub entries: u32,
    /// `rpc_message_header_v::function`.
    pub function: u32,
    /// `NV_STATUS` reported by GSP-RM.
    pub rpc_result: u32,
    /// Extended status.
    pub rpc_result_private: u32,
    /// Payload bytes after the RPC header, bounded by `length`.
    pub payload: &'a [u8],
}

impl InboundRpc<'_> {
    /// Function interpreted as a [`GspEventCode`].
    pub const fn event(&self) -> GspEventCode {
        GspEventCode::from_raw(self.function)
    }
}

/// Reads `elemCount` from the first entry of an element so the caller knows
/// how many entries to copy before calling [`decode_element`]. The value is
/// bounded by `available` (entries the producer has published) and the
/// 16-entry element maximum.
pub fn peek_element_entries(first_entry: &[u8], available: u32) -> Result<u32, MsgqError> {
    let n = rd32(first_entry, 0x28)?;
    if n == 0 || n as usize > GSP_MSG_ELEMENT_MAX / GSP_MSG_ENTRY_SIZE || n > available {
        return Err(MsgqError::BadElementCount);
    }
    Ok(n)
}

/// Validates a fully copied element: entry count, checksum, sequence, RPC
/// header, and that `length` stays inside the element.
pub fn decode_element(elem: &[u8], expected_seq: u32) -> Result<InboundRpc<'_>, MsgqError> {
    let entries = rd32(elem, 0x28)?;
    if entries == 0 || entries as usize > GSP_MSG_ELEMENT_MAX / GSP_MSG_ENTRY_SIZE {
        return Err(MsgqError::BadElementCount);
    }
    let len = entries as usize * GSP_MSG_ENTRY_SIZE;
    if elem.len() != len {
        return Err(MsgqError::Truncated);
    }
    if xor_fold_checksum(elem) != 0 {
        return Err(MsgqError::Checksum);
    }
    let found = rd32(elem, 0x24)?;
    if found != expected_seq {
        return Err(MsgqError::Sequence {
            expected: expected_seq,
            found,
        });
    }
    let rpc = &elem[GSP_MSG_ELEMENT_HDR_SIZE..];
    if rd32(rpc, 0)? != NV_VGPU_MSG_HEADER_VERSION || rd32(rpc, 4)? != NV_VGPU_MSG_SIGNATURE_VALID {
        return Err(MsgqError::BadRpcHeader);
    }
    let length = rd32(rpc, 8)? as usize;
    if length < RPC_HEADER_SIZE || length > rpc.len() {
        return Err(MsgqError::BadRpcLength);
    }
    Ok(InboundRpc {
        seq: found,
        entries,
        function: rd32(rpc, 12)?,
        rpc_result: rd32(rpc, 16)?,
        rpc_result_private: rd32(rpc, 20)?,
        payload: &rpc[RPC_HEADER_SIZE..length],
    })
}

/// CPU-side cursor for one unidirectional queue. Pointers are always
/// `< msg_count`; values read from shared memory are range-checked before
/// they influence any index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsgqCursor {
    msg_count: u32,
    write_ptr: u32,
    read_ptr: u32,
    seq: u32,
}

impl MsgqCursor {
    /// Fresh cursor for a ring of `2..=MAX_RING_ENTRIES` entries, so pointer
    /// sums (`ptr + entries + msg_count`) cannot overflow `u32`.
    pub const fn new(msg_count: u32) -> Option<Self> {
        if msg_count < 2 || msg_count > MAX_RING_ENTRIES {
            return None;
        }
        Some(Self {
            msg_count,
            write_ptr: 0,
            read_ptr: 0,
            seq: 0,
        })
    }

    /// Entries in the ring.
    pub const fn msg_count(&self) -> u32 {
        self.msg_count
    }

    /// Local producer pointer (TX) or last-seen peer producer pointer (RX).
    pub const fn write_ptr(&self) -> u32 {
        self.write_ptr
    }

    /// Consumer pointer.
    pub const fn read_ptr(&self) -> u32 {
        self.read_ptr
    }

    /// Next element sequence number to send or expect.
    pub const fn seq(&self) -> u32 {
        self.seq
    }

    fn check(&self, ptr: u32) -> Result<u32, MsgqError> {
        if ptr < self.msg_count {
            Ok(ptr)
        } else {
            Err(MsgqError::PointerOutOfRange)
        }
    }

    /// Entries published but not yet consumed.
    pub const fn used(&self) -> u32 {
        (self.write_ptr + self.msg_count - self.read_ptr) % self.msg_count
    }

    /// Entries the producer may still fill (one slot stays empty).
    pub const fn free(&self) -> u32 {
        self.msg_count - 1 - self.used()
    }

    /// Records a peer-written consumer pointer (TX side).
    pub fn observe_read_ptr(&mut self, ptr: u32) -> Result<(), MsgqError> {
        self.read_ptr = self.check(ptr)?;
        Ok(())
    }

    /// Records a peer-written producer pointer (RX side).
    pub fn observe_write_ptr(&mut self, ptr: u32) -> Result<(), MsgqError> {
        self.write_ptr = self.check(ptr)?;
        Ok(())
    }

    /// Slots, in ring order, for an element of `entries` entries starting at
    /// `start`. Elements may wrap; each slot is still a whole entry.
    fn slots(&self, start: u32, entries: u32) -> impl Iterator<Item = u32> + '_ {
        (0..entries).map(move |i| (start % self.msg_count + i % self.msg_count) % self.msg_count)
    }

    /// Reserves `entries` slots at the write pointer. Returns the starting
    /// slot and sequence; the caller publishes with [`Self::commit_tx`].
    pub fn reserve_tx(&self, entries: u32) -> Result<(u32, u32), MsgqError> {
        if entries == 0 || entries > self.free() {
            return Err(MsgqError::QueueFull);
        }
        Ok((self.write_ptr, self.seq))
    }

    /// Advances the write pointer and sequence after an element is written.
    pub fn commit_tx(&mut self, entries: u32) {
        self.write_ptr = (self.write_ptr + entries % self.msg_count) % self.msg_count;
        self.seq = self.seq.wrapping_add(1);
    }

    /// Advances the read pointer and expected sequence after a valid element.
    pub fn commit_rx(&mut self, entries: u32) {
        self.skip_rx(entries);
        self.seq = self.seq.wrapping_add(1);
    }

    /// Advances the read pointer past a stale element without consuming a
    /// sequence number.
    fn skip_rx(&mut self, entries: u32) {
        self.read_ptr = (self.read_ptr + entries % self.msg_count) % self.msg_count;
    }
}

/// Phases of bringing up GSP-RM from the CPU's point of view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootPhase {
    /// Shared queues are laid out; no RPCs staged.
    QueuesReady,
    /// `GSP_SET_SYSTEM_INFO` and `SET_REGISTRY` are queued for the firmware
    /// to read once it starts.
    PreBootRpcsQueued,
    /// The booter has been launched; waiting for events from GSP.
    WaitingInitDone,
    /// GSP sent `GSP_INIT_DONE` with `NV_OK`.
    Running,
    /// The handshake failed; no further RPCs are accepted.
    Failed(HandshakeFailure),
}

/// Why the boot handshake stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeFailure {
    /// An event arrived in a phase that does not accept it.
    UnexpectedEvent(u32),
    /// GSP reported a non-zero `rpc_result` for `function`.
    RpcStatus {
        /// Function or event code.
        function: u32,
        /// Reported `NV_STATUS`.
        status: u32,
    },
    /// GSP sent a lockdown notice before init completed.
    Lockdown,
    /// The caller's poll budget ran out.
    Timeout,
    /// An inbound element failed validation.
    Malformed(MsgqError),
}

/// What the driver must do in response to an inbound event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeAction {
    /// Nothing to do; keep polling.
    Continue,
    /// Run the CPU sequencer payload (validated separately) and keep polling.
    RunSequencer,
    /// Firmware log or error record; record it and keep polling.
    Log,
    /// Handshake finished.
    Done,
}

/// Host-side GSP-RM boot handshake. It only orders transitions and checks
/// replies; the caller performs MMIO and firmware launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootHandshake {
    phase: BootPhase,
}

impl Default for BootHandshake {
    fn default() -> Self {
        Self::new()
    }
}

impl BootHandshake {
    /// Starts in [`BootPhase::QueuesReady`].
    pub const fn new() -> Self {
        Self {
            phase: BootPhase::QueuesReady,
        }
    }

    /// Current phase.
    pub const fn phase(&self) -> BootPhase {
        self.phase
    }

    fn fail(&mut self, why: HandshakeFailure) -> HandshakeFailure {
        self.phase = BootPhase::Failed(why);
        why
    }

    /// Records that both pre-boot RPCs were placed in the command queue.
    pub fn pre_boot_rpcs_queued(&mut self) -> Result<(), BootPhase> {
        match self.phase {
            BootPhase::QueuesReady => {
                self.phase = BootPhase::PreBootRpcsQueued;
                Ok(())
            }
            other => Err(other),
        }
    }

    /// Records that the booter was started and GSP may now write the status
    /// queue.
    pub fn booter_started(&mut self) -> Result<(), BootPhase> {
        match self.phase {
            BootPhase::PreBootRpcsQueued => {
                self.phase = BootPhase::WaitingInitDone;
                Ok(())
            }
            other => Err(other),
        }
    }

    pub(crate) fn fail_with(&mut self, why: HandshakeFailure) -> HandshakeFailure {
        self.fail(why)
    }

    /// Records that polling gave up without `GSP_INIT_DONE`.
    pub fn timed_out(&mut self) -> HandshakeFailure {
        self.fail(HandshakeFailure::Timeout)
    }

    /// Feeds one decoded status-queue element (or its decode error).
    pub fn on_message(
        &mut self,
        msg: Result<InboundRpc<'_>, MsgqError>,
    ) -> Result<HandshakeAction, HandshakeFailure> {
        if let BootPhase::Failed(why) = self.phase {
            return Err(why);
        }
        let msg = msg.map_err(|e| self.fail(HandshakeFailure::Malformed(e)))?;
        if self.phase != BootPhase::WaitingInitDone {
            return Err(self.fail(HandshakeFailure::UnexpectedEvent(msg.function)));
        }
        // Like nouveau's `r535_gsp_msg_recv`, a non-zero `rpc_result` fails
        // any message, events included: GSP-RM reports `NV_OK` on healthy
        // events, so a non-zero value is never a benign log record.
        if msg.rpc_result != 0 {
            return Err(self.fail(HandshakeFailure::RpcStatus {
                function: msg.function,
                status: msg.rpc_result,
            }));
        }
        match msg.function {
            NV_VGPU_MSG_EVENT_GSP_INIT_DONE => {
                self.phase = BootPhase::Running;
                Ok(HandshakeAction::Done)
            }
            NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER => Ok(HandshakeAction::RunSequencer),
            NV_VGPU_MSG_EVENT_OS_ERROR_LOG | NV_VGPU_MSG_EVENT_UCODE_LIBOS_PRINT => {
                Ok(HandshakeAction::Log)
            }
            NV_VGPU_MSG_EVENT_GSP_LOCKDOWN_NOTICE => Err(self.fail(HandshakeFailure::Lockdown)),
            // Replies to the pre-boot RPCs and unrelated events are drained.
            NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO | NV_VGPU_MSG_FUNCTION_SET_REGISTRY => {
                Ok(HandshakeAction::Continue)
            }
            f if f >= 0x1000 => Ok(HandshakeAction::Continue),
            f => Err(self.fail(HandshakeFailure::UnexpectedEvent(f))),
        }
    }
}

/// `GSP_SEQ_BUF_OPCODE` values from `rmgspseq.h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeqOp {
    /// `REG_WRITE { addr, val }`.
    RegWrite {
        /// Register offset.
        addr: u32,
        /// Value.
        val: u32,
    },
    /// `REG_MODIFY { addr, mask, val }`.
    RegModify {
        /// Register offset.
        addr: u32,
        /// Bits to replace.
        mask: u32,
        /// New bits.
        val: u32,
    },
    /// `REG_POLL { addr, mask, val, timeout, error }`.
    RegPoll {
        /// Register offset.
        addr: u32,
        /// Mask applied before compare.
        mask: u32,
        /// Expected masked value.
        val: u32,
        /// Timeout in microseconds (`0` selects the driver default).
        timeout_us: u32,
    },
    /// `DELAY_US { val }`.
    DelayUs(u32),
    /// `REG_STORE { addr, index }` with `index < 8`.
    RegStore {
        /// Register offset.
        addr: u32,
        /// Save-area slot.
        index: u32,
    },
    /// `CORE_RESET`.
    CoreReset,
    /// `CORE_START`.
    CoreStart,
    /// `CORE_WAIT_FOR_HALT`.
    CoreWaitForHalt,
    /// `CORE_RESUME`.
    CoreResume,
}

/// Size of the fixed `rpc_run_cpu_sequencer_v17_00` prefix.
pub const SEQ_PREFIX_SIZE: usize = 8 + 8 * 4;
/// Number of `regSaveArea` slots.
pub const SEQ_SAVE_SLOTS: u32 = 8;

/// Validated view of a `GSP_RUN_CPU_SEQUENCER` payload. Iterating yields
/// decoded ops; an op that would read past `cmdIndex` or the payload, an
/// unknown opcode, or an out-of-range save slot yields `Err` and stops.
#[derive(Clone, Copy, Debug)]
pub struct Sequencer<'a> {
    words: &'a [u8],
    cmd_dwords: usize,
}

impl<'a> Sequencer<'a> {
    /// Checks the prefix and that `cmdIndex <= bufferSizeDWord` and both fit
    /// in `payload`.
    pub fn parse(payload: &'a [u8]) -> Result<Self, MsgqError> {
        let buffer_dwords = rd32(payload, 0)? as usize;
        let cmd_dwords = rd32(payload, 4)? as usize;
        let words = payload.get(SEQ_PREFIX_SIZE..).ok_or(MsgqError::Truncated)?;
        if cmd_dwords > buffer_dwords || cmd_dwords > words.len() / 4 {
            return Err(MsgqError::Truncated);
        }
        Ok(Self {
            words: &words[..cmd_dwords * 4],
            cmd_dwords,
        })
    }

    /// Iterates commands in order.
    pub fn ops(&self) -> SeqIter<'a> {
        SeqIter {
            words: self.words,
            pos: 0,
            end: self.cmd_dwords,
            done: false,
        }
    }
}

/// Iterator returned by [`Sequencer::ops`].
#[derive(Clone, Debug)]
pub struct SeqIter<'a> {
    words: &'a [u8],
    pos: usize,
    end: usize,
    done: bool,
}

impl Iterator for SeqIter<'_> {
    type Item = Result<SeqOp, MsgqError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.pos >= self.end {
            return None;
        }
        let w = |i: usize| rd32(self.words, (self.pos + i) * 4);
        let res = (|| {
            let opcode = w(0)?;
            let (op, len) = match opcode {
                0 => (
                    SeqOp::RegWrite {
                        addr: w(1)?,
                        val: w(2)?,
                    },
                    2,
                ),
                1 => (
                    SeqOp::RegModify {
                        addr: w(1)?,
                        mask: w(2)?,
                        val: w(3)?,
                    },
                    3,
                ),
                2 => (
                    SeqOp::RegPoll {
                        addr: w(1)?,
                        mask: w(2)?,
                        val: w(3)?,
                        timeout_us: w(4)?,
                    },
                    5,
                ),
                3 => (SeqOp::DelayUs(w(1)?), 1),
                4 => {
                    let index = w(2)?;
                    if index >= SEQ_SAVE_SLOTS {
                        return Err(MsgqError::SeqSaveSlot(index));
                    }
                    (SeqOp::RegStore { addr: w(1)?, index }, 2)
                }
                5 => (SeqOp::CoreReset, 0),
                6 => (SeqOp::CoreStart, 0),
                7 => (SeqOp::CoreWaitForHalt, 0),
                8 => (SeqOp::CoreResume, 0),
                other => return Err(MsgqError::SeqOpcode(other)),
            };
            if self.pos + 1 + len > self.end {
                return Err(MsgqError::Truncated);
            }
            Ok((op, len))
        })();
        match res {
            Ok((op, len)) => {
                self.pos += 1 + len;
                Some(Ok(op))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

/// In-memory model of one shared queue backing store, used by both the
/// kernel (over a DMA buffer) and host tests (over a `Vec`).
///
/// With [`MSGQ_FLAGS_SWAP_RX`] (the only layout the CPU creates), each
/// store's `msgqRxHeader` holds the consumer pointer of the *other*
/// direction: the command queue's store carries the CPU's status-queue
/// `readPtr`, and the status queue's store carries GSP's command-queue
/// `readPtr` (nouveau `r535_gsp_shared_init`). So the command-queue producer
/// observes `statq.rx_read_ptr()`, and the CPU acknowledges status elements
/// with `cmdq.set_rx_read_ptr(..)`.
pub struct QueueView<'a> {
    buf: &'a mut [u8],
    hdr: MsgqTxHeader,
}

impl<'a> QueueView<'a> {
    /// Initializes a TX queue: writes the header and zeroes the RX pointer.
    pub fn init_tx(buf: &'a mut [u8]) -> Result<Self, MsgqError> {
        let size = u32::try_from(buf.len()).map_err(|_| MsgqError::BadQueueHeader)?;
        let hdr = MsgqTxHeader::for_queue(size).ok_or(MsgqError::BadQueueHeader)?;
        buf.fill(0);
        buf[..MSGQ_TX_HEADER_SIZE].copy_from_slice(&hdr.to_le_bytes());
        Ok(Self { buf, hdr })
    }

    /// Reads and validates a peer-initialized queue.
    pub fn attach(buf: &'a mut [u8]) -> Result<Self, MsgqError> {
        let hdr = MsgqTxHeader::parse(buf, buf.len())?;
        Ok(Self { buf, hdr })
    }

    /// Header validated at `init_tx`/`attach` time.
    pub const fn hdr(&self) -> &MsgqTxHeader {
        &self.hdr
    }

    /// Fresh cursor sized for this queue.
    pub fn cursor(&self) -> Result<MsgqCursor, MsgqError> {
        MsgqCursor::new(self.hdr.msg_count).ok_or(MsgqError::BadQueueHeader)
    }

    fn check_cursor(&self, cursor: &MsgqCursor) -> Result<(), MsgqError> {
        if cursor.msg_count == self.hdr.msg_count {
            Ok(())
        } else {
            Err(MsgqError::CursorMismatch)
        }
    }

    /// Current producer pointer stored in the header.
    pub fn write_ptr(&self) -> Result<u32, MsgqError> {
        rd32(self.buf, 16)
    }

    /// Publishes a new producer pointer.
    pub fn set_write_ptr(&mut self, ptr: u32) -> Result<(), MsgqError> {
        wr32(self.buf, 16, ptr)
    }

    /// Consumer pointer stored in this store's RX header (see the type docs
    /// for which direction it belongs to).
    pub fn rx_read_ptr(&self) -> Result<u32, MsgqError> {
        rd32(self.buf, self.hdr.rx_hdr_off as usize)
    }

    /// Publishes a consumer pointer into this store's RX header.
    pub fn set_rx_read_ptr(&mut self, ptr: u32) -> Result<(), MsgqError> {
        wr32(self.buf, self.hdr.rx_hdr_off as usize, ptr)
    }

    fn entry(&self, slot: u32) -> Result<&[u8], MsgqError> {
        self.buf
            .get(self.hdr.entry_range(slot))
            .ok_or(MsgqError::Truncated)
    }

    /// Copies an encoded element (whole entries) into ring slots starting at
    /// `start`.
    fn write_element(
        &mut self,
        cursor: &MsgqCursor,
        start: u32,
        elem: &[u8],
    ) -> Result<(), MsgqError> {
        let (entries, rest) = elem.as_chunks::<GSP_MSG_ENTRY_SIZE>();
        if !rest.is_empty() {
            return Err(MsgqError::Truncated);
        }
        let n = u32::try_from(entries.len()).map_err(|_| MsgqError::TooLarge)?;
        for (src, slot) in entries.iter().zip(cursor.slots(start, n)) {
            self.buf
                .get_mut(self.hdr.entry_range(slot))
                .ok_or(MsgqError::Truncated)?
                .copy_from_slice(src);
        }
        Ok(())
    }

    /// Overwrites one already-published entry. Host tests use this to patch
    /// `rpc_result` after [`send_rpc`]; production code does not.
    #[cfg(test)]
    fn overwrite_entry(&mut self, slot: u32, entry: &[u8]) -> Result<(), MsgqError> {
        self.buf
            .get_mut(self.hdr.entry_range(slot))
            .ok_or(MsgqError::Truncated)?
            .copy_from_slice(entry);
        Ok(())
    }

    /// Copies whole entries starting at `start` into `out`, whose length
    /// selects the entry count (one snapshot the caller then validates).
    fn read_element(
        &self,
        cursor: &MsgqCursor,
        start: u32,
        out: &mut [u8],
    ) -> Result<(), MsgqError> {
        let (entries, rest) = out.as_chunks_mut::<GSP_MSG_ENTRY_SIZE>();
        if !rest.is_empty() {
            return Err(MsgqError::Truncated);
        }
        let n = u32::try_from(entries.len()).map_err(|_| MsgqError::TooLarge)?;
        for (dst, slot) in entries.iter_mut().zip(cursor.slots(start, n)) {
            dst.copy_from_slice(self.entry(slot)?);
        }
        Ok(())
    }
}

/// Paired command (`CPU -> GSP`) and status (`GSP -> CPU`) queues using
/// [`MSGQ_FLAGS_SWAP_RX`].
///
/// The command queue's backing store holds the host's status-queue `readPtr`
/// in its RX header, and the status queue's backing store holds GSP's
/// command-queue `readPtr` in its RX header. All pointer helpers enforce that
/// swap and range-check against the *owning* queue's `msg_count`.
pub struct MsgqPair<'a> {
    cmd: QueueView<'a>,
    stat: QueueView<'a>,
}

impl<'a> MsgqPair<'a> {
    /// Attaches to an already initialized command/status queue pair and
    /// requires [`MSGQ_FLAGS_SWAP_RX`] on both headers.
    pub fn attach(cmd_buf: &'a mut [u8], stat_buf: &'a mut [u8]) -> Result<Self, MsgqError> {
        let cmd = QueueView::attach(cmd_buf)?;
        let stat = QueueView::attach(stat_buf)?;
        if !cmd.hdr().has_swap_rx() || !stat.hdr().has_swap_rx() {
            return Err(MsgqError::BadQueueHeader);
        }
        Ok(Self { cmd, stat })
    }

    /// Command queue view (CPU-produced).
    pub const fn cmd(&self) -> &QueueView<'a> {
        &self.cmd
    }

    /// Status queue view (GSP-produced).
    pub const fn stat(&self) -> &QueueView<'a> {
        &self.stat
    }

    /// Fresh cursor sized for the command queue.
    pub fn cmd_cursor(&self) -> Result<MsgqCursor, MsgqError> {
        self.cmd.cursor()
    }

    /// Fresh cursor sized for the status queue.
    pub fn stat_cursor(&self) -> Result<MsgqCursor, MsgqError> {
        self.stat.cursor()
    }

    /// Reads GSP's command-queue `readPtr` from the status queue's RX header.
    pub fn cmd_read_ptr(&self) -> Result<u32, MsgqError> {
        let ptr = self.stat.rx_read_ptr()?;
        if ptr < self.cmd.hdr().msg_count {
            Ok(ptr)
        } else {
            Err(MsgqError::PointerOutOfRange)
        }
    }

    /// Publishes GSP's command-queue `readPtr` into the status queue's RX
    /// header after checking it against the command queue's `msg_count`.
    pub fn set_cmd_read_ptr(&mut self, ptr: u32) -> Result<(), MsgqError> {
        if ptr >= self.cmd.hdr().msg_count {
            return Err(MsgqError::PointerOutOfRange);
        }
        self.stat.set_rx_read_ptr(ptr)
    }

    /// Reads the host's status-queue `readPtr` from the command queue's RX
    /// header.
    pub fn stat_read_ptr(&self) -> Result<u32, MsgqError> {
        let ptr = self.cmd.rx_read_ptr()?;
        if ptr < self.stat.hdr().msg_count {
            Ok(ptr)
        } else {
            Err(MsgqError::PointerOutOfRange)
        }
    }

    /// Publishes the host's status-queue `readPtr` into the command queue's RX
    /// header after checking it against the status queue's `msg_count`.
    pub fn set_stat_read_ptr(&mut self, ptr: u32) -> Result<(), MsgqError> {
        if ptr >= self.stat.hdr().msg_count {
            return Err(MsgqError::PointerOutOfRange);
        }
        self.cmd.set_rx_read_ptr(ptr)
    }

    /// Sends one command RPC while observing GSP's command-queue `readPtr`
    /// from the status queue's RX header.
    pub fn send_cmd(
        &mut self,
        cursor: &mut MsgqCursor,
        scratch: &mut [u8],
        function: u32,
        payload: &[u8],
    ) -> Result<u32, MsgqError> {
        send_rpc(
            &mut self.cmd,
            cursor,
            Some(&self.stat),
            scratch,
            function,
            payload,
        )
    }

    /// Receives the next command element produced on `cmd`.
    pub fn recv_cmd<'s>(
        &self,
        cursor: &mut MsgqCursor,
        scratch: &'s mut [u8],
    ) -> Result<Option<InboundRpc<'s>>, MsgqError> {
        let wp = self.cmd.write_ptr()?;
        recv_rpc(&self.cmd, cursor, wp, scratch)
    }

    /// Acknowledges consumed command entries by publishing `cursor.read_ptr()`
    /// into the status queue's RX header.
    pub fn ack_cmd(&mut self, cursor: &MsgqCursor) -> Result<(), MsgqError> {
        self.cmd.check_cursor(cursor)?;
        self.set_cmd_read_ptr(cursor.read_ptr())
    }

    /// Receives the next status element produced on `stat`.
    pub fn recv_stat<'s>(
        &self,
        cursor: &mut MsgqCursor,
        scratch: &'s mut [u8],
    ) -> Result<Option<InboundRpc<'s>>, MsgqError> {
        let wp = self.stat.write_ptr()?;
        recv_rpc(&self.stat, cursor, wp, scratch)
    }

    /// Acknowledges consumed status entries by publishing `cursor.read_ptr()`
    /// into the command queue's RX header.
    pub fn ack_stat(&mut self, cursor: &MsgqCursor) -> Result<(), MsgqError> {
        self.stat.check_cursor(cursor)?;
        self.set_stat_read_ptr(cursor.read_ptr())
    }

    /// Enqueues a GSP-side status element while observing the host's
    /// status-queue `readPtr` from the command queue's RX header.
    #[cfg(test)]
    pub(crate) fn send_stat_with_status(
        &mut self,
        cursor: &mut MsgqCursor,
        scratch: &mut [u8],
        function: u32,
        status: u32,
        payload: &[u8],
    ) -> Result<u32, MsgqError> {
        send_with_status(
            &mut self.stat,
            cursor,
            Some(&self.cmd),
            scratch,
            function,
            status,
            payload,
        )
    }
}

/// Enqueues one RPC through `cursor` into `queue`, using `scratch` (at least
/// [`GSP_MSG_ELEMENT_MAX`] bytes) to build the element. The producer pointer
/// is published only after the element bytes are in place.
///
/// `peer_rx` is the other direction's backing store. With
/// [`MSGQ_FLAGS_SWAP_RX`] the consumer pointer this producer last observed
/// lives there, not in `queue`'s own RX header: the command-queue producer
/// reads GSP's `readPtr` from the status queue, and a status-queue producer
/// reads the CPU's `readPtr` from the command queue. Pass `None` only when
/// the peer has not published a pointer yet (the ring is treated as empty
/// on the consumer side, so the first elements can still be queued).
pub fn send_rpc(
    queue: &mut QueueView<'_>,
    cursor: &mut MsgqCursor,
    peer_rx: Option<&QueueView<'_>>,
    scratch: &mut [u8],
    function: u32,
    payload: &[u8],
) -> Result<u32, MsgqError> {
    queue.check_cursor(cursor)?;
    if let Some(peer) = peer_rx {
        cursor.observe_read_ptr(peer.rx_read_ptr()?)?;
    }
    let entries = element_entries(RPC_HEADER_SIZE + payload.len()) as u32;
    let (start, seq) = cursor.reserve_tx(entries)?;
    let n = encode_element(scratch, seq, function, payload)?;
    let len = n as usize * GSP_MSG_ENTRY_SIZE;
    queue.write_element(cursor, start, &scratch[..len])?;
    cursor.commit_tx(n);
    queue.set_write_ptr(cursor.write_ptr)?;
    Ok(seq)
}

/// GSP-side producer for host fakes: like [`send_rpc`], but stamps
/// `rpc_result` with `status` the way firmware does on a reply or event.
#[cfg(test)]
pub(crate) fn send_with_status(
    queue: &mut QueueView<'_>,
    cursor: &mut MsgqCursor,
    peer_rx: Option<&QueueView<'_>>,
    scratch: &mut [u8],
    function: u32,
    status: u32,
    payload: &[u8],
) -> Result<u32, MsgqError> {
    queue.check_cursor(cursor)?;
    if let Some(peer) = peer_rx {
        cursor.observe_read_ptr(peer.rx_read_ptr()?)?;
    }
    let entries = element_entries(RPC_HEADER_SIZE + payload.len()) as u32;
    let (start, seq) = cursor.reserve_tx(entries)?;
    let n = encode_element(scratch, seq, function, payload)?;
    let elem = &mut scratch[..n as usize * GSP_MSG_ENTRY_SIZE];
    wr32(elem, GSP_MSG_ELEMENT_HDR_SIZE + 16, status)?;
    wr32(elem, 0x20, 0)?;
    let csum = xor_fold_checksum(elem);
    wr32(elem, 0x20, csum)?;
    queue.write_element(cursor, start, elem)?;
    cursor.commit_tx(n);
    queue.set_write_ptr(cursor.write_ptr)?;
    Ok(seq)
}

/// `NV_OK`. Any other `rpc_result` is a failed command, including on events.
pub const NV_STATUS_OK: u32 = 0;

/// Why one command/reply exchange stopped. The channel stays usable after
/// [`RpcError::Status`] and [`RpcError::Timeout`]; a [`RpcError::Queue`]
/// error means the element was not consumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcError {
    /// The element or a queue pointer failed validation.
    Queue(MsgqError),
    /// A reply arrived for `function` with a non-zero `NV_STATUS`.
    Status {
        /// Function the reply names.
        function: u32,
        /// Reported `NV_STATUS` (`rpc_result`).
        status: u32,
    },
    /// No matching reply was among the `polled` elements drained.
    Timeout {
        /// Function the caller was waiting on.
        function: u32,
        /// Elements drained before giving up.
        polled: u32,
    },
    /// The handshake is not in a phase that accepts another command.
    Phase(BootPhase),
}

/// One command and the reply that matched it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpcReply<'a> {
    /// Sequence stamped on the command element.
    pub seq: u32,
    /// Function the reply carries (the command's function for a direct reply).
    pub function: u32,
    /// `NV_STATUS`; [`NV_STATUS_OK`] on success.
    pub status: u32,
    /// Reply payload after the RPC header.
    pub payload: &'a [u8],
}

/// Copyable half of one [`await_reply`] wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpcExpect {
    /// Sequence stamped on the command this reply belongs to.
    pub seq: u32,
    /// Function that satisfies the wait.
    pub function: u32,
    /// Elements drained before the wait gives up.
    pub max_messages: u32,
}

/// Drains `statq` until a reply with `expect.function` arrives, or
/// `expect.max_messages` elements have been consumed.
///
/// The command itself was already queued with [`send_rpc`]; `expect.seq` is
/// that element's sequence and is copied onto the [`RpcReply`]. Events
/// (`function >= 0x1000`) are reported through `on_event` and do not satisfy
/// the wait. A non-zero `rpc_result` fails the exchange the same way
/// [`BootHandshake::on_message`] fails the boot, whether or not the function
/// matches. `ack` receives the status consumer pointer after every consumed
/// element so the caller can publish it in the command queue's RX header
/// (swapped-RX).
pub fn await_reply<'s, F>(
    statq: &QueueView<'_>,
    stat: &mut MsgqCursor,
    reply_buf: &'s mut [u8],
    expect: RpcExpect,
    mut ack: impl FnMut(u32) -> Result<(), MsgqError>,
    mut on_event: F,
) -> Result<RpcReply<'s>, RpcError>
where
    F: FnMut(InboundRpc<'_>) -> Result<(), RpcError>,
{
    let mut polled = 0;
    loop {
        if polled >= expect.max_messages {
            return Err(RpcError::Timeout {
                function: expect.function,
                polled,
            });
        }
        let wp = statq.write_ptr().map_err(RpcError::Queue)?;
        match recv_rpc(statq, stat, wp, reply_buf).map_err(RpcError::Queue)? {
            None => {
                return Err(RpcError::Timeout {
                    function: expect.function,
                    polled,
                });
            }
            Some(msg) => {
                polled += 1;
                ack(stat.read_ptr()).map_err(RpcError::Queue)?;
                if msg.rpc_result != NV_STATUS_OK {
                    return Err(RpcError::Status {
                        function: msg.function,
                        status: msg.rpc_result,
                    });
                }
                if msg.function == expect.function {
                    return Ok(RpcReply {
                        seq: expect.seq,
                        function: msg.function,
                        status: msg.rpc_result,
                        payload: msg.payload,
                    });
                }
                on_event(msg)?;
            }
        }
    }
}

/// Where a checked Ada GSP image would sit, without copying it.
///
/// `image_len` is the `.fwimage` payload length and `signature_len` is the
/// `.fwsignature_ad10x` length, both already extracted from one immutable
/// snapshot (see `drivers::gpu::nvidia::boot::plan_ada`). This only checks
/// that both payloads are non-empty and that the image, aligned down to
/// 64 KiB below `boot_addr`, lies inside `wpr`. It does not load, write, or
/// authenticate firmware, and it is not a `GSP_INIT_DONE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirmwareHandoff {
    /// VRAM address of the image slot.
    pub image_addr: u64,
    /// Image payload length in bytes.
    pub image_len: u64,
    /// Signature payload length in bytes.
    pub signature_len: u64,
}

/// Why [`plan_ada_handoff`] refused a placement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffError {
    /// A payload length was zero or did not fit in `u64`.
    Empty,
    /// The image does not fit under `boot_addr` inside the WPR2 window.
    Wpr,
    /// Queues are past the point where a handoff may still be planned.
    Phase(BootPhase),
}

/// Plans an Ada image slot inside `wpr` while the handshake is still
/// [`BootPhase::QueuesReady`].
///
/// `boot_addr` is the exclusive image ceiling after the caller reserves the
/// bootloader. The image is aligned down to 64 KiB, matching Nouveau's Ada
/// placement. `wpr.start` must be 128 KiB aligned and non-zero, and
/// `wpr.end` must be page-aligned at its top (`…fff`) and below 1 TiB, the
/// same window `boot::plan_ada` accepts. No bytes are copied.
pub fn plan_ada_handoff(
    phase: BootPhase,
    wpr: crate::nvidia::Wpr2Bounds,
    boot_addr: u64,
    image_len: usize,
    signature_len: usize,
) -> Result<FirmwareHandoff, HandoffError> {
    if phase != BootPhase::QueuesReady {
        return Err(HandoffError::Phase(phase));
    }
    if image_len == 0 || signature_len == 0 {
        return Err(HandoffError::Empty);
    }
    let image_len = u64::try_from(image_len).map_err(|_| HandoffError::Empty)?;
    let signature_len = u64::try_from(signature_len).map_err(|_| HandoffError::Empty)?;
    let image_addr = boot_addr.checked_sub(image_len).ok_or(HandoffError::Wpr)? & !0xffff;
    if wpr.start == 0
        || wpr.start & 0x1ffff != 0
        || wpr.end >= 1 << 40
        || wpr.end & 0xfff != 0xfff
        || boot_addr > wpr.end
        || image_addr < wpr.start
    {
        return Err(HandoffError::Wpr);
    }
    Ok(FirmwareHandoff {
        image_addr,
        image_len,
        signature_len,
    })
}

/// Copies the next element out of `queue` into `scratch` and validates it.
/// Returns `Ok(None)` when the ring is empty. On any validation error the
/// cursor is left unchanged so a corrupt element is never acknowledged.
///
/// An intact element whose `seqNum` is behind the expected one (a replay of
/// one already consumed) is skipped without consuming a sequence number, as
/// r535 `GspMsgQueueReceiveStatus` does; a `seqNum` ahead is an error.
pub fn recv_rpc<'s>(
    queue: &QueueView<'_>,
    cursor: &mut MsgqCursor,
    peer_write_ptr: u32,
    scratch: &'s mut [u8],
) -> Result<Option<InboundRpc<'s>>, MsgqError> {
    queue.check_cursor(cursor)?;
    let mut next = *cursor;
    next.observe_write_ptr(peer_write_ptr)?;
    // Each skip consumes at least one published entry, so this terminates.
    let len = loop {
        let available = next.used();
        if available == 0 {
            *cursor = next;
            return Ok(None);
        }
        let entries = peek_element_entries(queue.entry(next.read_ptr)?, available)?;
        let len = entries as usize * GSP_MSG_ENTRY_SIZE;
        let elem = scratch.get_mut(..len).ok_or(MsgqError::Truncated)?;
        queue.read_element(&next, next.read_ptr, elem)?;
        match decode_element(elem, next.seq) {
            Err(MsgqError::Sequence { expected, found })
                if (1..=MAX_RING_ENTRIES).contains(&expected.wrapping_sub(found)) =>
            {
                next.skip_rx(entries);
            }
            Err(e) => return Err(e),
            Ok(_) => break len,
        }
    };
    let rpc = decode_element(&scratch[..len], next.seq)?;
    next.commit_rx(rpc.entries);
    *cursor = next;
    Ok(Some(rpc))
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::{vec, vec::Vec};

    const QSIZE: usize = 8 * GSP_MSG_ENTRY_SIZE;

    fn queue() -> Vec<u8> {
        vec![0xAA; QSIZE]
    }

    #[test]
    fn tx_header_layout_matches_reference() {
        let h = MsgqTxHeader::for_queue(0x40000).unwrap();
        assert_eq!(h.msg_count, 63);
        assert_eq!(h.entry_off, 0x1000);
        assert_eq!(h.rx_hdr_off, 32);
        let b = h.to_le_bytes();
        assert_eq!(&b[8..12], &0x1000u32.to_le_bytes());
        assert_eq!(&b[20..24], &1u32.to_le_bytes());
        assert_eq!(MsgqTxHeader::parse(&b, 0x40000), Ok(h));
        assert!(MsgqTxHeader::for_queue(0x1fff).is_none());
        assert!(MsgqTxHeader::for_queue(0x2000).is_none());
    }

    #[test]
    fn tx_header_rejects_inconsistent_fields() {
        let good = MsgqTxHeader::for_queue(QSIZE as u32).unwrap();
        let bad = [
            MsgqTxHeader { version: 1, ..good },
            MsgqTxHeader {
                msg_size: 0x800,
                ..good
            },
            MsgqTxHeader {
                msg_count: 1,
                ..good
            },
            MsgqTxHeader {
                msg_count: 8,
                ..good
            },
            MsgqTxHeader {
                size: QSIZE as u32 * 2,
                ..good
            },
            MsgqTxHeader {
                entry_off: 0x800,
                ..good
            },
            MsgqTxHeader {
                entry_off: 0,
                ..good
            },
            MsgqTxHeader {
                rx_hdr_off: 0xffe,
                ..good
            },
            MsgqTxHeader {
                rx_hdr_off: 0,
                ..good
            },
            MsgqTxHeader {
                msg_count: u32::MAX,
                ..good
            },
        ];
        for h in bad {
            assert_eq!(
                MsgqTxHeader::parse(&h.to_le_bytes(), QSIZE),
                Err(MsgqError::BadQueueHeader),
                "{h:?}"
            );
        }
        let wp = MsgqTxHeader {
            write_ptr: good.msg_count,
            ..good
        };
        assert_eq!(
            MsgqTxHeader::parse(&wp.to_le_bytes(), QSIZE),
            Err(MsgqError::PointerOutOfRange)
        );
        for n in 0..MSGQ_TX_HEADER_SIZE {
            assert_eq!(
                MsgqTxHeader::parse(&good.to_le_bytes()[..n], QSIZE),
                Err(MsgqError::Truncated)
            );
        }
    }

    #[test]
    fn element_checksum_folds_to_zero_and_detects_flips() {
        let mut out = vec![0x55; GSP_MSG_ELEMENT_MAX];
        let n = encode_element(&mut out, 3, NV_VGPU_MSG_FUNCTION_SET_REGISTRY, b"reg").unwrap();
        assert_eq!(n, 1);
        let elem = &mut out[..GSP_MSG_ENTRY_SIZE];
        assert_eq!(xor_fold_checksum(elem), 0);
        assert!(
            elem[GSP_MSG_ELEMENT_HDR_SIZE + RPC_HEADER_SIZE + 3..]
                .iter()
                .all(|&b| b == 0)
        );
        let rpc = decode_element(elem, 3).unwrap();
        assert_eq!(rpc.function, NV_VGPU_MSG_FUNCTION_SET_REGISTRY);
        assert_eq!(rpc.payload, b"reg");
        assert_eq!(rpc.rpc_result, u32::MAX);
        for byte in [0x20, 0x24, 0x31, 0x50, 0xfff] {
            let mut bad = elem.to_vec();
            bad[byte] ^= 0x10;
            assert_eq!(
                decode_element(&bad, 3),
                Err(MsgqError::Checksum),
                "byte {byte}"
            );
        }
        assert_eq!(
            decode_element(elem, 4),
            Err(MsgqError::Sequence {
                expected: 4,
                found: 3
            })
        );
    }

    fn reseal(elem: &mut [u8]) {
        elem[0x20..0x24].fill(0);
        let c = xor_fold_checksum(elem);
        elem[0x20..0x24].copy_from_slice(&c.to_le_bytes());
    }

    #[test]
    fn decode_rejects_bad_counts_headers_and_lengths() {
        let mut elem = vec![0; GSP_MSG_ENTRY_SIZE];
        encode_element(&mut elem, 0, 0x1001, &[]).unwrap();
        for (off, v, err) in [
            (0x28, 0u32, MsgqError::BadElementCount),
            (0x28, 17, MsgqError::BadElementCount),
            (0x28, 2, MsgqError::Truncated),
            (0x30, 0, MsgqError::BadRpcHeader),
            (0x34, 0, MsgqError::BadRpcHeader),
            (0x38, 31, MsgqError::BadRpcLength),
            (
                0x38,
                (GSP_MSG_ENTRY_SIZE - GSP_MSG_ELEMENT_HDR_SIZE + 1) as u32,
                MsgqError::BadRpcLength,
            ),
        ] {
            let mut bad = elem.clone();
            bad[off..off + 4].copy_from_slice(&v.to_le_bytes());
            reseal(&mut bad);
            assert_eq!(decode_element(&bad, 0), Err(err), "off {off:#x} = {v}");
        }
        assert_eq!(
            encode_element(&mut elem, 0, 1, &vec![0; GSP_MSG_RPC_MAX]),
            Err(MsgqError::TooLarge)
        );
        assert_eq!(
            encode_element(&mut elem, 0, 1, &[0; GSP_MSG_ENTRY_SIZE]),
            Err(MsgqError::Truncated)
        );
    }

    #[test]
    fn send_and_receive_wrap_across_the_ring() {
        let mut store = queue();
        let mut q = QueueView::init_tx(&mut store).unwrap();
        assert_eq!(q.hdr.msg_count, 7);
        let mut tx = MsgqCursor::new(q.hdr.msg_count).unwrap();
        let mut rx = MsgqCursor::new(q.hdr.msg_count).unwrap();
        let mut scratch = vec![0; GSP_MSG_ELEMENT_MAX];
        let big = vec![0x5a; 2 * GSP_MSG_ENTRY_SIZE];
        for round in 0u32..6 {
            let seq = send_rpc(&mut q, &mut tx, None, &mut scratch, 0x1000 + round, &big).unwrap();
            assert_eq!(seq, round);
            let wp = q.write_ptr().unwrap();
            let mut out = vec![0; GSP_MSG_ELEMENT_MAX];
            let rpc = recv_rpc(&q, &mut rx, wp, &mut out).unwrap().unwrap();
            assert_eq!(
                (rpc.seq, rpc.entries, rpc.function),
                (round, 3, 0x1000 + round)
            );
            assert_eq!(rpc.payload, &big[..]);
            tx.observe_read_ptr(rx.read_ptr).unwrap();
            let mut empty = vec![0; GSP_MSG_ELEMENT_MAX];
            assert_eq!(recv_rpc(&q, &mut rx, wp, &mut empty), Ok(None));
        }
        assert!(tx.read_ptr != 0 || tx.write_ptr != 0);
    }

    #[test]
    fn queue_full_and_bad_pointers_are_rejected_without_side_effects() {
        let mut store = queue();
        let mut q = QueueView::init_tx(&mut store).unwrap();
        let mut tx = MsgqCursor::new(q.hdr.msg_count).unwrap();
        let mut scratch = vec![0; GSP_MSG_ELEMENT_MAX];
        for _ in 0..6 {
            send_rpc(&mut q, &mut tx, None, &mut scratch, 0, &[]).unwrap();
        }
        let before = tx;
        assert_eq!(
            send_rpc(&mut q, &mut tx, None, &mut scratch, 0, &[]),
            Err(MsgqError::QueueFull)
        );
        assert_eq!(tx, before);
        assert_eq!(tx.observe_read_ptr(7), Err(MsgqError::PointerOutOfRange));
        let mut rx = MsgqCursor::new(q.hdr.msg_count).unwrap();
        let rx0 = rx;
        let mut out = vec![0; GSP_MSG_ELEMENT_MAX];
        assert_eq!(
            recv_rpc(&q, &mut rx, 99, &mut out),
            Err(MsgqError::PointerOutOfRange)
        );
        assert_eq!(rx, rx0);
    }

    #[test]
    fn corrupt_or_overlong_inbound_elements_are_not_consumed() {
        let mut store = queue();
        let mut q = QueueView::init_tx(&mut store).unwrap();
        let mut tx = MsgqCursor::new(q.hdr.msg_count).unwrap();
        let mut scratch = vec![0; GSP_MSG_ELEMENT_MAX];
        send_rpc(&mut q, &mut tx, None, &mut scratch, 0x1001, &[]).unwrap();
        let wp = q.write_ptr().unwrap();
        let slot0 = q.hdr.entry_range(0);

        // elemCount claims more entries than the producer published.
        q.buf[slot0.start + 0x28..slot0.start + 0x2c].copy_from_slice(&3u32.to_le_bytes());
        let mut rx = MsgqCursor::new(q.hdr.msg_count).unwrap();
        let mut out = vec![0; GSP_MSG_ELEMENT_MAX];
        assert_eq!(
            recv_rpc(&q, &mut rx, wp, &mut out),
            Err(MsgqError::BadElementCount)
        );
        assert_eq!(rx.read_ptr, 0);

        q.buf[slot0.start + 0x28..slot0.start + 0x2c].copy_from_slice(&1u32.to_le_bytes());
        q.buf[slot0.start + 0x100] ^= 1;
        assert_eq!(
            recv_rpc(&q, &mut rx, wp, &mut out),
            Err(MsgqError::Checksum)
        );
        assert_eq!((rx.read_ptr, rx.seq), (0, 0));
        q.buf[slot0.start + 0x100] ^= 1;
        assert!(recv_rpc(&q, &mut rx, wp, &mut out).unwrap().is_some());
        assert_eq!((rx.read_ptr, rx.seq), (1, 1));

        let mut small = vec![0; 16];
        send_rpc(&mut q, &mut tx, None, &mut scratch, 0x1001, &[]).unwrap();
        let wp = q.write_ptr().unwrap();
        assert_eq!(
            recv_rpc(&q, &mut rx, wp, &mut small),
            Err(MsgqError::Truncated)
        );
        assert_eq!(rx.read_ptr, 1);
    }

    #[test]
    fn cursor_for_a_different_ring_is_rejected() {
        let mut store = queue();
        let mut q = QueueView::init_tx(&mut store).unwrap();
        let mut scratch = vec![0; GSP_MSG_ELEMENT_MAX];
        // A cursor sized for a larger ring would index past the store.
        let mut wrong = MsgqCursor::new(q.hdr().msg_count + 8).unwrap();
        wrong.write_ptr = q.hdr().msg_count + 4;
        let before = wrong;
        assert_eq!(
            send_rpc(&mut q, &mut wrong, None, &mut scratch, 0, &[]),
            Err(MsgqError::CursorMismatch)
        );
        assert_eq!(
            recv_rpc(&q, &mut wrong, 0, &mut scratch),
            Err(MsgqError::CursorMismatch)
        );
        assert_eq!(wrong, before);
        assert_eq!(q.write_ptr(), Ok(0));
    }

    #[test]
    fn stale_sequence_is_skipped_and_future_sequence_is_rejected() {
        let mut store = queue();
        let mut q = QueueView::init_tx(&mut store).unwrap();
        let mut tx = q.cursor().unwrap();
        let mut scratch = vec![0; GSP_MSG_ELEMENT_MAX];
        let mut out = vec![0; GSP_MSG_ELEMENT_MAX];
        send_rpc(&mut q, &mut tx, None, &mut scratch, 0x1001, &[]).unwrap();
        // Replay seq 0 (already consumed below) ahead of seq 1.
        let replay = scratch[..GSP_MSG_ENTRY_SIZE].to_vec();
        let mut rx = q.cursor().unwrap();
        let wp = q.write_ptr().unwrap();
        assert_eq!(recv_rpc(&q, &mut rx, wp, &mut out).unwrap().unwrap().seq, 0);
        let mut replay_tx = tx;
        replay_tx.seq = 0;
        send_rpc(&mut q, &mut replay_tx, None, &mut scratch, 0x1001, &[]).unwrap();
        assert_eq!(&q.buf[q.hdr.entry_range(1)], &replay[..]);
        tx.write_ptr = replay_tx.write_ptr;
        send_rpc(&mut q, &mut tx, None, &mut scratch, 0x1006, b"x").unwrap();
        let wp = q.write_ptr().unwrap();
        let rpc = recv_rpc(&q, &mut rx, wp, &mut out).unwrap().unwrap();
        assert_eq!((rpc.seq, rpc.function, rpc.payload), (1, 0x1006, &b"x"[..]));
        assert_eq!((rx.read_ptr, rx.seq), (3, 2));

        // Only a stale element published: skipped, ring reads as empty.
        let mut replay_tx = tx;
        replay_tx.seq = 1;
        send_rpc(&mut q, &mut replay_tx, None, &mut scratch, 0x1001, &[]).unwrap();
        let wp = q.write_ptr().unwrap();
        assert_eq!(recv_rpc(&q, &mut rx, wp, &mut out), Ok(None));
        assert_eq!((rx.read_ptr, rx.seq), (4, 2));

        // A sequence from the future is corruption, not a replay.
        let mut ahead = replay_tx;
        ahead.seq = 9;
        send_rpc(&mut q, &mut ahead, None, &mut scratch, 0x1001, &[]).unwrap();
        let wp = q.write_ptr().unwrap();
        assert_eq!(
            recv_rpc(&q, &mut rx, wp, &mut out),
            Err(MsgqError::Sequence {
                expected: 2,
                found: 9
            })
        );
        assert_eq!((rx.read_ptr, rx.seq), (4, 2));
    }

    fn event(function: u32, rpc_result: u32) -> InboundRpc<'static> {
        InboundRpc {
            seq: 0,
            entries: 1,
            function,
            rpc_result,
            rpc_result_private: 0,
            payload: &[],
        }
    }

    /// Writes `rpc_result` on an encoded element and reseals the checksum.
    fn with_status(elem: &mut [u8], status: u32) {
        elem[0x40..0x44].copy_from_slice(&status.to_le_bytes());
        reseal(elem);
    }

    #[test]
    fn swapped_rx_pointers_cross_both_directions() {
        let mut cmd_store = queue();
        let mut stat_store = queue();
        let mut cmdq = QueueView::init_tx(&mut cmd_store).unwrap();
        let mut statq = QueueView::init_tx(&mut stat_store).unwrap();
        assert_eq!(cmdq.hdr().flags & MSGQ_FLAGS_SWAP_RX, MSGQ_FLAGS_SWAP_RX);
        assert_eq!(statq.hdr().flags & MSGQ_FLAGS_SWAP_RX, MSGQ_FLAGS_SWAP_RX);
        let mut cpu_tx = cmdq.cursor().unwrap();
        let mut gsp_rx = cmdq.cursor().unwrap();
        let mut gsp_tx = statq.cursor().unwrap();
        let mut cpu_rx = statq.cursor().unwrap();
        let mut scratch = vec![0; GSP_MSG_ELEMENT_MAX];
        let mut out = vec![0; GSP_MSG_ELEMENT_MAX];

        // Command direction: GSP's read pointer is published in the status
        // queue's RX header, which is what the CPU producer observes.
        // Fill every free slot so the next command needs that pointer.
        for n in 0..cpu_tx.free() {
            let body: &[u8] = if n == 0 { b"sys" } else { b"pad" };
            send_rpc(&mut cmdq, &mut cpu_tx, Some(&statq), &mut scratch, 72, body).unwrap();
        }
        assert_eq!(cmdq.rx_read_ptr().unwrap(), 0, "own RX header stays unused");
        assert_eq!(
            send_rpc(
                &mut cmdq,
                &mut cpu_tx,
                Some(&statq),
                &mut scratch,
                73,
                b"more"
            ),
            Err(MsgqError::QueueFull)
        );
        let mut saw_sys = false;
        while let Some(rpc) =
            recv_rpc(&cmdq, &mut gsp_rx, cmdq.write_ptr().unwrap(), &mut out).unwrap()
        {
            saw_sys |= rpc.payload == b"sys";
            assert!(rpc.payload == b"sys" || rpc.payload == b"pad");
        }
        assert!(saw_sys);
        statq.set_rx_read_ptr(gsp_rx.read_ptr()).unwrap();
        assert_eq!(statq.rx_read_ptr().unwrap(), gsp_rx.read_ptr());
        assert_eq!(cmdq.rx_read_ptr().unwrap(), 0);
        send_rpc(
            &mut cmdq,
            &mut cpu_tx,
            Some(&statq),
            &mut scratch,
            73,
            b"reg",
        )
        .unwrap();
        assert_eq!(cpu_tx.read_ptr(), gsp_rx.read_ptr());

        // Status direction: the CPU's read pointer is published in the
        // command queue's RX header, which is what the GSP producer observes.
        send_rpc(
            &mut statq,
            &mut gsp_tx,
            Some(&cmdq),
            &mut scratch,
            0x1006,
            b"log",
        )
        .unwrap();
        let rpc = recv_rpc(&statq, &mut cpu_rx, statq.write_ptr().unwrap(), &mut out)
            .unwrap()
            .unwrap();
        assert_eq!(rpc.payload, b"log");
        cmdq.set_rx_read_ptr(cpu_rx.read_ptr()).unwrap();
        assert_eq!(cmdq.rx_read_ptr().unwrap(), cpu_rx.read_ptr());
        assert_eq!(statq.rx_read_ptr().unwrap(), gsp_rx.read_ptr());
        send_rpc(
            &mut statq,
            &mut gsp_tx,
            Some(&cmdq),
            &mut scratch,
            0x1001,
            &[],
        )
        .unwrap();
        assert_eq!(gsp_tx.read_ptr(), cpu_rx.read_ptr());

        // A pointer parked in the producer's own RX header is not the one
        // the peer published, so reading it does not see the slot the
        // consumer already released.
        assert_ne!(cmdq.rx_read_ptr().unwrap(), gsp_rx.read_ptr());
        let mut stale = cpu_tx;
        stale.observe_read_ptr(cmdq.rx_read_ptr().unwrap()).unwrap();
        assert_ne!(stale.read_ptr(), gsp_rx.read_ptr());
    }

    #[test]
    fn msgq_pair_swapped_rx_raw_offsets_and_both_directions() {
        let mut cmd_store = queue();
        let mut stat_store = queue();
        QueueView::init_tx(&mut cmd_store).unwrap();
        QueueView::init_tx(&mut stat_store).unwrap();
        let rx_off = MSGQ_RX_HEADER_OFFSET as usize;

        let mut pair = MsgqPair::attach(&mut cmd_store, &mut stat_store).unwrap();
        let mut cpu_tx = pair.cmd_cursor().unwrap();
        let mut gsp_rx = pair.cmd_cursor().unwrap();
        let mut gsp_tx = pair.stat_cursor().unwrap();
        let mut cpu_rx = pair.stat_cursor().unwrap();
        let mut scratch = vec![0; GSP_MSG_ELEMENT_MAX];
        let mut out = vec![0; GSP_MSG_ELEMENT_MAX];

        // Fill command queue completely so wrapping depends on GSP advancing
        // cmd's readPtr inside stat_store's RX header.
        for i in 0..cpu_tx.free() {
            pair.send_cmd(
                &mut cpu_tx,
                &mut scratch,
                NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
                &i.to_le_bytes(),
            )
            .unwrap();
        }
        assert_eq!(
            pair.send_cmd(&mut cpu_tx, &mut scratch, 73, b"full"),
            Err(MsgqError::QueueFull)
        );
        for _ in 0..3 {
            assert!(pair.recv_cmd(&mut gsp_rx, &mut out).unwrap().is_some());
        }
        pair.ack_cmd(&gsp_rx).unwrap();
        assert_eq!(pair.cmd_read_ptr(), Ok(3));
        assert_eq!(pair.stat_read_ptr(), Ok(0));

        // Fill status queue completely so wrapping depends on host advancing
        // stat's readPtr inside cmd_store's RX header.
        for i in 0..gsp_tx.free() {
            pair.send_stat_with_status(
                &mut gsp_tx,
                &mut scratch,
                NV_VGPU_MSG_EVENT_UCODE_LIBOS_PRINT,
                NV_STATUS_OK,
                &i.to_le_bytes(),
            )
            .unwrap();
        }
        assert_eq!(
            pair.send_stat_with_status(
                &mut gsp_tx,
                &mut scratch,
                NV_VGPU_MSG_EVENT_GSP_INIT_DONE,
                NV_STATUS_OK,
                &[],
            ),
            Err(MsgqError::QueueFull)
        );
        for _ in 0..2 {
            assert!(pair.recv_stat(&mut cpu_rx, &mut out).unwrap().is_some());
        }
        pair.ack_stat(&cpu_rx).unwrap();
        assert_eq!(pair.stat_read_ptr(), Ok(2));
        assert_eq!(pair.cmd_read_ptr(), Ok(3));

        // Both producers can now wrap and enqueue again.
        pair.send_cmd(&mut cpu_tx, &mut scratch, 73, b"wrap")
            .unwrap();
        pair.send_stat_with_status(
            &mut gsp_tx,
            &mut scratch,
            NV_VGPU_MSG_EVENT_GSP_INIT_DONE,
            NV_STATUS_OK,
            &[],
        )
        .unwrap();

        // Verify the exact raw backing-store RX header bytes:
        // cmd_store[0x20..0x24] holds status RX readPtr (2),
        // stat_store[0x20..0x24] holds command RX readPtr (3).
        assert_eq!(
            u32::from_le_bytes(cmd_store[rx_off..rx_off + 4].try_into().unwrap()),
            2
        );
        assert_eq!(
            u32::from_le_bytes(stat_store[rx_off..rx_off + 4].try_into().unwrap()),
            3
        );
    }

    #[test]
    fn msgq_pair_rejects_missing_swap_rx_flag() {
        let mut cmd_store = queue();
        let mut stat_store = queue();
        QueueView::init_tx(&mut cmd_store).unwrap();
        QueueView::init_tx(&mut stat_store).unwrap();

        // Clear MSGQ_FLAGS_SWAP_RX in status header (offset 20).
        stat_store[20..24].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            MsgqPair::attach(&mut cmd_store, &mut stat_store).err(),
            Some(MsgqError::BadQueueHeader)
        );

        // Restore stat, clear in cmd.
        stat_store[20..24].copy_from_slice(&MSGQ_FLAGS_SWAP_RX.to_le_bytes());
        cmd_store[20..24].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            MsgqPair::attach(&mut cmd_store, &mut stat_store).err(),
            Some(MsgqError::BadQueueHeader)
        );
    }

    #[test]
    fn msgq_pair_asymmetric_ring_sizes_bound_check_owning_queue() {
        // cmd has 3 entries (0..3), stat has 7 entries (0..7).
        let mut cmd_store = vec![0u8; 4 * GSP_MSG_ENTRY_SIZE];
        let mut stat_store = vec![0u8; 8 * GSP_MSG_ENTRY_SIZE];
        QueueView::init_tx(&mut cmd_store).unwrap();
        QueueView::init_tx(&mut stat_store).unwrap();
        let mut pair = MsgqPair::attach(&mut cmd_store, &mut stat_store).unwrap();

        assert_eq!(pair.set_cmd_read_ptr(2), Ok(()));
        assert_eq!(pair.set_cmd_read_ptr(3), Err(MsgqError::PointerOutOfRange));
        assert_eq!(pair.set_stat_read_ptr(6), Ok(()));
        assert_eq!(pair.set_stat_read_ptr(7), Err(MsgqError::PointerOutOfRange));
        assert_eq!(pair.cmd_read_ptr(), Ok(2));
        assert_eq!(pair.stat_read_ptr(), Ok(6));

        // Mismatched cursor rejected by ack helpers without mutating RX headers.
        let wrong_for_cmd = pair.stat_cursor().unwrap();
        let wrong_for_stat = pair.cmd_cursor().unwrap();
        assert_eq!(pair.ack_cmd(&wrong_for_cmd), Err(MsgqError::CursorMismatch));
        assert_eq!(
            pair.ack_stat(&wrong_for_stat),
            Err(MsgqError::CursorMismatch)
        );
        assert_eq!(pair.cmd_read_ptr(), Ok(2));
        assert_eq!(pair.stat_read_ptr(), Ok(6));
    }

    #[test]
    fn transact_matches_reply_and_reports_status_and_timeout() {
        let mut cmd_store = queue();
        let mut stat_store = queue();
        let mut cmdq = QueueView::init_tx(&mut cmd_store).unwrap();
        let mut statq = QueueView::init_tx(&mut stat_store).unwrap();
        let mut cpu_tx = cmdq.cursor().unwrap();
        let mut cpu_rx = statq.cursor().unwrap();
        let mut gsp_tx = statq.cursor().unwrap();
        let mut scratch = vec![0; GSP_MSG_ELEMENT_MAX];
        let mut reply = vec![0; GSP_MSG_ELEMENT_MAX];

        send_rpc(
            &mut statq,
            &mut gsp_tx,
            Some(&cmdq),
            &mut scratch,
            0x1006,
            b"log",
        )
        .unwrap();
        with_status(&mut scratch[..GSP_MSG_ENTRY_SIZE], NV_STATUS_OK);
        statq
            .overwrite_entry(
                gsp_tx.write_ptr().wrapping_sub(1),
                &scratch[..GSP_MSG_ENTRY_SIZE],
            )
            .unwrap();
        send_rpc(
            &mut statq,
            &mut gsp_tx,
            Some(&cmdq),
            &mut scratch,
            NV_VGPU_MSG_FUNCTION_SET_REGISTRY,
            b"ok",
        )
        .unwrap();
        with_status(&mut scratch[..GSP_MSG_ENTRY_SIZE], NV_STATUS_OK);
        statq
            .overwrite_entry(
                gsp_tx.write_ptr().wrapping_sub(1),
                &scratch[..GSP_MSG_ENTRY_SIZE],
            )
            .unwrap();

        let seq = send_rpc(
            &mut cmdq,
            &mut cpu_tx,
            Some(&statq),
            &mut scratch,
            NV_VGPU_MSG_FUNCTION_SET_REGISTRY,
            b"reg",
        )
        .unwrap();
        let mut saw_log = false;
        let mut ack = 0;
        let got = await_reply(
            &statq,
            &mut cpu_rx,
            &mut reply,
            RpcExpect {
                seq,
                function: NV_VGPU_MSG_FUNCTION_SET_REGISTRY,
                max_messages: 4,
            },
            |read_ptr| {
                ack = read_ptr;
                Ok(())
            },
            |ev| {
                saw_log = ev.function == 0x1006 && ev.payload == b"log";
                Ok(())
            },
        )
        .unwrap();
        cmdq.set_rx_read_ptr(ack).unwrap();
        assert!(saw_log);
        assert_eq!(got.function, NV_VGPU_MSG_FUNCTION_SET_REGISTRY);
        assert_eq!(got.status, NV_STATUS_OK);
        let payload = got.payload.to_vec();
        assert_eq!(payload, b"ok");
        assert_eq!(cmdq.rx_read_ptr().unwrap(), cpu_rx.read_ptr());
        assert_ne!(cmdq.rx_read_ptr().unwrap(), 0);

        // A non-zero status on the matching function fails without looking
        // like a timeout, and the pointer still advances past the element.
        send_rpc(
            &mut statq,
            &mut gsp_tx,
            Some(&cmdq),
            &mut scratch,
            NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
            b"no",
        )
        .unwrap();
        with_status(&mut scratch[..GSP_MSG_ENTRY_SIZE], 0x55);
        statq
            .overwrite_entry(
                gsp_tx.write_ptr().wrapping_sub(1),
                &scratch[..GSP_MSG_ENTRY_SIZE],
            )
            .unwrap();
        let before = cpu_rx.read_ptr();
        let seq = send_rpc(
            &mut cmdq,
            &mut cpu_tx,
            Some(&statq),
            &mut scratch,
            NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
            &[],
        )
        .unwrap();
        let mut ack = 0;
        let err = await_reply(
            &statq,
            &mut cpu_rx,
            &mut reply,
            RpcExpect {
                seq,
                function: NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
                max_messages: 2,
            },
            |read_ptr| {
                ack = read_ptr;
                Ok(())
            },
            |_| Ok(()),
        )
        .unwrap_err();
        cmdq.set_rx_read_ptr(ack).unwrap();
        assert_eq!(
            err,
            RpcError::Status {
                function: NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
                status: 0x55,
            }
        );
        assert!(cpu_rx.read_ptr() > before);
        assert_eq!(cmdq.rx_read_ptr().unwrap(), cpu_rx.read_ptr());

        // Nothing queued: the wait stops without consuming a sequence.
        let seq_before = cpu_rx.seq();
        assert_eq!(
            await_reply(
                &statq,
                &mut cpu_rx,
                &mut reply,
                RpcExpect {
                    seq: cpu_tx.seq(),
                    function: NV_VGPU_MSG_FUNCTION_SET_REGISTRY,
                    max_messages: 1,
                },
                |_| Ok(()),
                |_| Ok(()),
            ),
            Err(RpcError::Timeout {
                function: NV_VGPU_MSG_FUNCTION_SET_REGISTRY,
                polled: 0,
            })
        );
        assert_eq!(cpu_rx.seq(), seq_before);
    }

    #[test]
    fn ada_handoff_checks_wpr_and_refuses_later_phases() {
        use crate::nvidia::Wpr2Bounds;
        let wpr = Wpr2Bounds {
            start: 0x20000,
            end: 0x5ffff,
        };
        let plan = plan_ada_handoff(BootPhase::QueuesReady, wpr, 0x30000, 32, 16).unwrap();
        assert_eq!(plan.image_addr, wpr.start);
        assert_eq!((plan.image_len, plan.signature_len), (32, 16));
        assert_eq!(
            plan_ada_handoff(BootPhase::QueuesReady, wpr, 0x30000, 0, 16),
            Err(HandoffError::Empty)
        );
        assert_eq!(
            plan_ada_handoff(BootPhase::QueuesReady, wpr, 0x30000, 32, 0),
            Err(HandoffError::Empty)
        );
        assert_eq!(
            plan_ada_handoff(BootPhase::WaitingInitDone, wpr, 0x30000, 32, 16),
            Err(HandoffError::Phase(BootPhase::WaitingInitDone))
        );
        for ceiling in [1, wpr.start + 31, wpr.end + 1, u64::MAX] {
            assert_eq!(
                plan_ada_handoff(BootPhase::QueuesReady, wpr, ceiling, 32, 16),
                Err(HandoffError::Wpr),
                "ceiling {ceiling:#x}"
            );
        }
        for start in [0, 1, 0x80000] {
            assert_eq!(
                plan_ada_handoff(
                    BootPhase::QueuesReady,
                    Wpr2Bounds { start, ..wpr },
                    0x30000,
                    32,
                    16
                ),
                Err(HandoffError::Wpr)
            );
        }
    }

    #[test]
    fn handshake_happy_path_through_synthetic_queue() {
        let mut cmd_store = queue();
        let mut cmdq = QueueView::init_tx(&mut cmd_store).unwrap();
        let mut cmd = MsgqCursor::new(cmdq.hdr.msg_count).unwrap();
        let mut scratch = vec![0; GSP_MSG_ELEMENT_MAX];
        let mut hs = BootHandshake::new();
        assert_eq!(hs.booter_started(), Err(BootPhase::QueuesReady));
        send_rpc(
            &mut cmdq,
            &mut cmd,
            None,
            &mut scratch,
            NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
            &[0; 64],
        )
        .unwrap();
        send_rpc(
            &mut cmdq,
            &mut cmd,
            None,
            &mut scratch,
            NV_VGPU_MSG_FUNCTION_SET_REGISTRY,
            &[0; 16],
        )
        .unwrap();
        hs.pre_boot_rpcs_queued().unwrap();
        hs.booter_started().unwrap();

        // A synthetic "GSP" producer fills the status queue.
        let mut stat_store = queue();
        let mut statq = QueueView::init_tx(&mut stat_store).unwrap();
        let mut gsp_tx = MsgqCursor::new(statq.hdr.msg_count).unwrap();
        let mut seq_payload = vec![0u8; SEQ_PREFIX_SIZE];
        seq_payload[0..4].copy_from_slice(&3u32.to_le_bytes());
        seq_payload[4..8].copy_from_slice(&3u32.to_le_bytes());
        for w in [0u32, 0x110040, 7] {
            seq_payload.extend_from_slice(&w.to_le_bytes());
        }
        send_rpc(
            &mut statq,
            &mut gsp_tx,
            None,
            &mut scratch,
            NV_VGPU_MSG_EVENT_UCODE_LIBOS_PRINT,
            b"hi",
        )
        .unwrap();
        send_rpc(
            &mut statq,
            &mut gsp_tx,
            None,
            &mut scratch,
            NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER,
            &seq_payload,
        )
        .unwrap();
        send_rpc(
            &mut statq,
            &mut gsp_tx,
            None,
            &mut scratch,
            NV_VGPU_MSG_EVENT_GSP_INIT_DONE,
            &[],
        )
        .unwrap();
        // The synthetic producer reports NV_OK.
        for slot in 0..3 {
            let r = statq.hdr.entry_range(slot);
            let e = &mut statq.buf[r];
            e[0x40..0x48].fill(0);
            reseal(e);
        }

        let mut rx = MsgqCursor::new(statq.hdr.msg_count).unwrap();
        let wp = statq.write_ptr().unwrap();
        let mut actions = Vec::new();
        loop {
            let mut out = vec![0; GSP_MSG_ELEMENT_MAX];
            let Some(msg) = recv_rpc(&statq, &mut rx, wp, &mut out).transpose() else {
                break;
            };
            if let Ok(m) = msg
                && m.function == NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER
            {
                let ops: Vec<_> = Sequencer::parse(m.payload).unwrap().ops().collect();
                assert_eq!(
                    ops,
                    [Ok(SeqOp::RegWrite {
                        addr: 0x110040,
                        val: 7
                    })]
                );
            }
            actions.push(hs.on_message(msg).unwrap());
        }
        assert_eq!(
            actions,
            [
                HandshakeAction::Log,
                HandshakeAction::RunSequencer,
                HandshakeAction::Done
            ]
        );
        assert_eq!(hs.phase(), BootPhase::Running);
        assert_eq!(
            hs.on_message(Ok(event(NV_VGPU_MSG_EVENT_GSP_INIT_DONE, 0))),
            Err(HandshakeFailure::UnexpectedEvent(
                NV_VGPU_MSG_EVENT_GSP_INIT_DONE
            ))
        );
    }

    #[test]
    fn handshake_failures_are_sticky() {
        let cases = [
            (
                event(NV_VGPU_MSG_EVENT_GSP_INIT_DONE, 0x55),
                HandshakeFailure::RpcStatus {
                    function: 0x1001,
                    status: 0x55,
                },
            ),
            (
                event(NV_VGPU_MSG_EVENT_GSP_LOCKDOWN_NOTICE, 0),
                HandshakeFailure::Lockdown,
            ),
            (event(5, 0), HandshakeFailure::UnexpectedEvent(5)),
        ];
        for (msg, why) in cases {
            let mut hs = BootHandshake::new();
            hs.pre_boot_rpcs_queued().unwrap();
            hs.booter_started().unwrap();
            assert_eq!(hs.on_message(Ok(msg)), Err(why));
            assert_eq!(hs.phase(), BootPhase::Failed(why));
            assert_eq!(
                hs.on_message(Ok(event(NV_VGPU_MSG_EVENT_GSP_INIT_DONE, 0))),
                Err(why)
            );
        }
        let mut hs = BootHandshake::new();
        assert_eq!(
            hs.on_message(Ok(event(NV_VGPU_MSG_EVENT_GSP_INIT_DONE, 0))),
            Err(HandshakeFailure::UnexpectedEvent(0x1001))
        );
        let mut hs = BootHandshake::new();
        hs.pre_boot_rpcs_queued().unwrap();
        hs.booter_started().unwrap();
        assert_eq!(
            hs.on_message(Err(MsgqError::Checksum)),
            Err(HandshakeFailure::Malformed(MsgqError::Checksum))
        );
        let mut hs = BootHandshake::new();
        assert_eq!(hs.timed_out(), HandshakeFailure::Timeout);
        assert_eq!(
            hs.pre_boot_rpcs_queued(),
            Err(BootPhase::Failed(HandshakeFailure::Timeout))
        );
    }

    fn seq(prefix_cmd: u32, words: &[u32]) -> Vec<u8> {
        let mut p = vec![0u8; SEQ_PREFIX_SIZE];
        p[0..4].copy_from_slice(&(words.len() as u32).to_le_bytes());
        p[4..8].copy_from_slice(&prefix_cmd.to_le_bytes());
        for w in words {
            p.extend_from_slice(&w.to_le_bytes());
        }
        p
    }

    #[test]
    fn sequencer_decodes_all_opcodes() {
        let words = [
            0, 1, 2, 1, 3, 4, 5, 2, 6, 7, 8, 9, 10, 3, 11, 4, 12, 7, 5, 6, 7, 8,
        ];
        let p = seq(words.len() as u32, &words);
        let ops: Vec<_> = Sequencer::parse(&p)
            .unwrap()
            .ops()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            ops,
            [
                SeqOp::RegWrite { addr: 1, val: 2 },
                SeqOp::RegModify {
                    addr: 3,
                    mask: 4,
                    val: 5
                },
                SeqOp::RegPoll {
                    addr: 6,
                    mask: 7,
                    val: 8,
                    timeout_us: 9
                },
                SeqOp::DelayUs(11),
                SeqOp::RegStore { addr: 12, index: 7 },
                SeqOp::CoreReset,
                SeqOp::CoreStart,
                SeqOp::CoreWaitForHalt,
                SeqOp::CoreResume,
            ]
        );
    }

    #[test]
    fn sequencer_rejects_overruns_unknown_ops_and_bad_slots() {
        // cmdIndex beyond bufferSizeDWord.
        let mut p = seq(1, &[5]);
        p[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert!(Sequencer::parse(&p).is_err());
        // cmdIndex beyond the payload even if bufferSizeDWord claims room.
        let mut p = seq(1, &[5]);
        p[0..4].copy_from_slice(&100u32.to_le_bytes());
        p[4..8].copy_from_slice(&100u32.to_le_bytes());
        assert_eq!(Sequencer::parse(&p).unwrap_err(), MsgqError::Truncated);
        assert!(Sequencer::parse(&p[..SEQ_PREFIX_SIZE - 1]).is_err());
        // Op payload runs past cmdIndex even though the buffer has more words.
        let p = seq(2, &[2, 1, 2, 3, 4]);
        let ops: Vec<_> = Sequencer::parse(&p).unwrap().ops().collect();
        assert_eq!(ops, [Err(MsgqError::Truncated)]);
        let p = seq(2, &[99, 0]);
        let ops: Vec<_> = Sequencer::parse(&p).unwrap().ops().collect();
        assert_eq!(ops, [Err(MsgqError::SeqOpcode(99))]);
        let p = seq(3, &[4, 0, 8]);
        let ops: Vec<_> = Sequencer::parse(&p).unwrap().ops().collect();
        assert_eq!(ops, [Err(MsgqError::SeqSaveSlot(8))]);
        // Iteration stops after the first error.
        let p = seq(4, &[99, 5, 5, 5]);
        assert_eq!(Sequencer::parse(&p).unwrap().ops().count(), 1);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn tx_header_parse_bounds_every_entry() {
        let bytes: [u8; MSGQ_TX_HEADER_SIZE] = kani::any();
        let backing: usize = kani::any();
        kani::assume(backing <= 1 << 24);
        if let Ok(h) = MsgqTxHeader::parse(&bytes, backing) {
            let last = h.entry_range(h.msg_count - 1);
            assert!(last.end <= h.size as usize);
            assert!(h.size as usize <= backing);
            assert!(h.write_ptr < h.msg_count);
            assert!(h.rx_hdr_off as usize + 4 <= h.entry_off as usize);
        }
    }

    #[kani::proof]
    fn cursor_pointers_stay_in_range() {
        let count: u32 = kani::any();
        kani::assume((2..=64).contains(&count));
        let mut c = MsgqCursor::new(count).unwrap();
        for _ in 0..4 {
            let n: u32 = kani::any();
            if kani::any() {
                if c.reserve_tx(n).is_ok() {
                    c.commit_tx(n);
                }
            } else {
                let p: u32 = kani::any();
                let _ = c.observe_read_ptr(p);
            }
            assert!(c.write_ptr < count && c.read_ptr < count);
            assert!(c.used() + c.free() == count - 1);
        }
    }

    #[kani::proof]
    fn peek_entries_never_exceeds_published() {
        let first: [u8; 0x2c] = kani::any();
        let available: u32 = kani::any();
        if let Ok(n) = peek_element_entries(&first, available) {
            assert!(n >= 1 && n <= 16 && n <= available);
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn sequencer_iteration_stays_inside_cmd_index() {
        let payload: [u8; SEQ_PREFIX_SIZE + 24] = kani::any();
        if let Ok(s) = Sequencer::parse(&payload) {
            let mut it = s.ops();
            for _ in 0..7 {
                if it.next().is_none() {
                    break;
                }
                assert!(it.pos <= it.end);
            }
        }
    }
}
