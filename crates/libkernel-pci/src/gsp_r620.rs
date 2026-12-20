//! GSP-RM transport of the 6xx open-gpu-kernel-modules driver (`620.85.02`).
//!
//! Compared with r535 ([`gsp_msgq`](crate::gsp_msgq)), the 6xx driver:
//!
//! - uses `msgq` version 2.0: each backing store starts with a 32-byte
//!   `msgqTxHeader` and the ring read/write pointers live in `NV_PGSP`
//!   registers instead of shared memory ([`QueueRegs`]);
//! - frames every element as MCTP transport, then NVDM, then the payload
//!   (`GSP_MSG_QUEUE_ELEMENT`, 24 bytes without confidential compute);
//! - carries two payload kinds: vGPU RPCs (`NVDM_TYPE_RM_RPC`) and GMCAPI
//!   commands (`NVDM_TYPE_GMCAPI`);
//! - replaces `GSP_SET_SYSTEM_INFO`, `SET_REGISTRY`, `GSP_INIT_DONE` and
//!   `GET_GSP_STATIC_INFO` with one GMCAPI `GSP_INIT` exchange whose request
//!   and response are [`nvkv`] streams ([`lifecycle`]).
//!
//! Layouts mirror the MIT-licensed headers `msgq_priv.h`,
//! `message_queue_priv.h`, `mctp_format.h`, `nvdm_format.h`, `gmcapi_base.h`
//! and `g_rpc-message-header.h`, and are checked against gcc at build time.
//! Confidential-compute encryption is not supported. Nothing here touches
//! hardware or carries firmware.

use core::{
    mem::{offset_of, size_of},
    sync::atomic::{Ordering, fence},
};

pub mod boot_seq;
pub mod kms;
pub mod lifecycle;
pub mod nvkv;
pub mod rm_ctrl;

/// `MSGQ_VERSION_MAJOR`.
pub const MSGQ_VERSION_MAJOR: u16 = 2;
/// `MSGQ_VERSION_MINOR`.
pub const MSGQ_VERSION_MINOR: u16 = 0;
/// `sizeof(msgqTxHeader)`.
pub const MSGQ_TX_HEADER_SIZE: usize = size_of::<layout::MsgqTxHeader>();
/// Ring entry size (`queueElementSizeMin`, `RM_PAGE_SIZE`).
pub const ENTRY_SIZE: usize = 0x1000;
/// Offset of the first entry: the header aligned to `queueElementAlign`
/// (`RM_PAGE_SHIFT`).
pub const ENTRY_OFF: usize = 0x1000;
/// Largest element (`queueElementSizeMax`, 16 entries).
pub const ELEMENT_MAX: usize = ENTRY_SIZE * 16;
/// `GSP_MSG_QUEUE_ELEMENT_SIZE_NO_ENCRYPTION`.
pub const ELEMENT_HDR_SIZE: usize = size_of::<layout::QueueElement>();
/// Largest NVDM payload one element carries.
pub const PAYLOAD_MAX: usize = ELEMENT_MAX - ELEMENT_HDR_SIZE;

/// `MCTP_MAGIC` ("MCTP").
pub const MCTP_MAGIC: u32 = 0x4D43_5450;
/// `MCTP_MAGIC_SEEN` ("SEEN"), written over a consumed element's magic.
pub const MCTP_MAGIC_SEEN: u32 = 0x5345_454E;
/// `mctpCreateTransportHeader(1, 1, 0, 0, 0)`: SOM, EOM, version 1.
pub const MCTP_TRANSPORT_HEADER: u32 = 0xC000_0001;
/// `MCTP_MSG_HEADER_TYPE_VENDOR_PCI`.
const MCTP_TYPE_VENDOR_PCI: u32 = 0x7e;
/// `MCTP_MSG_HEADER_VENDOR_ID_NV`.
const MCTP_VENDOR_ID_NV: u32 = 0x10de;
/// `NVDM_TYPE_RM_RPC`.
pub const NVDM_TYPE_RM_RPC: u8 = 0x25;
/// `NVDM_TYPE_GMCAPI`.
pub const NVDM_TYPE_GMCAPI: u8 = 0x26;

/// `NV_VGPU_MSG_SIGNATURE_VALID` ("VRPC").
pub const RPC_SIGNATURE: u32 = 0x4350_5256;
/// `header_version` with `NV_VGPU_MSG_HEADER_VERSION_{MAJOR,MINOR}_TOT`
/// (3.0).
pub const RPC_HEADER_VERSION: u32 = 3 << 24;
/// `NV_VGPU_MSG_RESULT_RPC_PENDING`, the initial `rpc_result`.
pub const RPC_RESULT_PENDING: u32 = u32::MAX;
/// `sizeof(rpc_message_header_v03_00)`.
pub const RPC_HEADER_SIZE: usize = size_of::<layout::RpcMessageHeader>();
/// `sizeof(GMCAPI_HEADER)`.
pub const GMCAPI_HEADER_SIZE: usize = size_of::<layout::GmcapiHeader>();
/// `GMCAPI_HEADER_COMMAND_ID_MASK`.
pub const GMCAPI_COMMAND_ID_MASK: u32 = 0x00FF_FFFF;
/// `GMCAPI_HEADER_COMMAND_FLAGS_RESPONSE`.
pub const GMCAPI_FLAG_RESPONSE: u32 = 0x0100_0000;
/// `GMCAPI_CMD_GSP_INIT`: `GMCAPI_ID(GSP_MGMT, 0x0001)`.
pub const GMCAPI_CMD_GSP_INIT: u32 = 0x01_0001;
/// `NV_OK`.
pub const NV_OK: u32 = 0;

/// Builds the NVDM-over-MCTP message header for `nvdm_type`
/// (`mctpCreateNvdmHeader`).
pub const fn nvdm_header(nvdm_type: u8) -> u32 {
    MCTP_TYPE_VENDOR_PCI | MCTP_VENDOR_ID_NV << 8 | (nvdm_type as u32) << 24
}

/// `#[repr(C)]` mirrors of the 620.85.02 headers. They are never
/// constructed; they only give the encoders checked offsets.
#[allow(dead_code)]
mod layout {
    /// `msgqTxHeader`.
    #[repr(C)]
    pub struct MsgqTxHeader {
        pub version_major: u16,
        pub version_minor: u16,
        pub size: u32,
        pub msg_size: u32,
        pub msg_count: u32,
        pub entry_off: u32,
        pub reserved: [u32; 3],
    }

    /// `GSP_MSG_QUEUE_ELEMENT` up to `noEncryption.payload`.
    #[repr(C)]
    pub struct QueueElement {
        pub mctp_magic: u32,
        pub mctp_payload_size: u32,
        pub mctp_header: u32,
        pub nvdm_header: u32,
        pub nvdm_payload_size: u32,
        pub reserved: u32,
    }

    /// `rpc_message_header_v03_00`.
    #[repr(C)]
    pub struct RpcMessageHeader {
        pub header_version: u32,
        pub signature: u32,
        pub length: u32,
        pub function: u32,
        pub rpc_result: u32,
        pub rpc_result_private: u32,
        pub sequence: u32,
        pub spare: u32,
    }

    /// `GMCAPI_HEADER`; `status` aliases `request.max_response_size`.
    #[repr(C)]
    pub struct GmcapiHeader {
        pub command: u32,
        pub size: u32,
        pub sequence: u64,
        pub status: u32,
        pub reserved: [u32; 5],
    }
}

use layout::{GmcapiHeader, MsgqTxHeader, QueueElement, RpcMessageHeader};

// Sizes and offsets reported by gcc for the 620.85.02 headers.
const _: () = {
    assert!(size_of::<MsgqTxHeader>() == 32);
    assert!(offset_of!(MsgqTxHeader, size) == 4);
    assert!(offset_of!(MsgqTxHeader, msg_size) == 8);
    assert!(offset_of!(MsgqTxHeader, msg_count) == 12);
    assert!(offset_of!(MsgqTxHeader, entry_off) == 16);

    assert!(size_of::<QueueElement>() == 24);
    assert!(offset_of!(QueueElement, mctp_payload_size) == 4);
    assert!(offset_of!(QueueElement, mctp_header) == 8);
    assert!(offset_of!(QueueElement, nvdm_header) == 12);
    assert!(offset_of!(QueueElement, nvdm_payload_size) == 16);

    assert!(size_of::<RpcMessageHeader>() == 32);
    assert!(offset_of!(RpcMessageHeader, function) == 12);
    assert!(offset_of!(RpcMessageHeader, rpc_result) == 16);
    assert!(offset_of!(RpcMessageHeader, sequence) == 24);

    assert!(size_of::<GmcapiHeader>() == 40);
    assert!(offset_of!(GmcapiHeader, sequence) == 8);
    assert!(offset_of!(GmcapiHeader, status) == 16);

    assert!(nvdm_header(NVDM_TYPE_RM_RPC) == 0x2510_DE7E);
    assert!(nvdm_header(NVDM_TYPE_GMCAPI) == 0x2610_DE7E);
    assert!(ENTRY_OFF >= MSGQ_TX_HEADER_SIZE);
};

fn put32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(out: &mut [u8], off: usize, v: u64) {
    out[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn get32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(*buf[off..].first_chunk().expect("offset checked by caller"))
}

fn get64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(*buf[off..].first_chunk().expect("offset checked by caller"))
}

fn get16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(*buf[off..].first_chunk().expect("offset checked by caller"))
}

/// Why a queue operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsgqError {
    /// A backing store is too small, too large or not entry aligned.
    BadBuffer,
    /// The peer's `msgqTxHeader` does not match what `msgqRxLink` accepts.
    BadHeader,
    /// The command queue lacks room for the element.
    Full {
        /// Entries the element needs.
        needed: u32,
        /// Entries free.
        free: u32,
    },
    /// A ring pointer register is more than one ring away from ours.
    BadPointer {
        /// The register value.
        ptr: u32,
    },
    /// An element's MCTP/NVDM framing is invalid.
    BadElement,
    /// An element already marked `SEEN` was found and skipped.
    Stale,
    /// A payload does not fit in one element or in the receive buffer.
    TooLarge {
        /// Bytes asked for.
        len: usize,
    },
}

/// Geometry of one ring, from its `msgqTxHeader`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ring {
    /// Backing store size in bytes.
    pub size: u32,
    /// Offset of entry 0.
    pub entry_off: u32,
    /// Entries in the ring.
    pub msg_count: u32,
}

impl Ring {
    /// Lays out a ring in `buf` (`msgqTxCreate`): zeroes it and writes the
    /// `msgqTxHeader`.
    pub fn init_tx(buf: &mut [u8]) -> Result<Self, MsgqError> {
        let size = u32::try_from(buf.len()).map_err(|_| MsgqError::BadBuffer)?;
        if buf.len() < ENTRY_OFF + ENTRY_SIZE || !buf.len().is_multiple_of(ENTRY_SIZE) {
            return Err(MsgqError::BadBuffer);
        }
        let ring = Self {
            size,
            entry_off: ENTRY_OFF as u32,
            msg_count: ((buf.len() - ENTRY_OFF) / ENTRY_SIZE) as u32,
        };
        buf.fill(0);
        buf[offset_of!(MsgqTxHeader, version_major)..][..2]
            .copy_from_slice(&MSGQ_VERSION_MAJOR.to_le_bytes());
        buf[offset_of!(MsgqTxHeader, version_minor)..][..2]
            .copy_from_slice(&MSGQ_VERSION_MINOR.to_le_bytes());
        put32(buf, offset_of!(MsgqTxHeader, size), ring.size);
        put32(buf, offset_of!(MsgqTxHeader, msg_size), ENTRY_SIZE as u32);
        put32(buf, offset_of!(MsgqTxHeader, msg_count), ring.msg_count);
        put32(buf, offset_of!(MsgqTxHeader, entry_off), ring.entry_off);
        Ok(ring)
    }

    /// Validates the peer's header in `buf` as `msgqRxLink` does.
    pub fn link_rx(buf: &[u8]) -> Result<Self, MsgqError> {
        if buf.len() < MSGQ_TX_HEADER_SIZE {
            return Err(MsgqError::BadBuffer);
        }
        let size = get32(buf, offset_of!(MsgqTxHeader, size));
        let msg_size = get32(buf, offset_of!(MsgqTxHeader, msg_size));
        let msg_count = get32(buf, offset_of!(MsgqTxHeader, msg_count));
        let entry_off = get32(buf, offset_of!(MsgqTxHeader, entry_off));
        let ok = get16(buf, offset_of!(MsgqTxHeader, version_major)) == MSGQ_VERSION_MAJOR
            && size as usize == buf.len()
            && msg_size as usize == ENTRY_SIZE
            && entry_off as usize >= MSGQ_TX_HEADER_SIZE
            && entry_off <= size.saturating_sub(msg_size)
            && msg_count != 0
            && msg_count == (size - entry_off) / msg_size;
        if !ok {
            return Err(MsgqError::BadHeader);
        }
        Ok(Self {
            size,
            entry_off,
            msg_count,
        })
    }

    /// Byte offset of the entry ring pointer `ptr` names.
    pub fn slot_off(&self, ptr: u32) -> usize {
        self.entry_off as usize + (ptr % self.msg_count) as usize * ENTRY_SIZE
    }

    /// Copies `data` to byte `off` of the element starting at `ptr`,
    /// following the ring across entry boundaries.
    pub fn write(&self, buf: &mut [u8], ptr: u32, mut off: usize, mut data: &[u8]) {
        while !data.is_empty() {
            let entry = ptr.wrapping_add((off / ENTRY_SIZE) as u32);
            let within = off % ENTRY_SIZE;
            let n = data.len().min(ENTRY_SIZE - within);
            let at = self.slot_off(entry) + within;
            buf[at..at + n].copy_from_slice(&data[..n]);
            data = &data[n..];
            off += n;
        }
    }

    /// Fills `out` from byte `off` of the element starting at `ptr`.
    pub fn read(&self, buf: &[u8], ptr: u32, mut off: usize, mut out: &mut [u8]) {
        while !out.is_empty() {
            let entry = ptr.wrapping_add((off / ENTRY_SIZE) as u32);
            let within = off % ENTRY_SIZE;
            let n = out.len().min(ENTRY_SIZE - within);
            let at = self.slot_off(entry) + within;
            let (head, rest) = core::mem::take(&mut out).split_at_mut(n);
            head.copy_from_slice(&buf[at..at + n]);
            out = rest;
            off += n;
        }
    }

    /// Writes one element of `nvdm_type` made of `parts` at ring pointer
    /// `ptr` and returns how many entries it took. Room must already have
    /// been checked.
    pub fn write_element(
        &self,
        buf: &mut [u8],
        ptr: u32,
        nvdm_type: u8,
        parts: &[&[u8]],
    ) -> Result<u32, MsgqError> {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        if len > PAYLOAD_MAX {
            return Err(MsgqError::TooLarge { len });
        }
        let entries = element_entries(len);
        for i in 0..entries {
            let at = self.slot_off(ptr.wrapping_add(i));
            buf[at..at + ENTRY_SIZE].fill(0);
        }
        let mut hdr = [0u8; ELEMENT_HDR_SIZE];
        put32(&mut hdr, offset_of!(QueueElement, mctp_magic), MCTP_MAGIC);
        put32(
            &mut hdr,
            offset_of!(QueueElement, mctp_payload_size),
            (ELEMENT_HDR_SIZE + len) as u32,
        );
        put32(
            &mut hdr,
            offset_of!(QueueElement, mctp_header),
            MCTP_TRANSPORT_HEADER,
        );
        put32(
            &mut hdr,
            offset_of!(QueueElement, nvdm_header),
            nvdm_header(nvdm_type),
        );
        put32(
            &mut hdr,
            offset_of!(QueueElement, nvdm_payload_size),
            len as u32,
        );
        self.write(buf, ptr, 0, &hdr);
        let mut off = ELEMENT_HDR_SIZE;
        for p in parts {
            self.write(buf, ptr, off, p);
            off += p.len();
        }
        Ok(entries)
    }
}

/// Ring entries an element with `payload_len` NVDM payload bytes takes.
pub const fn element_entries(payload_len: usize) -> u32 {
    (ELEMENT_HDR_SIZE + payload_len).div_ceil(ENTRY_SIZE) as u32
}

/// Checks an element's framing and returns its NVDM type and payload.
pub fn decode_element(elem: &[u8]) -> Result<(u8, &[u8]), MsgqError> {
    if elem.len() < ELEMENT_HDR_SIZE {
        return Err(MsgqError::BadElement);
    }
    let magic = get32(elem, offset_of!(QueueElement, mctp_magic));
    let mctp_len = get32(elem, offset_of!(QueueElement, mctp_payload_size)) as usize;
    let mctp = get32(elem, offset_of!(QueueElement, mctp_header));
    let nvdm = get32(elem, offset_of!(QueueElement, nvdm_header));
    let nvdm_len = get32(elem, offset_of!(QueueElement, nvdm_payload_size)) as usize;
    if mctp & 0xf != 1 || (nvdm >> 8) & 0xffff != MCTP_VENDOR_ID_NV {
        return Err(MsgqError::BadElement);
    }
    match magic {
        MCTP_MAGIC => {}
        MCTP_MAGIC_SEEN => return Err(MsgqError::Stale),
        _ => return Err(MsgqError::BadElement),
    }
    if mctp_len < ELEMENT_HDR_SIZE
        || mctp_len > elem.len()
        || nvdm_len > mctp_len - ELEMENT_HDR_SIZE
    {
        return Err(MsgqError::BadElement);
    }
    Ok((
        (nvdm >> 24) as u8,
        &elem[ELEMENT_HDR_SIZE..ELEMENT_HDR_SIZE + nvdm_len],
    ))
}

/// Encodes `rpc_message_header_v03_00` for a command.
pub fn rpc_header(function: u32, sequence: u32, payload_len: usize) -> [u8; RPC_HEADER_SIZE] {
    let mut h = [0u8; RPC_HEADER_SIZE];
    put32(
        &mut h,
        offset_of!(RpcMessageHeader, header_version),
        RPC_HEADER_VERSION,
    );
    put32(
        &mut h,
        offset_of!(RpcMessageHeader, signature),
        RPC_SIGNATURE,
    );
    put32(
        &mut h,
        offset_of!(RpcMessageHeader, length),
        (RPC_HEADER_SIZE + payload_len) as u32,
    );
    put32(&mut h, offset_of!(RpcMessageHeader, function), function);
    put32(
        &mut h,
        offset_of!(RpcMessageHeader, rpc_result),
        RPC_RESULT_PENDING,
    );
    put32(
        &mut h,
        offset_of!(RpcMessageHeader, rpc_result_private),
        RPC_RESULT_PENDING,
    );
    put32(&mut h, offset_of!(RpcMessageHeader, sequence), sequence);
    h
}

/// Encodes a `GMCAPI_HEADER`. For a request `word` is
/// `request.max_response_size`; for a response it is `response.status`.
pub fn gmcapi_header(
    command: u32,
    sequence: u64,
    size: usize,
    word: u32,
) -> [u8; GMCAPI_HEADER_SIZE] {
    let mut h = [0u8; GMCAPI_HEADER_SIZE];
    put32(&mut h, offset_of!(GmcapiHeader, command), command);
    put32(&mut h, offset_of!(GmcapiHeader, size), size as u32);
    put64(&mut h, offset_of!(GmcapiHeader, sequence), sequence);
    put32(&mut h, offset_of!(GmcapiHeader, status), word);
    h
}

/// A vGPU RPC message (command reply or event).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpcMessage<'a> {
    /// `function`.
    pub function: u32,
    /// `sequence`; that of the command for a reply.
    pub sequence: u32,
    /// `rpc_result`.
    pub result: u32,
    /// Bytes after the header, up to `length`.
    pub payload: &'a [u8],
}

/// A GMCAPI message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GmcapiMessage<'a> {
    /// `command`, flags included.
    pub command: u32,
    /// `sequence`.
    pub sequence: u64,
    /// `response.status` (or `request.max_response_size`).
    pub status: u32,
    /// `data[0..size]`.
    pub payload: &'a [u8],
}

/// A decoded status-queue element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inbound<'a> {
    /// `NVDM_TYPE_RM_RPC`.
    Rpc(RpcMessage<'a>),
    /// `NVDM_TYPE_GMCAPI`.
    Gmcapi(GmcapiMessage<'a>),
}

impl<'a> Inbound<'a> {
    /// Decodes a whole element: framing, then the RPC or GMCAPI header.
    pub fn parse(elem: &'a [u8]) -> Result<Self, MsgqError> {
        let (kind, p) = decode_element(elem)?;
        match kind {
            NVDM_TYPE_RM_RPC => {
                if p.len() < RPC_HEADER_SIZE
                    || get32(p, offset_of!(RpcMessageHeader, signature)) != RPC_SIGNATURE
                    || get32(p, offset_of!(RpcMessageHeader, header_version)) >> 24 != 3
                {
                    return Err(MsgqError::BadElement);
                }
                let length = get32(p, offset_of!(RpcMessageHeader, length)) as usize;
                if length < RPC_HEADER_SIZE || length > p.len() {
                    return Err(MsgqError::BadElement);
                }
                Ok(Self::Rpc(RpcMessage {
                    function: get32(p, offset_of!(RpcMessageHeader, function)),
                    sequence: get32(p, offset_of!(RpcMessageHeader, sequence)),
                    result: get32(p, offset_of!(RpcMessageHeader, rpc_result)),
                    payload: &p[RPC_HEADER_SIZE..length],
                }))
            }
            NVDM_TYPE_GMCAPI => {
                if p.len() < GMCAPI_HEADER_SIZE {
                    return Err(MsgqError::BadElement);
                }
                let size = get32(p, offset_of!(GmcapiHeader, size)) as usize;
                if size > p.len() - GMCAPI_HEADER_SIZE {
                    return Err(MsgqError::BadElement);
                }
                Ok(Self::Gmcapi(GmcapiMessage {
                    command: get32(p, offset_of!(GmcapiHeader, command)),
                    sequence: get64(p, offset_of!(GmcapiHeader, sequence)),
                    status: get32(p, offset_of!(GmcapiHeader, status)),
                    payload: &p[GMCAPI_HEADER_SIZE..GMCAPI_HEADER_SIZE + size],
                }))
            }
            _ => Err(MsgqError::BadElement),
        }
    }
}

/// The four `NV_PGSP` ring pointer registers of queue 0.
pub trait QueueRegs {
    /// Writes `NV_PGSP_QUEUE_HEAD(0)`, the command queue write pointer.
    fn write_cmd_head(&mut self, ptr: u32);
    /// Reads `NV_PGSP_QUEUE_TAIL(0)`, GSP's command queue read pointer.
    fn read_cmd_tail(&mut self) -> u32;
    /// Reads `NV_PGSP_MSGQ_HEAD(0)`, GSP's status queue write pointer.
    fn read_msg_head(&mut self) -> u32;
    /// Writes `NV_PGSP_MSGQ_TAIL(0)`, the status queue read pointer.
    fn write_msg_tail(&mut self, ptr: u32);
}

/// Why a command exchange failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallError {
    /// The queues failed.
    Queue(MsgqError),
    /// No reply within the message budget or before the host deadline.
    Timeout {
        /// RPC function or GMCAPI command waited for.
        function: u32,
    },
    /// The reply carried a non-`NV_OK` status.
    Status {
        /// RPC function or GMCAPI command.
        function: u32,
        /// RM status.
        status: u32,
    },
    /// The reply was malformed or named another object.
    BadReply {
        /// RPC function or GMCAPI command.
        function: u32,
    },
    /// An NVKV stream could not be built or read.
    Nvkv(nvkv::NvkvError),
    /// `GSP_INIT` static configuration lacked a required key.
    MissingKey(u16),
    /// A known static configuration key had the wrong type, count or index.
    BadKey(u16),
    /// The host refused an unsolicited message.
    Event,
}

impl From<MsgqError> for CallError {
    fn from(e: MsgqError) -> Self {
        Self::Queue(e)
    }
}

impl From<nvkv::NvkvError> for CallError {
    fn from(e: nvkv::NvkvError) -> Self {
        Self::Nvkv(e)
    }
}

/// What the channel needs from its environment while it waits.
pub trait Host<R> {
    /// Runs when the status queue is empty. Gets the queues and registers
    /// (a fake GSP answers from here); returns `false` once the deadline
    /// has passed.
    fn wait(&mut self, cmd: &mut [u8], stat: &mut [u8], regs: &mut R) -> bool;
    /// Sees each message that is not the awaited reply, in queue order.
    fn event(&mut self, msg: &Inbound<'_>) -> Result<(), CallError>;
}

/// Command and status queues of GSP-RM queue 0, as the CPU sees them.
pub struct Channel<'b, R> {
    cmd: &'b mut [u8],
    stat: &'b mut [u8],
    rx_buf: &'b mut [u8],
    regs: R,
    tx: Ring,
    tx_write: u32,
    rx: Option<Ring>,
    rx_read: u32,
    rpc_seq: u32,
    gmc_seq: u64,
    max_messages: u32,
}

impl<'b, R: QueueRegs> Channel<'b, R> {
    /// Lays out the command queue in `cmd` and resets the command write
    /// pointer. The status queue in `stat` is linked once GSP has written
    /// its header. `rx_buf` receives elements and must hold [`ELEMENT_MAX`]
    /// bytes. A call gives up after `max_messages` inbound elements.
    pub fn new(
        cmd: &'b mut [u8],
        stat: &'b mut [u8],
        rx_buf: &'b mut [u8],
        mut regs: R,
        max_messages: u32,
    ) -> Result<Self, MsgqError> {
        if rx_buf.len() < ELEMENT_MAX {
            return Err(MsgqError::BadBuffer);
        }
        let tx = Ring::init_tx(cmd)?;
        fence(Ordering::Release);
        regs.write_cmd_head(0);
        Ok(Self {
            cmd,
            stat,
            rx_buf,
            regs,
            tx,
            tx_write: 0,
            rx: None,
            rx_read: 0,
            rpc_seq: 0,
            gmc_seq: 0,
            max_messages,
        })
    }

    /// Command queue geometry.
    pub fn tx_ring(&self) -> Ring {
        self.tx
    }

    /// Status queue geometry, once linked.
    pub fn rx_ring(&self) -> Option<Ring> {
        self.rx
    }

    /// The register block.
    pub fn regs(&mut self) -> &mut R {
        &mut self.regs
    }

    /// Links the status queue if GSP has laid it out.
    fn link(&mut self) -> Option<Ring> {
        if self.rx.is_none()
            && let Ok(ring) = Ring::link_rx(self.stat)
        {
            self.rx = Some(ring);
            self.rx_read = 0;
            fence(Ordering::Release);
            self.regs.write_msg_tail(0);
        }
        self.rx
    }

    /// Queues one element and publishes it through `NV_PGSP_QUEUE_HEAD(0)`.
    pub fn send(&mut self, nvdm_type: u8, parts: &[&[u8]]) -> Result<(), MsgqError> {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        if len > PAYLOAD_MAX {
            return Err(MsgqError::TooLarge { len });
        }
        let tail = self.regs.read_cmd_tail();
        fence(Ordering::Acquire);
        let used = self.tx_write.wrapping_sub(tail);
        if used > self.tx.msg_count {
            return Err(MsgqError::BadPointer { ptr: tail });
        }
        let free = self.tx.msg_count - used;
        let needed = element_entries(len);
        if needed > free {
            return Err(MsgqError::Full { needed, free });
        }
        let n = self
            .tx
            .write_element(self.cmd, self.tx_write, nvdm_type, parts)?;
        // GSP must see the element before the new write pointer.
        fence(Ordering::Release);
        self.tx_write = self.tx_write.wrapping_add(n);
        self.regs.write_cmd_head(self.tx_write);
        Ok(())
    }

    /// Takes the next whole element into `rx_buf` and returns its length,
    /// or `None` when there is none yet. The element is marked `SEEN` and
    /// released through `NV_PGSP_MSGQ_TAIL(0)`.
    fn recv_raw(&mut self) -> Result<Option<usize>, MsgqError> {
        let Some(rx) = self.link() else {
            return Ok(None);
        };
        let head = self.regs.read_msg_head();
        fence(Ordering::Acquire);
        let avail = head.wrapping_sub(self.rx_read);
        if avail > rx.msg_count {
            return Err(MsgqError::BadPointer { ptr: head });
        }
        if avail == 0 {
            return Ok(None);
        }
        let mut first = [0u8; ELEMENT_HDR_SIZE];
        rx.read(self.stat, self.rx_read, 0, &mut first);
        let len = get32(&first, offset_of!(QueueElement, mctp_payload_size)) as usize;
        if !(ELEMENT_HDR_SIZE..=ELEMENT_MAX).contains(&len) {
            return Err(MsgqError::BadElement);
        }
        let n = len.div_ceil(ENTRY_SIZE) as u32;
        if n > avail {
            // The rest is still in flight.
            return Ok(None);
        }
        rx.read(self.stat, self.rx_read, 0, &mut self.rx_buf[..len]);
        let checked = decode_element(&self.rx_buf[..len]).map(|_| ());
        if let Err(MsgqError::BadElement) = checked {
            return Err(MsgqError::BadElement);
        }
        if checked.is_ok() {
            let at = rx.slot_off(self.rx_read) + offset_of!(QueueElement, mctp_magic);
            put32(self.stat, at, MCTP_MAGIC_SEEN);
        }
        self.rx_read = self.rx_read.wrapping_add(n);
        fence(Ordering::Release);
        self.regs.write_msg_tail(self.rx_read);
        checked.map(|()| Some(len))
    }

    /// Drains the status queue until `matches` accepts a message, handing
    /// the others to `host`. Returns the accepted element's length.
    fn await_msg<H, M>(
        &mut self,
        host: &mut H,
        function: u32,
        mut matches: M,
    ) -> Result<usize, CallError>
    where
        H: Host<R>,
        M: FnMut(&Inbound<'_>) -> bool,
    {
        let mut budget = self.max_messages;
        loop {
            match self.recv_raw() {
                Ok(None) => {
                    if !host.wait(self.cmd, self.stat, &mut self.regs) {
                        return Err(CallError::Timeout { function });
                    }
                    continue;
                }
                Ok(Some(len)) => {
                    let msg = Inbound::parse(&self.rx_buf[..len])?;
                    if matches(&msg) {
                        return Ok(len);
                    }
                    host.event(&msg)?;
                }
                // Skipped, as GspMsgQueueReceiveStatus does.
                Err(MsgqError::Stale) => {}
                Err(e) => return Err(e.into()),
            }
            budget = budget.saturating_sub(1);
            if budget == 0 {
                return Err(CallError::Timeout { function });
            }
        }
    }

    /// Sends GMCAPI `command` with `request` and returns the response
    /// payload, at most `max_response` bytes.
    pub fn gmcapi_call<H: Host<R>>(
        &mut self,
        host: &mut H,
        command: u32,
        request: &[u8],
        max_response: u32,
    ) -> Result<&[u8], CallError> {
        let seq = self.gmc_seq;
        self.gmc_seq += 1;
        let hdr = gmcapi_header(command, seq, request.len(), max_response);
        self.send(NVDM_TYPE_GMCAPI, &[&hdr, request])?;
        let len = self.await_msg(host, command, |m| {
            matches!(m, Inbound::Gmcapi(g)
                if g.command & GMCAPI_COMMAND_ID_MASK == command && g.sequence == seq)
        })?;
        let Ok(Inbound::Gmcapi(g)) = Inbound::parse(&self.rx_buf[..len]) else {
            unreachable!("matched as GMCAPI above");
        };
        if g.command & GMCAPI_FLAG_RESPONSE == 0 || g.payload.len() > max_response as usize {
            return Err(CallError::BadReply { function: command });
        }
        if g.status != NV_OK {
            return Err(CallError::Status {
                function: command,
                status: g.status,
            });
        }
        Ok(g.payload)
    }

    /// Sends RPC `function` with `payload` and returns the reply payload.
    pub fn rpc_call<H: Host<R>>(
        &mut self,
        host: &mut H,
        function: u32,
        payload: &[u8],
    ) -> Result<&[u8], CallError> {
        let seq = self.rpc_seq;
        self.rpc_seq = self.rpc_seq.wrapping_add(1);
        let hdr = rpc_header(function, seq, payload.len());
        self.send(NVDM_TYPE_RM_RPC, &[&hdr, payload])?;
        let len = self.await_msg(
            host,
            function,
            |m| matches!(m, Inbound::Rpc(r) if r.function == function && r.sequence == seq),
        )?;
        let Ok(Inbound::Rpc(r)) = Inbound::parse(&self.rx_buf[..len]) else {
            unreachable!("matched as RPC above");
        };
        if r.result != NV_OK {
            return Err(CallError::Status {
                function,
                status: r.result,
            });
        }
        Ok(r.payload)
    }
}

#[cfg(test)]
mod tests;
