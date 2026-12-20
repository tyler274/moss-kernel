//! Pure-safe RoCEv2 software loopback transport, CQ/QP state, and `POST_SEND` WR decoder.
//!
//! Models the InfiniBand Base Transport Header (`BTH`, 12 bytes), RDMA Extended Transport
//! Header (`RETH`, 16 bytes), Annex A17 invariant CRC-32 (`ICRC`), work completions
//! (`struct ib_uverbs_wc`, 48 bytes), bounded completion/queue-pair state, and the
//! single-fetch decoder for interleaved `ib_uverbs_send_wr` + `ib_uverbs_sge` payloads.

extern crate alloc;

use crate::RdmaError;
use crate::access::Access;
use crate::handle::{Handle, Key, kind};
use crate::pin::DmaTicket;
use crate::sge::{MAX_SGE, Sge, UVERBS_SGE_SIZE};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use libkernel_security::toctou::CopyOnceSlice;

/// Size of `struct ib_uverbs_send_wr` on Linux x86_64.
pub const SEND_WR_SIZE: usize = 56;
/// Size of `struct ib_uverbs_recv_wr` on Linux x86_64.
pub const RECV_WR_SIZE: usize = 16;
/// Size of `struct ib_uverbs_wc` on Linux x86_64.
pub const WC_SIZE: usize = 48;
/// Size of `struct ib_uverbs_poll_cq_resp` header (`count`, `reserved`).
pub const POLL_CQ_RESP_HDR_SIZE: usize = 8;

/// Size of RoCEv2 Base Transport Header (`BTH`) in bytes.
pub const BTH_SIZE: usize = 12;
/// Size of RoCEv2 RDMA Extended Transport Header (`RETH`) in bytes.
pub const RETH_SIZE: usize = 16;
/// Mask for 24-bit InfiniBand Packet Sequence Numbers (`PSN`).
pub const PSN_MASK: u32 = 0x00ff_ffff;

/// Maximum completion queue entries supported per CQ on the software device.
pub const MAX_CQE: u32 = 256;
/// Maximum work requests per send or receive queue on the software device.
pub const MAX_QP_WR: u32 = 128;
/// Maximum inline data bytes advertised by the software device.
pub const MAX_INLINE_DATA: u32 = 0;
/// Maximum memory regions advertised device-wide.
pub const DEVICE_MAX_MR: u32 = 256;
/// Maximum completion queues advertised device-wide.
pub const DEVICE_MAX_CQ: u32 = 256;
/// Maximum queue pairs advertised device-wide.
pub const DEVICE_MAX_QP: u32 = 256;
/// Maximum shared receive queues advertised device-wide.
pub const DEVICE_MAX_SRQ: u32 = 256;
/// Maximum work requests per shared receive queue.
pub const MAX_SRQ_WR: u32 = 128;
/// Maximum message length accepted by the software loopback path (1 MiB).
pub const MAX_LOOPBACK_MSG_LEN: u32 = 1 << 20;
/// Maximum work completions returned by a single `POLL_CQ` call.
pub const MAX_POLL_WC: u32 = MAX_CQE;

/// `IB_QPT_RC` (Reliable Connection).
pub const IB_QPT_RC: u8 = 2;
/// `IB_QPT_UC` (Unreliable Connection).
pub const IB_QPT_UC: u8 = 3;
/// `IB_QPT_UD` (Unreliable Datagram).
pub const IB_QPT_UD: u8 = 4;

/// `IB_WR_RDMA_WRITE`.
pub const IB_WR_RDMA_WRITE: u32 = 0;
/// `IB_WR_RDMA_WRITE_WITH_IMM`.
pub const IB_WR_RDMA_WRITE_WITH_IMM: u32 = 1;
/// `IB_WR_SEND`.
pub const IB_WR_SEND: u32 = 2;
/// `IB_WR_SEND_WITH_IMM`.
pub const IB_WR_SEND_WITH_IMM: u32 = 3;
/// `IB_WR_RDMA_READ`.
pub const IB_WR_RDMA_READ: u32 = 4;

/// `IB_SEND_FENCE`.
pub const IB_SEND_FENCE: u32 = 1 << 0;
/// `IB_SEND_SIGNALED`.
pub const IB_SEND_SIGNALED: u32 = 1 << 1;
/// `IB_SEND_SOLICITED`.
pub const IB_SEND_SOLICITED: u32 = 1 << 2;
/// `IB_SEND_INLINE`.
pub const IB_SEND_INLINE: u32 = 1 << 3;

/// `IB_WC_SUCCESS`.
pub const IB_WC_SUCCESS: u32 = 0;
/// `IB_WC_LOC_LEN_ERR`.
pub const IB_WC_LOC_LEN_ERR: u32 = 1;
/// `IB_WC_LOC_QP_OP_ERR`.
pub const IB_WC_LOC_QP_OP_ERR: u32 = 2;
/// `IB_WC_LOC_PROT_ERR`.
pub const IB_WC_LOC_PROT_ERR: u32 = 4;
/// `IB_WC_REM_ACCESS_ERR`.
pub const IB_WC_REM_ACCESS_ERR: u32 = 10;

/// `IB_WC_SEND`.
pub const IB_WC_SEND: u32 = 0;
/// `IB_WC_RDMA_WRITE`.
pub const IB_WC_RDMA_WRITE: u32 = 1;
/// `IB_WC_RDMA_READ`.
pub const IB_WC_RDMA_READ: u32 = 2;
/// `IB_WC_RECV`.
pub const IB_WC_RECV: u32 = 1 << 7;
/// `IB_WC_RECV_RDMA_WITH_IMM`.
pub const IB_WC_RECV_RDMA_WITH_IMM: u32 = (1 << 7) | 1;

/// `IB_WC_WITH_IMM`.
pub const IB_WC_WITH_IMM: u32 = 1 << 1;

/// `enum ib_qp_state` (`IB_QPS_*`).
pub const IB_QPS_RESET: u8 = 0;
/// `IB_QPS_INIT`.
pub const IB_QPS_INIT: u8 = 1;
/// `IB_QPS_RTR` (Ready to Receive).
pub const IB_QPS_RTR: u8 = 2;
/// `IB_QPS_RTS` (Ready to Send).
pub const IB_QPS_RTS: u8 = 3;
/// `IB_QPS_SQD` (Send Queue Drained).
pub const IB_QPS_SQD: u8 = 4;
/// `IB_QPS_SQE` (Send Queue Error).
pub const IB_QPS_SQE: u8 = 5;
/// `IB_QPS_ERR` (Error).
pub const IB_QPS_ERR: u8 = 6;

/// `IB_QP_STATE` attribute mask bit.
pub const IB_QP_STATE: u32 = 1 << 0;
/// `IB_QP_CUR_STATE` attribute mask bit.
pub const IB_QP_CUR_STATE: u32 = 1 << 1;
/// `IB_QP_ACCESS_FLAGS` attribute mask bit.
pub const IB_QP_ACCESS_FLAGS: u32 = 1 << 3;
/// `IB_QP_PORT` attribute mask bit.
pub const IB_QP_PORT: u32 = 1 << 5;
/// `IB_QP_QKEY` attribute mask bit.
pub const IB_QP_QKEY: u32 = 1 << 6;
/// `IB_QP_DEST_QPN` attribute mask bit.
pub const IB_QP_DEST_QPN: u32 = 1 << 11;
/// `IB_QP_RQ_PSN` attribute mask bit.
pub const IB_QP_RQ_PSN: u32 = 1 << 12;
/// `IB_QP_SQ_PSN` attribute mask bit.
pub const IB_QP_SQ_PSN: u32 = 1 << 15;

/// `IB_SRQ_MAX_WR` attribute mask bit for `MODIFY_SRQ`.
pub const IB_SRQ_MAX_WR: u32 = 1 << 0;
/// `IB_SRQ_LIMIT` attribute mask bit for `MODIFY_SRQ`.
pub const IB_SRQ_LIMIT: u32 = 1 << 1;

/// Validates `MODIFY_SRQ` attributes and returns the resulting `(max_wr, srq_limit)`.
pub const fn validate_modify_srq(
    attr_mask: u32,
    cur_max_wr: u32,
    cur_limit: u32,
    queued_len: usize,
    new_max_wr: u32,
    new_limit: u32,
) -> Result<(u32, u32), RdmaError> {
    if attr_mask & !(IB_SRQ_MAX_WR | IB_SRQ_LIMIT) != 0 {
        return Err(RdmaError::InvalidArgument);
    }
    let eff_max_wr = if attr_mask & IB_SRQ_MAX_WR != 0 {
        if new_max_wr == 0 || new_max_wr > MAX_SRQ_WR || (new_max_wr as usize) < queued_len {
            return Err(RdmaError::InvalidArgument);
        }
        new_max_wr
    } else {
        cur_max_wr
    };
    let eff_limit = if attr_mask & IB_SRQ_LIMIT != 0 {
        if new_limit > eff_max_wr {
            return Err(RdmaError::InvalidArgument);
        }
        new_limit
    } else {
        cur_limit
    };
    Ok((eff_max_wr, eff_limit))
}

/// Checks whether transitioning a QP from `cur` to `next` is legal under the InfiniBand
/// QP state machine (any valid state may transition to `RESET` or `ERR`).
pub const fn is_valid_qp_transition(cur: u8, next: u8) -> bool {
    if cur > IB_QPS_ERR || next > IB_QPS_ERR {
        return false;
    }
    if next == IB_QPS_RESET || next == IB_QPS_ERR {
        return true;
    }
    matches!(
        (cur, next),
        (IB_QPS_RESET, IB_QPS_INIT)
            | (IB_QPS_INIT, IB_QPS_INIT)
            | (IB_QPS_INIT, IB_QPS_RTR)
            | (IB_QPS_RTR, IB_QPS_RTS)
            | (IB_QPS_RTS, IB_QPS_RTS)
            | (IB_QPS_RTS, IB_QPS_SQD)
            | (IB_QPS_RTS, IB_QPS_SQE)
            | (IB_QPS_SQD, IB_QPS_SQD)
            | (IB_QPS_SQD, IB_QPS_RTS)
            | (IB_QPS_SQE, IB_QPS_RTS)
    )
}

/// True if `POST_RECV` is allowed on a QP in `state`.
pub const fn qp_allows_post_recv(state: u8) -> bool {
    matches!(
        state,
        IB_QPS_INIT | IB_QPS_RTR | IB_QPS_RTS | IB_QPS_SQD | IB_QPS_SQE
    )
}

/// True if `POST_SEND` is allowed on a QP in `state`.
pub const fn qp_allows_post_send(state: u8) -> bool {
    state == IB_QPS_RTS
}

/// InfiniBand transport opcode carried in a RoCEv2 `BTH`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RoceOpcode {
    /// Reliable Connection Send Only.
    RcSendOnly = 0x04,
    /// Reliable Connection Send Only with Immediate.
    RcSendOnlyWithImm = 0x05,
    /// Reliable Connection RDMA Write Only.
    RcRdmaWriteOnly = 0x0a,
    /// Reliable Connection RDMA Write Only with Immediate.
    RcRdmaWriteOnlyWithImm = 0x0b,
    /// Reliable Connection RDMA Read Request.
    RcRdmaReadRequest = 0x0c,
    /// Unreliable Connection Send Only.
    UcSendOnly = 0x24,
    /// Unreliable Connection Send Only with Immediate.
    UcSendOnlyWithImm = 0x25,
    /// Unreliable Connection RDMA Write Only.
    UcRdmaWriteOnly = 0x2a,
    /// Unreliable Connection RDMA Write Only with Immediate.
    UcRdmaWriteOnlyWithImm = 0x2b,
    /// Unreliable Datagram Send Only.
    UdSendOnly = 0x64,
    /// Unreliable Datagram Send Only with Immediate.
    UdSendOnlyWithImm = 0x65,
}

impl RoceOpcode {
    /// Decodes a raw `BTH` opcode byte.
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x04 => Some(Self::RcSendOnly),
            0x05 => Some(Self::RcSendOnlyWithImm),
            0x0a => Some(Self::RcRdmaWriteOnly),
            0x0b => Some(Self::RcRdmaWriteOnlyWithImm),
            0x0c => Some(Self::RcRdmaReadRequest),
            0x24 => Some(Self::UcSendOnly),
            0x25 => Some(Self::UcSendOnlyWithImm),
            0x2a => Some(Self::UcRdmaWriteOnly),
            0x2b => Some(Self::UcRdmaWriteOnlyWithImm),
            0x64 => Some(Self::UdSendOnly),
            0x65 => Some(Self::UdSendOnlyWithImm),
            _ => None,
        }
    }

    /// Maps a `(qp_type, wr_opcode)` pair to its RoCEv2 transport opcode.
    pub const fn for_wr(qp_type: u8, wr_opcode: u32) -> Option<Self> {
        match (qp_type, wr_opcode) {
            (IB_QPT_RC, IB_WR_SEND) => Some(Self::RcSendOnly),
            (IB_QPT_RC, IB_WR_SEND_WITH_IMM) => Some(Self::RcSendOnlyWithImm),
            (IB_QPT_RC, IB_WR_RDMA_WRITE) => Some(Self::RcRdmaWriteOnly),
            (IB_QPT_RC, IB_WR_RDMA_WRITE_WITH_IMM) => Some(Self::RcRdmaWriteOnlyWithImm),
            (IB_QPT_RC, IB_WR_RDMA_READ) => Some(Self::RcRdmaReadRequest),
            (IB_QPT_UC, IB_WR_SEND) => Some(Self::UcSendOnly),
            (IB_QPT_UC, IB_WR_SEND_WITH_IMM) => Some(Self::UcSendOnlyWithImm),
            (IB_QPT_UC, IB_WR_RDMA_WRITE) => Some(Self::UcRdmaWriteOnly),
            (IB_QPT_UC, IB_WR_RDMA_WRITE_WITH_IMM) => Some(Self::UcRdmaWriteOnlyWithImm),
            (IB_QPT_UD, IB_WR_SEND) => Some(Self::UdSendOnly),
            (IB_QPT_UD, IB_WR_SEND_WITH_IMM) => Some(Self::UdSendOnlyWithImm),
            _ => None,
        }
    }

    /// True if this opcode carries a 16-byte `RETH` after the `BTH`.
    pub const fn has_reth(self) -> bool {
        matches!(
            self,
            Self::RcRdmaWriteOnly
                | Self::RcRdmaWriteOnlyWithImm
                | Self::RcRdmaReadRequest
                | Self::UcRdmaWriteOnly
                | Self::UcRdmaWriteOnlyWithImm
        )
    }
}

/// Advances a 24-bit InfiniBand Packet Sequence Number, wrapping modulo `2^24`.
pub const fn next_psn(psn: u32) -> u32 {
    (psn.wrapping_add(1)) & PSN_MASK
}

/// RoCEv2 Base Transport Header (12 bytes, big-endian wire encoding).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BthHeader {
    /// Transport opcode.
    pub opcode: RoceOpcode,
    /// Solicited event bit (`SE`).
    pub solicited: bool,
    /// Pad count in bytes (`0..=3`).
    pub pad_count: u8,
    /// Partition key (`0xffff` for default full-membership partition).
    pub pkey: u16,
    /// Destination queue pair number (24-bit).
    pub dest_qp: u32,
    /// Acknowledge request bit (`A`).
    pub ack_req: bool,
    /// Packet sequence number (24-bit).
    pub psn: u32,
}

impl BthHeader {
    /// Encodes this `BTH` into 12 big-endian wire bytes.
    pub const fn encode(self) -> [u8; BTH_SIZE] {
        let se = if self.solicited { 0x80u8 } else { 0 };
        let pad = (self.pad_count & 0x03) << 4;
        let pkey = self.pkey.to_be_bytes();
        let qp = (self.dest_qp & PSN_MASK).to_be_bytes();
        let aps =
            ((if self.ack_req { 0x8000_0000u32 } else { 0 }) | (self.psn & PSN_MASK)).to_be_bytes();
        [
            self.opcode as u8,
            se | pad,
            pkey[0],
            pkey[1],
            0, // FECN/BECN/reserved
            qp[1],
            qp[2],
            qp[3],
            aps[0],
            aps[1],
            aps[2],
            aps[3],
        ]
    }

    /// Decodes a 12-byte big-endian wire `BTH`.
    pub const fn decode(bytes: [u8; BTH_SIZE]) -> Option<Self> {
        let Some(opcode) = RoceOpcode::from_u8(bytes[0]) else {
            return None;
        };
        let solicited = (bytes[1] & 0x80) != 0;
        let pad_count = (bytes[1] >> 4) & 0x03;
        let pkey = u16::from_be_bytes([bytes[2], bytes[3]]);
        let dest_qp = u32::from_be_bytes([0, bytes[5], bytes[6], bytes[7]]);
        let aps = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        Some(Self {
            opcode,
            solicited,
            pad_count,
            pkey,
            dest_qp,
            ack_req: (aps & 0x8000_0000) != 0,
            psn: aps & PSN_MASK,
        })
    }
}

/// RoCEv2 RDMA Extended Transport Header (16 bytes, big-endian wire encoding).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RethHeader {
    /// Remote virtual address.
    pub vaddr: u64,
    /// Remote memory key.
    pub rkey: u32,
    /// Transfer length in bytes.
    pub dma_len: u32,
}

impl RethHeader {
    /// Encodes this `RETH` into 16 big-endian wire bytes.
    pub const fn encode(self) -> [u8; RETH_SIZE] {
        let va = self.vaddr.to_be_bytes();
        let rk = self.rkey.to_be_bytes();
        let ln = self.dma_len.to_be_bytes();
        [
            va[0], va[1], va[2], va[3], va[4], va[5], va[6], va[7], rk[0], rk[1], rk[2], rk[3],
            ln[0], ln[1], ln[2], ln[3],
        ]
    }

    /// Decodes a 16-byte big-endian wire `RETH`.
    pub const fn decode(bytes: [u8; RETH_SIZE]) -> Self {
        Self {
            vaddr: u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            rkey: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            dma_len: u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        }
    }
}

/// Updates an IEEE 802.3 CRC-32 accumulator with `bytes` (bitwise, no lookup table).
pub const fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    const POLY: u32 = 0xedb8_8320;
    let mut i = 0;
    while i < bytes.len() {
        crc ^= bytes[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    crc
}

/// Computes the RoCEv2 invariant CRC-32 (`ICRC`) over a `BTH` (with the IB Annex A17
/// variant byte 4 masked to `0xff`), optional `RETH`, and optional payload bytes.
pub fn compute_icrc(bth: BthHeader, reth: Option<RethHeader>, payload: &[u8]) -> u32 {
    let mut bth_bytes = bth.encode();
    // IB spec Annex A17: FECN, BECN, and BTH reserved byte are masked to 1s.
    bth_bytes[4] = 0xff;
    let mut crc = !0u32;
    crc = crc32_update(crc, &bth_bytes);
    if let Some(reth) = reth {
        crc = crc32_update(crc, &reth.encode());
    }
    crc = crc32_update(crc, payload);
    !crc
}

/// RoCEv2 software loopback transport metadata for one work request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoceFrame {
    /// Base transport header.
    pub bth: BthHeader,
    /// Optional RDMA extended header (`RDMA_WRITE` / `RDMA_READ`).
    pub reth: Option<RethHeader>,
    /// Invariant CRC-32 computed across `bth`, `reth`, and the payload.
    pub icrc: u32,
}

impl RoceFrame {
    /// Builds a loopback frame and computes its `ICRC`.
    pub fn build(
        opcode: RoceOpcode,
        dest_qp: u32,
        psn: u32,
        solicited: bool,
        reth: Option<RethHeader>,
        payload: &[u8],
    ) -> Self {
        let bth = BthHeader {
            opcode,
            solicited,
            pad_count: 0,
            pkey: 0xffff,
            dest_qp,
            ack_req: opcode == RoceOpcode::RcRdmaReadRequest || opcode == RoceOpcode::RcSendOnly,
            psn: psn & PSN_MASK,
        };
        let icrc = compute_icrc(bth, reth, payload);
        Self { bth, reth, icrc }
    }

    /// Recomputes and checks the frame's `ICRC` against `payload`.
    pub fn verify_icrc(self, payload: &[u8]) -> bool {
        compute_icrc(self.bth, self.reth, payload) == self.icrc
    }
}

/// `struct ib_uverbs_wc` (48 bytes on Linux x86_64).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct WorkCompletion {
    pub wr_id: u64,
    pub status: u32,
    pub opcode: u32,
    pub vendor_err: u32,
    pub byte_len: u32,
    /// Immediate data (network order) or invalidated `rkey`.
    pub ex: u32,
    pub qp_num: u32,
    pub src_qp: u32,
    pub wc_flags: u32,
    pub pkey_index: u16,
    pub slid: u16,
    pub sl: u8,
    pub dlid_path_bits: u8,
    pub port_num: u8,
    pub reserved: u8,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<WorkCompletion>() == WC_SIZE);
    assert!(offset_of!(WorkCompletion, status) == 8);
    assert!(offset_of!(WorkCompletion, opcode) == 12);
    assert!(offset_of!(WorkCompletion, vendor_err) == 16);
    assert!(offset_of!(WorkCompletion, byte_len) == 20);
    assert!(offset_of!(WorkCompletion, ex) == 24);
    assert!(offset_of!(WorkCompletion, qp_num) == 28);
    assert!(offset_of!(WorkCompletion, src_qp) == 32);
    assert!(offset_of!(WorkCompletion, wc_flags) == 36);
    assert!(offset_of!(WorkCompletion, pkey_index) == 40);
    assert!(offset_of!(WorkCompletion, slid) == 42);
    assert!(offset_of!(WorkCompletion, sl) == 44);
    assert!(offset_of!(WorkCompletion, dlid_path_bits) == 45);
    assert!(offset_of!(WorkCompletion, port_num) == 46);
    assert!(offset_of!(WorkCompletion, reserved) == 47);
};

impl WorkCompletion {
    /// Encodes this work completion into Linux `struct ib_uverbs_wc` wire bytes.
    pub fn encode(self) -> [u8; WC_SIZE] {
        let mut out = [0u8; WC_SIZE];
        out[0..8].copy_from_slice(&self.wr_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.status.to_le_bytes());
        out[12..16].copy_from_slice(&self.opcode.to_le_bytes());
        out[16..20].copy_from_slice(&self.vendor_err.to_le_bytes());
        out[20..24].copy_from_slice(&self.byte_len.to_le_bytes());
        out[24..28].copy_from_slice(&self.ex.to_le_bytes());
        out[28..32].copy_from_slice(&self.qp_num.to_le_bytes());
        out[32..36].copy_from_slice(&self.src_qp.to_le_bytes());
        out[36..40].copy_from_slice(&self.wc_flags.to_le_bytes());
        out[40..42].copy_from_slice(&self.pkey_index.to_le_bytes());
        out[42..44].copy_from_slice(&self.slid.to_le_bytes());
        out[44] = self.sl;
        out[45] = self.dlid_path_bits;
        out[46] = self.port_num;
        out[47] = self.reserved;
        out
    }
}

/// Bounded FIFO completion queue state for the software loopback device.
#[derive(Debug)]
pub struct CqState {
    /// Maximum number of queued completions (`1..=MAX_CQE`).
    pub cqe: u32,
    /// Queued completions in FIFO order.
    pub entries: VecDeque<WorkCompletion>,
    /// Completion events reported (for `DESTROY_CQ_RESP`).
    pub comp_events_reported: u32,
    /// Asynchronous events reported (for `DESTROY_CQ_RESP`).
    pub async_events_reported: u32,
}

impl CqState {
    /// Creates a CQ holding up to `cqe` completions (clamped to `1..=MAX_CQE`).
    pub fn new(cqe: u32) -> Result<Self, RdmaError> {
        if cqe == 0 || cqe > MAX_CQE {
            return Err(RdmaError::InvalidArgument);
        }
        Ok(Self {
            cqe,
            entries: VecDeque::new(),
            comp_events_reported: 0,
            async_events_reported: 0,
        })
    }

    /// Pushes a completion, failing with [`RdmaError::TableFull`] if full.
    pub fn push(&mut self, wc: WorkCompletion) -> Result<(), RdmaError> {
        if self.entries.len() >= self.cqe as usize {
            return Err(RdmaError::TableFull);
        }
        self.entries.push_back(wc);
        Ok(())
    }

    /// Pops up to `limit` completions in FIFO order.
    pub fn poll(&mut self, limit: usize) -> Vec<WorkCompletion> {
        let take = limit.min(self.entries.len());
        let mut out = Vec::with_capacity(take);
        for _ in 0..take {
            if let Some(wc) = self.entries.pop_front() {
                out.push(wc);
            }
        }
        out
    }

    /// Re-inserts completions at the front in their original order (used if a userspace
    /// response copy faults after polling).
    pub fn requeue_front(&mut self, wcs: &[WorkCompletion]) {
        for &wc in wcs.iter().rev() {
            if self.entries.len() < self.cqe as usize {
                self.entries.push_front(wc);
            }
        }
    }
}

/// One decoded receive work request posted via `POST_RECV` or `POST_SRQ_RECV`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecvWr {
    /// User-supplied work request ID echoed in receive completions.
    pub wr_id: u64,
    /// Validated scatter-gather list.
    pub sges: Vec<Sge>,
    /// Total receive buffer capacity across `sges`.
    pub total_len: u32,
}

/// Bounded shared receive queue (`SRQ`) state for the software loopback device.
#[derive(Debug)]
pub struct SrqState {
    /// Unique non-zero SRQ number.
    pub srqn: u32,
    /// Owning protection domain.
    pub pd: Handle<kind::Pd>,
    /// Maximum queued receive work requests.
    pub max_wr: u32,
    /// Maximum SGEs per receive work request.
    pub max_sge: u32,
    /// Low-watermark limit reported by `CREATE_SRQ`.
    pub srq_limit: u32,
    /// Queued receive work requests in FIFO order.
    pub recv_queue: VecDeque<RecvWr>,
    /// Asynchronous events reported (for `DESTROY_SRQ_RESP`).
    pub events_reported: u32,
}

impl SrqState {
    /// Creates an SRQ bounded by `1..=MAX_SRQ_WR` and `1..=MAX_SGE`.
    pub fn new(
        srqn: u32,
        pd: Handle<kind::Pd>,
        max_wr: u32,
        max_sge: u32,
        srq_limit: u32,
    ) -> Result<Self, RdmaError> {
        if max_wr == 0 || max_wr > MAX_SRQ_WR || max_sge == 0 || max_sge as usize > MAX_SGE {
            return Err(RdmaError::InvalidArgument);
        }
        Ok(Self {
            srqn,
            pd,
            max_wr,
            max_sge,
            srq_limit,
            recv_queue: VecDeque::new(),
            events_reported: 0,
        })
    }

    /// Enqueues a receive work request, failing with [`RdmaError::TableFull`] if full.
    pub fn push_recv(&mut self, wr: RecvWr) -> Result<(), RdmaError> {
        if self.recv_queue.len() >= self.max_wr as usize {
            return Err(RdmaError::TableFull);
        }
        self.recv_queue.push_back(wr);
        Ok(())
    }

    /// Pops the oldest receive work request.
    pub fn pop_recv(&mut self) -> Option<RecvWr> {
        self.recv_queue.pop_front()
    }
}

/// Software loopback queue pair state.
#[derive(Debug)]
pub struct QpState {
    /// Unique queue pair number (non-zero).
    pub qpn: u32,
    /// Owning protection domain.
    pub pd: Handle<kind::Pd>,
    /// Send completion queue.
    pub send_cq: Handle<kind::Cq>,
    /// Receive completion queue.
    pub recv_cq: Handle<kind::Cq>,
    /// Optional attached shared receive queue.
    pub srq: Option<Handle<kind::Srq>>,
    /// Transport type (`IB_QPT_RC`, `IB_QPT_UC`, or `IB_QPT_UD`).
    pub qp_type: u8,
    /// Current InfiniBand QP lifecycle state (`IB_QPS_*`).
    pub state: u8,
    /// Connected destination QPN (0 means self-loopback).
    pub dest_qpn: u32,
    /// Queue key for UD QPs.
    pub qkey: u32,
    /// Remote access permissions enabled on this QP.
    pub qp_access_flags: u32,
    /// Bound port number (1-based).
    pub port_num: u8,
    /// Actual max send work requests.
    pub max_send_wr: u32,
    /// Actual max receive work requests.
    pub max_recv_wr: u32,
    /// Actual max send SGEs per WR.
    pub max_send_sge: u32,
    /// Actual max receive SGEs per WR.
    pub max_recv_sge: u32,
    /// Actual max inline data bytes.
    pub max_inline_data: u32,
    /// If true, every send WR produces a completion regardless of `IB_SEND_SIGNALED`.
    pub sq_sig_all: bool,
    /// Next 24-bit send packet sequence number.
    pub sq_psn: u32,
    /// Expected next 24-bit receive packet sequence number.
    pub rq_psn: u32,
    /// Dedicated receive queue (unused when `srq` is `Some`).
    pub recv_queue: VecDeque<RecvWr>,
    /// Events reported (for `DESTROY_QP_RESP`).
    pub events_reported: u32,
}

impl QpState {
    /// Returns the current send PSN and advances `sq_psn` modulo `2^24`.
    pub fn take_psn(&mut self) -> u32 {
        let cur = self.sq_psn;
        self.sq_psn = next_psn(cur);
        cur
    }
}

/// One decoded send work request from an `IB_USER_VERBS_CMD_POST_SEND` write buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendWr {
    /// User-supplied work request ID echoed in completions.
    pub wr_id: u64,
    /// Work request opcode (`IB_WR_*`).
    pub opcode: u32,
    /// Send flags (`IB_SEND_*`).
    pub send_flags: u32,
    /// Immediate data (network byte order) or invalidated `rkey`.
    pub ex: u32,
    /// Remote address for `RDMA_WRITE` / `RDMA_READ`.
    pub remote_addr: u64,
    /// Remote memory key for `RDMA_WRITE` / `RDMA_READ`.
    pub remote_rkey: Key,
    /// Validated scatter-gather list.
    pub sges: Vec<Sge>,
    /// Total byte length across `sges` (overflow-checked and `<= MAX_LOOPBACK_MSG_LEN`).
    pub total_len: u32,
}

/// Validates the outer `ib_uverbs_post_send` framing lengths, guarding against
/// `wqe_size < sizeof(ib_uverbs_send_wr)` (`CVE-2026-45856`) and multiplicative wraparound
/// in `wr_count * wqe_size + sge_count * sizeof(ib_uverbs_sge)` (`CVE-2024-57890`).
pub const fn validate_post_send_layout(
    wr_count: u32,
    sge_count: u32,
    wqe_size: u32,
    payload_len: usize,
) -> Result<usize, RdmaError> {
    if wqe_size < SEND_WR_SIZE as u32 {
        return Err(RdmaError::InvalidArgument);
    }
    if wr_count > MAX_QP_WR {
        return Err(RdmaError::InvalidArgument);
    }
    let Some(max_sges) = wr_count.checked_mul(MAX_SGE as u32) else {
        return Err(RdmaError::OutOfBounds);
    };
    if sge_count > max_sges {
        return Err(RdmaError::InvalidArgument);
    }
    let Some(wr_bytes) = (wr_count as usize).checked_mul(wqe_size as usize) else {
        return Err(RdmaError::OutOfBounds);
    };
    let Some(sge_bytes) = (sge_count as usize).checked_mul(UVERBS_SGE_SIZE) else {
        return Err(RdmaError::OutOfBounds);
    };
    let Some(total) = wr_bytes.checked_add(sge_bytes) else {
        return Err(RdmaError::OutOfBounds);
    };
    if total != payload_len {
        return Err(RdmaError::InvalidArgument);
    }
    Ok(total)
}

/// Validates the outer `ib_uverbs_post_recv` / `ib_uverbs_post_srq_recv` framing
/// lengths, enforcing `wqe_size >= sizeof(ib_uverbs_recv_wr)` and overflow-free bounds.
pub const fn validate_post_recv_layout(
    wr_count: u32,
    sge_count: u32,
    wqe_size: u32,
    payload_len: usize,
) -> Result<usize, RdmaError> {
    if wqe_size < RECV_WR_SIZE as u32 {
        return Err(RdmaError::InvalidArgument);
    }
    if wr_count > MAX_QP_WR {
        return Err(RdmaError::InvalidArgument);
    }
    let Some(max_sges) = wr_count.checked_mul(MAX_SGE as u32) else {
        return Err(RdmaError::OutOfBounds);
    };
    if sge_count > max_sges {
        return Err(RdmaError::InvalidArgument);
    }
    let Some(wr_bytes) = (wr_count as usize).checked_mul(wqe_size as usize) else {
        return Err(RdmaError::OutOfBounds);
    };
    let Some(sge_bytes) = (sge_count as usize).checked_mul(UVERBS_SGE_SIZE) else {
        return Err(RdmaError::OutOfBounds);
    };
    let Some(total) = wr_bytes.checked_add(sge_bytes) else {
        return Err(RdmaError::OutOfBounds);
    };
    if total != payload_len {
        return Err(RdmaError::InvalidArgument);
    }
    Ok(total)
}

/// Decodes all interleaved `ib_uverbs_recv_wr` + `ib_uverbs_sge` records from a
/// kernel-owned snapshot using single-fetch [`CopyOnceSlice`].
pub fn decode_recv_wrs(
    payload: &[u8],
    wr_count: u32,
    sge_count: u32,
    wqe_size: u32,
) -> Result<Vec<RecvWr>, RdmaError> {
    validate_post_recv_layout(wr_count, sge_count, wqe_size, payload.len())?;
    let mut src = CopyOnceSlice::from_kernel_snapshot(payload);
    let mut out = Vec::with_capacity(wr_count as usize);
    let mut sges_left = sge_count;
    let extra_wr = (wqe_size as usize) - RECV_WR_SIZE;

    for _ in 0..wr_count {
        let wr_id = src.take_u64_le()?;
        let num_sge = src.take_u32_le()?;
        let _reserved_and_extra = src.take_bytes(4 + extra_wr)?;

        if num_sge as usize > MAX_SGE || num_sge > sges_left {
            return Err(RdmaError::InvalidArgument);
        }
        sges_left -= num_sge;

        let mut sges = Vec::with_capacity(num_sge as usize);
        let mut total: u64 = 0;
        for _ in 0..num_sge {
            let sge = Sge::take(&mut src)?;
            sge.end()?;
            total = total
                .checked_add(u64::from(sge.length))
                .ok_or(RdmaError::OutOfBounds)?;
            if total > u64::from(MAX_LOOPBACK_MSG_LEN) {
                return Err(RdmaError::OutOfBounds);
            }
            sges.push(sge);
        }

        out.push(RecvWr {
            wr_id,
            sges,
            total_len: total as u32,
        });
    }

    if sges_left != 0 {
        return Err(RdmaError::InvalidArgument);
    }
    Ok(out)
}

/// Computes how many `WorkCompletion` entries fit in a `POLL_CQ` user response buffer of
/// `out_bytes` bytes, capped at `ne` and [`MAX_POLL_WC`]. Never overflows.
pub const fn poll_cq_max_wc(ne: u32, out_bytes: usize) -> Result<usize, RdmaError> {
    if out_bytes < POLL_CQ_RESP_HDR_SIZE {
        return Err(RdmaError::OutOfBounds);
    }
    let avail = (out_bytes - POLL_CQ_RESP_HDR_SIZE) / WC_SIZE;
    let cap = if ne > MAX_POLL_WC {
        MAX_POLL_WC as usize
    } else {
        ne as usize
    };
    if avail < cap { Ok(avail) } else { Ok(cap) }
}

/// Decodes all interleaved `ib_uverbs_send_wr` + `ib_uverbs_sge` records from a
/// kernel-owned snapshot using single-fetch [`CopyOnceSlice`].
pub fn decode_send_wrs(
    payload: &[u8],
    wr_count: u32,
    sge_count: u32,
    wqe_size: u32,
) -> Result<Vec<SendWr>, RdmaError> {
    validate_post_send_layout(wr_count, sge_count, wqe_size, payload.len())?;
    let mut src = CopyOnceSlice::from_kernel_snapshot(payload);
    let mut out = Vec::with_capacity(wr_count as usize);
    let mut sges_left = sge_count;
    let extra_wr = (wqe_size as usize) - SEND_WR_SIZE;

    for _ in 0..wr_count {
        let wr_id = src.take_u64_le()?;
        let num_sge = src.take_u32_le()?;
        let opcode = src.take_u32_le()?;
        let send_flags = src.take_u32_le()?;
        let ex = src.take_u32_le()?;
        // Offset 24..56: union { rdma; atomic; ud }.
        let remote_addr = src.take_u64_le()?;
        let remote_rkey = Key(src.take_u32_le()?);
        let _tail = src.take_bytes(20 + extra_wr)?;

        if num_sge as usize > MAX_SGE || num_sge > sges_left {
            return Err(RdmaError::InvalidArgument);
        }
        sges_left -= num_sge;

        let mut sges = Vec::with_capacity(num_sge as usize);
        let mut total: u64 = 0;
        for _ in 0..num_sge {
            let sge = Sge::take(&mut src)?;
            sge.end()?;
            total = total
                .checked_add(u64::from(sge.length))
                .ok_or(RdmaError::OutOfBounds)?;
            if total > u64::from(MAX_LOOPBACK_MSG_LEN) {
                return Err(RdmaError::OutOfBounds);
            }
            sges.push(sge);
        }

        out.push(SendWr {
            wr_id,
            opcode,
            send_flags,
            ex,
            remote_addr,
            remote_rkey,
            sges,
            total_len: total as u32,
        });
    }

    if sges_left != 0 {
        return Err(RdmaError::InvalidArgument);
    }
    Ok(out)
}

/// Direction of a validated software loopback DMA copy for one work request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoopbackCopyOp {
    /// Local send only (no receive WR matched).
    SendOnly {
        /// Local SGEs validated for read.
        local: Vec<Sge>,
    },
    /// Copy from sender `local` SGEs into matched receiver `recv` SGEs.
    SendRecv {
        /// Sender SGEs validated for read.
        local: Vec<Sge>,
        /// Matched receiver SGEs validated for local write.
        recv: Vec<Sge>,
    },
    /// Copy from `local` SGEs into `remote_addr`.
    RdmaWrite {
        /// Local SGEs validated for read.
        local: Vec<Sge>,
        /// Destination remote virtual address.
        remote_addr: u64,
        /// Destination remote key.
        remote_rkey: Key,
    },
    /// Copy from `remote_addr` into `local` SGEs.
    RdmaRead {
        /// Local SGEs validated for write (`LOCAL_WRITE`).
        local: Vec<Sge>,
        /// Source remote virtual address.
        remote_addr: u64,
        /// Source remote key.
        remote_rkey: Key,
    },
}

/// Validated work request ready for the kernel loopback copy step, holding live
/// [`DmaTicket`]s for every source and destination MR so deregistration cannot release
/// backing pages while an async copy is in flight.
#[derive(Debug)]
pub struct PreparedWr {
    /// Original user work request ID.
    pub wr_id: u64,
    /// Completion opcode (`IB_WC_*`).
    pub wc_opcode: u32,
    /// Copy direction and validated addresses.
    pub copy_op: LoopbackCopyOp,
    /// Total message length in bytes.
    pub total_len: u32,
    /// Whether to emit a send completion on `send_cq`.
    pub signaled: bool,
    /// Target receive CQ handle for `recv_wc` (peer QP's `recv_cq` or local `recv_cq`).
    pub recv_cq: Option<Handle<kind::Cq>>,
    /// Optional receive completion (for `SEND`/`SEND_WITH_IMM`/`RDMA_WRITE_WITH_IMM`).
    pub recv_wc: Option<WorkCompletion>,
    /// Queue pair number.
    pub qpn: u32,
    /// RoCEv2 framing metadata (`BTH` + optional `RETH` + header `ICRC`).
    pub frame: RoceFrame,
    /// DMA admission tickets held until the loopback copy completes or is dropped.
    pub tickets: Vec<DmaTicket>,
}

/// A validated `POST_SEND` batch ready for loopback execution.
#[derive(Debug)]
pub struct PreparedSend {
    /// User response address for `struct ib_uverbs_post_send_resp`.
    pub response: u64,
    /// Response buffer size.
    pub core_out: usize,
    /// Owning QP handle.
    pub qp_handle: Handle<kind::Qp>,
    /// Send completion queue handle.
    pub send_cq: Handle<kind::Cq>,
    /// Receive completion queue handle.
    pub recv_cq: Handle<kind::Cq>,
    /// Validated work requests in submission order.
    pub wrs: Vec<PreparedWr>,
    /// Receive WRs popped from peer QP/SRQ queues, saved so an async copy fault
    /// can restore them cleanly via `UverbsFile::abort_post_send`.
    pub popped_recvs: Vec<(u32, Option<u32>, RecvWr)>,
}

/// Required remote access bit for an RDMA opcode, or `None` for non-RDMA send opcodes.
pub const fn required_remote_access(opcode: u32) -> Option<Access> {
    match opcode {
        IB_WR_RDMA_WRITE | IB_WR_RDMA_WRITE_WITH_IMM => Some(Access::REMOTE_WRITE),
        IB_WR_RDMA_READ => Some(Access::REMOTE_READ),
        _ => None,
    }
}
