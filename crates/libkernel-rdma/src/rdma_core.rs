//! Pure-safe `#![no_std]` `rdma-core` drop-in ABI support (`DAB-210`, `DAB-393`,
//! `DAB-197`, `DAB-187`) plus Linux `v7.4` Reorder Completion Queue (`RCQ`) capability
//! modeling (`include/uapi/rdma/ionic-abi.h`, commit `9951bf4c44c6`).
//!
//! Covers:
//! - Linux `v7.4` `RCQ` capability flags and bounded out-of-order completion tracker.
//! - `RDMA_VERBS_IOCTL` (`0xC018_1B01`) header and attribute decoder/validator.
//! - `NETLINK_RDMA` (`20`) / `RDMA_NL_NLDEV` message header & device/port reply encoders.
//! - `/dev/infiniband/rdma_cm` (`ucma`) command layouts and connection state machine.
//! - `/sys/class/infiniband/*` and `/sys/class/infiniband_verbs/*` text formatters.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::mem::{offset_of, size_of};
use libkernel_security::toctou::CopyOnceSlice;

use crate::uapi::UverbsError;

// ---------------------------------------------------------------------------
// Linux v7.4 RDMA RCQ (Reorder Completion Queue) capability model
// ---------------------------------------------------------------------------

/// `IONIC_CTX_CMASK_IONIC_FLAGS` from Linux `v7.4` `include/uapi/rdma/ionic-abi.h`.
pub const IONIC_CTX_CMASK_IONIC_FLAGS: u16 = 1 << 0;

/// Maximum reorder window depth tracked by [`ReorderCqTracker`].
pub const MAX_RCQ_WINDOW: u32 = 256;

/// Hardware/software capability descriptor for a Reorder Completion Queue (`RCQ`),
/// matching Linux `v7.4` `struct ionic_ctx_resp` (`rcq_sign_bit`, `comp_mask`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RcqCapabilities {
    /// Whether out-of-order completions with a sign bit are supported.
    pub supported: bool,
    /// Valid completion sign-bit index (`0..=63`) when `supported` is true.
    pub sign_bit: u8,
    /// Capability compatibility mask (`IONIC_CTX_CMASK_*`).
    pub comp_mask: u16,
    /// Maximum supported reorder window (`<= MAX_RCQ_WINDOW`).
    pub max_reorder_window: u32,
}

/// Validates requested per-QP `RCQ` flags against device [`RcqCapabilities`].
pub const fn validate_rcq_qp_flags(
    caps: RcqCapabilities,
    qp_flags: u32,
) -> Result<(), UverbsError> {
    if qp_flags == 0 {
        return Ok(());
    }
    if !caps.supported {
        return Err(UverbsError::OpNotSupp);
    }
    if (caps.comp_mask & IONIC_CTX_CMASK_IONIC_FLAGS) == 0 {
        return Err(UverbsError::OpNotSupp);
    }
    if caps.sign_bit >= 64
        || caps.max_reorder_window == 0
        || caps.max_reorder_window > MAX_RCQ_WINDOW
    {
        return Err(UverbsError::Inval);
    }
    // Only bit 0 (RCQ enable) is defined in this capability model.
    if (qp_flags & !1u32) != 0 {
        return Err(UverbsError::Inval);
    }
    Ok(())
}

/// Pure-safe bounded reorder window for out-of-order completion sequence numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReorderCqTracker {
    next_seq: u32,
    window: u32,
    pending: Vec<(u32, u64)>,
}

impl ReorderCqTracker {
    /// Creates a new reorder tracker with `window` in `1..=MAX_RCQ_WINDOW`.
    pub const fn new(window: u32) -> Result<Self, UverbsError> {
        if window == 0 || window > MAX_RCQ_WINDOW {
            return Err(UverbsError::Inval);
        }
        Ok(Self {
            next_seq: 0,
            window,
            pending: Vec::new(),
        })
    }

    /// Next in-order sequence number expected to drain.
    pub const fn next_seq(&self) -> u32 {
        self.next_seq
    }

    /// Number of buffered out-of-order completions waiting for a gap to close.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Records completion `(seq, wr_id)` and returns all completions that became
    /// ready in strict sequence order.
    pub fn push(&mut self, seq: u32, wr_id: u64) -> Result<Vec<(u32, u64)>, UverbsError> {
        let delta = seq.wrapping_sub(self.next_seq);
        if delta >= self.window {
            return Err(UverbsError::Inval);
        }
        if self.pending.iter().any(|&(s, _)| s == seq) {
            return Err(UverbsError::Inval);
        }
        if self.pending.len() >= self.window as usize {
            return Err(UverbsError::NoMem);
        }
        self.pending.push((seq, wr_id));
        let mut ready = Vec::new();
        while let Some(pos) = self.pending.iter().position(|&(s, _)| s == self.next_seq) {
            let item = self.pending.swap_remove(pos);
            ready.push(item);
            self.next_seq = self.next_seq.wrapping_add(1);
        }
        Ok(ready)
    }
}

// ---------------------------------------------------------------------------
// RDMA_VERBS_IOCTL ABI (include/uapi/rdma/rdma_user_ioctl_cmds.h, v7.4)
// ---------------------------------------------------------------------------

/// `RDMA_IOCTL_MAGIC` (`0x1b`).
pub const RDMA_IOCTL_MAGIC: u8 = 0x1b;
/// `RDMA_VERBS_IOCTL` = `_IOWR(0x1b, 1, struct ib_uverbs_ioctl_hdr)`.
pub const RDMA_VERBS_IOCTL: usize = 0xc018_1b01;

/// `UVERBS_ATTR_F_MANDATORY`.
pub const UVERBS_ATTR_F_MANDATORY: u16 = 1 << 0;
/// `UVERBS_ATTR_F_VALID_OUTPUT`.
pub const UVERBS_ATTR_F_VALID_OUTPUT: u16 = 1 << 1;

/// `sizeof(struct ib_uverbs_ioctl_hdr)`.
pub const IOCTL_HDR_SIZE: usize = 24;
/// `sizeof(struct ib_uverbs_attr)`.
pub const IOCTL_ATTR_SIZE: usize = 16;
/// Maximum attributes accepted in one `RDMA_VERBS_IOCTL` call.
pub const MAX_IOCTL_ATTRS: usize = 64;

/// `UVERBS_OBJECT_DEVICE`.
pub const UVERBS_OBJECT_DEVICE: u16 = 0;
/// `UVERBS_OBJECT_PD`.
pub const UVERBS_OBJECT_PD: u16 = 1;
/// `UVERBS_OBJECT_CQ`.
pub const UVERBS_OBJECT_CQ: u16 = 3;
/// `UVERBS_OBJECT_QP`.
pub const UVERBS_OBJECT_QP: u16 = 4;
/// `UVERBS_OBJECT_SRQ`.
pub const UVERBS_OBJECT_SRQ: u16 = 5;
/// `UVERBS_OBJECT_MR`.
pub const UVERBS_OBJECT_MR: u16 = 7;

/// `UVERBS_METHOD_INVOKE_WRITE`.
pub const UVERBS_METHOD_INVOKE_WRITE: u16 = 0;
/// `UVERBS_METHOD_QUERY_PORT`.
pub const UVERBS_METHOD_QUERY_PORT: u16 = 2;
/// `UVERBS_METHOD_GET_CONTEXT`.
pub const UVERBS_METHOD_GET_CONTEXT: u16 = 3;
/// `UVERBS_METHOD_QUERY_CONTEXT`.
pub const UVERBS_METHOD_QUERY_CONTEXT: u16 = 4;
/// `UVERBS_METHOD_QUERY_COMP_CNTR_CAPS` (Linux `v7.4`).
pub const UVERBS_METHOD_QUERY_COMP_CNTR_CAPS: u16 = 8;

/// `UVERBS_ATTR_GET_CONTEXT_NUM_COMP_VECTORS` / `UVERBS_ATTR_QUERY_CONTEXT_NUM_COMP_VECTORS`.
pub const UVERBS_ATTR_NUM_COMP_VECTORS: u16 = 0;
/// `UVERBS_ATTR_GET_CONTEXT_CORE_SUPPORT` / `UVERBS_ATTR_QUERY_CONTEXT_CORE_SUPPORT`.
pub const UVERBS_ATTR_CORE_SUPPORT: u16 = 1;
/// `UVERBS_ATTR_QUERY_PORT_PORT_NUM`.
pub const UVERBS_ATTR_QUERY_PORT_PORT_NUM: u16 = 0;
/// `UVERBS_ATTR_QUERY_PORT_RESP`.
pub const UVERBS_ATTR_QUERY_PORT_RESP: u16 = 1;
/// `UVERBS_ATTR_QUERY_COMP_CNTR_CAPS_MAX_COUNTERS`.
pub const UVERBS_ATTR_COMP_CNTR_MAX_COUNTERS: u16 = 0;
/// `UVERBS_ATTR_QUERY_COMP_CNTR_CAPS_MAX_VALUE`.
pub const UVERBS_ATTR_COMP_CNTR_MAX_VALUE: u16 = 1;
/// `UVERBS_ATTR_QUERY_COMP_CNTR_CAPS_SUPPORTED_QP_ATTACH_OPS`.
pub const UVERBS_ATTR_COMP_CNTR_QP_ATTACH_OPS: u16 = 2;

/// `struct ib_uverbs_attr` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoctlAttr {
    /// Attribute identifier.
    pub attr_id: u16,
    /// Payload length in bytes for pointer/array attributes.
    pub len: u16,
    /// `UVERBS_ATTR_F_*` flags.
    pub flags: u16,
    /// Enum selector or reserved bytes.
    pub attr_data: u16,
    /// Inline value, handle, FD, or user pointer.
    pub data: u64,
}

/// `struct ib_uverbs_ioctl_hdr` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoctlHdr {
    /// Total length in bytes including header and `attrs[]`.
    pub length: u16,
    /// Target `UVERBS_OBJECT_*`.
    pub object_id: u16,
    /// Target `UVERBS_METHOD_*`.
    pub method_id: u16,
    /// Number of [`IoctlAttr`] elements following this header.
    pub num_attrs: u16,
    /// Reserved, must be zero.
    pub reserved1: u64,
    /// Driver identifier (`0` for core).
    pub driver_id: u32,
    /// Reserved, must be zero.
    pub reserved2: u32,
}

const _: () = {
    assert!(size_of::<IoctlAttr>() == IOCTL_ATTR_SIZE);
    assert!(offset_of!(IoctlAttr, len) == 2);
    assert!(offset_of!(IoctlAttr, flags) == 4);
    assert!(offset_of!(IoctlAttr, attr_data) == 6);
    assert!(offset_of!(IoctlAttr, data) == 8);
    assert!(size_of::<IoctlHdr>() == IOCTL_HDR_SIZE);
    assert!(offset_of!(IoctlHdr, object_id) == 2);
    assert!(offset_of!(IoctlHdr, method_id) == 4);
    assert!(offset_of!(IoctlHdr, num_attrs) == 6);
    assert!(offset_of!(IoctlHdr, reserved1) == 8);
    assert!(offset_of!(IoctlHdr, driver_id) == 16);
    assert!(offset_of!(IoctlHdr, reserved2) == 20);
};

impl IoctlAttr {
    /// Encodes this attribute into 16 little-endian wire bytes.
    pub fn encode(self) -> [u8; IOCTL_ATTR_SIZE] {
        let mut out = [0u8; IOCTL_ATTR_SIZE];
        out[0..2].copy_from_slice(&self.attr_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.len.to_le_bytes());
        out[4..6].copy_from_slice(&self.flags.to_le_bytes());
        out[6..8].copy_from_slice(&self.attr_data.to_le_bytes());
        out[8..16].copy_from_slice(&self.data.to_le_bytes());
        out
    }
}

/// Validates and decodes an [`IoctlHdr`] from `buf`.
pub fn decode_ioctl_hdr(buf: &[u8]) -> Result<IoctlHdr, UverbsError> {
    if buf.len() < IOCTL_HDR_SIZE {
        return Err(UverbsError::Inval);
    }
    let mut src = CopyOnceSlice::from_kernel_snapshot(buf);
    let b = src.take_bytes(IOCTL_HDR_SIZE)?;
    let length = u16::from_le_bytes([b[0], b[1]]);
    let object_id = u16::from_le_bytes([b[2], b[3]]);
    let method_id = u16::from_le_bytes([b[4], b[5]]);
    let num_attrs = u16::from_le_bytes([b[6], b[7]]);
    let reserved1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let driver_id = u32::from_le_bytes([b[16], b[17], b[18], b[19]]);
    let reserved2 = u32::from_le_bytes([b[20], b[21], b[22], b[23]]);
    if reserved1 != 0 || reserved2 != 0 {
        return Err(UverbsError::Inval);
    }
    if usize::from(num_attrs) > MAX_IOCTL_ATTRS {
        return Err(UverbsError::Inval);
    }
    let Some(min_len) = usize::from(num_attrs)
        .checked_mul(IOCTL_ATTR_SIZE)
        .and_then(|n| n.checked_add(IOCTL_HDR_SIZE))
    else {
        return Err(UverbsError::Inval);
    };
    if usize::from(length) < min_len {
        return Err(UverbsError::Inval);
    }
    Ok(IoctlHdr {
        length,
        object_id,
        method_id,
        num_attrs,
        reserved1,
        driver_id,
        reserved2,
    })
}

/// Decodes `hdr.num_attrs` [`IoctlAttr`] records from the bytes following `IoctlHdr`.
pub fn decode_ioctl_attrs(buf: &[u8], hdr: IoctlHdr) -> Result<Vec<IoctlAttr>, UverbsError> {
    let need = usize::from(hdr.num_attrs)
        .checked_mul(IOCTL_ATTR_SIZE)
        .and_then(|n| n.checked_add(IOCTL_HDR_SIZE))
        .ok_or(UverbsError::Inval)?;
    if buf.len() < need {
        return Err(UverbsError::Inval);
    }
    let mut out = Vec::with_capacity(usize::from(hdr.num_attrs));
    let mut src = CopyOnceSlice::from_kernel_snapshot(&buf[IOCTL_HDR_SIZE..need]);
    for _ in 0..hdr.num_attrs {
        let b = src.take_bytes(IOCTL_ATTR_SIZE)?;
        out.push(IoctlAttr {
            attr_id: u16::from_le_bytes([b[0], b[1]]),
            len: u16::from_le_bytes([b[2], b[3]]),
            flags: u16::from_le_bytes([b[4], b[5]]),
            attr_data: u16::from_le_bytes([b[6], b[7]]),
            data: u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// NETLINK_RDMA (20) / RDMA_NL_NLDEV codec (include/uapi/rdma/rdma_netlink.h)
// ---------------------------------------------------------------------------

/// `NETLINK_RDMA` (`include/uapi/linux/netlink.h`).
pub const NETLINK_RDMA: i32 = 20;
/// `RDMA_NL_NLDEV` client ID.
pub const RDMA_NL_NLDEV: u16 = 5;
/// `RDMA_NLDEV_CMD_GET` (dump RDMA devices).
pub const RDMA_NLDEV_CMD_GET: u16 = 1;
/// `RDMA_NLDEV_CMD_PORT_GET` (dump RDMA device ports).
pub const RDMA_NLDEV_CMD_PORT_GET: u16 = 3;

/// `RDMA_NODE_IB_CA`.
pub const RDMA_NODE_IB_CA: u8 = 1;

/// `RDMA_NLDEV_ATTR_*` identifiers.
pub const RDMA_NLDEV_ATTR_DEV_INDEX: u16 = 1;
/// `RDMA_NLDEV_ATTR_DEV_NAME` (NUL-terminated string).
pub const RDMA_NLDEV_ATTR_DEV_NAME: u16 = 2;
/// `RDMA_NLDEV_ATTR_PORT_INDEX` (`u32`).
pub const RDMA_NLDEV_ATTR_PORT_INDEX: u16 = 3;
/// `RDMA_NLDEV_ATTR_FW_VERSION` (NUL-terminated string).
pub const RDMA_NLDEV_ATTR_FW_VERSION: u16 = 5;
/// `RDMA_NLDEV_ATTR_NODE_GUID` (`u64`).
pub const RDMA_NLDEV_ATTR_NODE_GUID: u16 = 6;
/// `RDMA_NLDEV_ATTR_SYS_IMAGE_GUID` (`u64`).
pub const RDMA_NLDEV_ATTR_SYS_IMAGE_GUID: u16 = 7;
/// `RDMA_NLDEV_ATTR_PORT_STATE` (`u8`).
pub const RDMA_NLDEV_ATTR_PORT_STATE: u16 = 12;
/// `RDMA_NLDEV_ATTR_PORT_PHYS_STATE` (`u8`).
pub const RDMA_NLDEV_ATTR_PORT_PHYS_STATE: u16 = 13;
/// `RDMA_NLDEV_ATTR_DEV_NODE_TYPE` (`u8`).
pub const RDMA_NLDEV_ATTR_DEV_NODE_TYPE: u16 = 14;

/// `NLMSG_ERROR`.
pub const NLMSG_ERROR: u16 = 2;
/// `NLMSG_DONE`.
pub const NLMSG_DONE: u16 = 3;
/// `NLM_F_MULTI`.
pub const NLM_F_MULTI: u16 = 2;

/// Combines `(client, op)` into a netlink `nlmsg_type`.
pub const fn rdma_nl_type(client: u16, op: u16) -> u16 {
    (client << 10) | (op & 0x03ff)
}

/// Extracts `client` from a netlink `nlmsg_type`.
pub const fn rdma_nl_client(nlmsg_type: u16) -> u16 {
    (nlmsg_type >> 10) & 0x3f
}

/// Extracts `op` from a netlink `nlmsg_type`.
pub const fn rdma_nl_op(nlmsg_type: u16) -> u16 {
    nlmsg_type & 0x03ff
}

/// Decodes a 16-byte Linux `struct nlmsghdr`: `(len, msg_type, flags, seq, pid)`.
pub fn parse_nlmsg_header(buf: &[u8]) -> Result<(u32, u16, u16, u32, u32), UverbsError> {
    if buf.len() < 16 {
        return Err(UverbsError::Inval);
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let msg_type = u16::from_le_bytes([buf[4], buf[5]]);
    let flags = u16::from_le_bytes([buf[6], buf[7]]);
    let seq = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let pid = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if (len as usize) < 16 || (len as usize) > buf.len() {
        return Err(UverbsError::Inval);
    }
    Ok((len, msg_type, flags, seq, pid))
}

fn push_nl_attr(out: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let nla_len = (4 + payload.len()) as u16;
    out.extend_from_slice(&nla_len.to_le_bytes());
    out.extend_from_slice(&attr_type.to_le_bytes());
    out.extend_from_slice(payload);
    let pad = (4 - (payload.len() & 3)) & 3;
    out.resize(out.len() + pad, 0);
}

fn finish_nlmsg(msg_type: u16, flags: u16, seq: u32, pid: u32, attrs: &[u8]) -> Vec<u8> {
    let total = (16 + attrs.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&pid.to_le_bytes());
    out.extend_from_slice(attrs);
    out
}

/// Device metadata emitted in `RDMA_NLDEV_CMD_GET`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NldevInfo<'a> {
    /// Device index (`1`-based).
    pub dev_index: u32,
    /// Device name (e.g. `"moss0"`).
    pub dev_name: &'a str,
    /// Firmware version string.
    pub fw_ver: &'a str,
    /// Number of physical ports.
    pub port_count: u32,
    /// Node GUID (host byte order).
    pub node_guid: u64,
    /// System image GUID (host byte order).
    pub sys_image_guid: u64,
    /// `RDMA_NODE_*` type (`RDMA_NODE_IB_CA`).
    pub node_type: u8,
}

/// Encodes one `RDMA_NLDEV_CMD_GET` netlink reply message.
pub fn encode_nldev_get_reply(seq: u32, pid: u32, info: NldevInfo<'_>) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_nl_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_DEV_INDEX,
        &info.dev_index.to_le_bytes(),
    );
    let mut name_nul = Vec::from(info.dev_name.as_bytes());
    name_nul.push(0);
    push_nl_attr(&mut attrs, RDMA_NLDEV_ATTR_DEV_NAME, &name_nul);
    let mut fw_nul = Vec::from(info.fw_ver.as_bytes());
    fw_nul.push(0);
    push_nl_attr(&mut attrs, RDMA_NLDEV_ATTR_FW_VERSION, &fw_nul);
    push_nl_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_PORT_INDEX,
        &info.port_count.to_le_bytes(),
    );
    push_nl_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_NODE_GUID,
        &info.node_guid.to_le_bytes(),
    );
    push_nl_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_SYS_IMAGE_GUID,
        &info.sys_image_guid.to_le_bytes(),
    );
    push_nl_attr(&mut attrs, RDMA_NLDEV_ATTR_DEV_NODE_TYPE, &[info.node_type]);
    finish_nlmsg(
        rdma_nl_type(RDMA_NL_NLDEV, RDMA_NLDEV_CMD_GET),
        NLM_F_MULTI,
        seq,
        pid,
        &attrs,
    )
}

/// Encodes one `RDMA_NLDEV_CMD_PORT_GET` netlink reply message.
pub fn encode_nldev_port_get_reply(
    seq: u32,
    pid: u32,
    dev_index: u32,
    port_num: u32,
    state: u8,
    phys_state: u8,
) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_nl_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_DEV_INDEX,
        &dev_index.to_le_bytes(),
    );
    push_nl_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_PORT_INDEX,
        &port_num.to_le_bytes(),
    );
    push_nl_attr(&mut attrs, RDMA_NLDEV_ATTR_PORT_STATE, &[state]);
    push_nl_attr(&mut attrs, RDMA_NLDEV_ATTR_PORT_PHYS_STATE, &[phys_state]);
    finish_nlmsg(
        rdma_nl_type(RDMA_NL_NLDEV, RDMA_NLDEV_CMD_PORT_GET),
        NLM_F_MULTI,
        seq,
        pid,
        &attrs,
    )
}

/// Encodes an `NLMSG_DONE` trailer for a multipart netlink dump.
pub fn encode_nlmsg_done(seq: u32, pid: u32) -> Vec<u8> {
    finish_nlmsg(NLMSG_DONE, NLM_F_MULTI, seq, pid, &0i32.to_le_bytes())
}

/// Encodes an `NLMSG_ERROR` reply carrying `err` (negative errno).
pub fn encode_nlmsg_error(seq: u32, pid: u32, err: i32, req_hdr: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + req_hdr.len().min(16));
    payload.extend_from_slice(&err.to_le_bytes());
    payload.extend_from_slice(&req_hdr[..req_hdr.len().min(16)]);
    finish_nlmsg(NLMSG_ERROR, 0, seq, pid, &payload)
}

// ---------------------------------------------------------------------------
// /dev/infiniband/rdma_cm (ucma) ABI & state machine (rdma_user_cm.h)
// ---------------------------------------------------------------------------

/// `RDMA_USER_CM_ABI_VERSION`.
pub const RDMA_USER_CM_ABI_VERSION: u32 = 4;
/// Maximum live CM IDs per open `/dev/infiniband/rdma_cm` descriptor.
pub const MAX_UCMA_IDS: usize = 64;

/// `RDMA_PS_IPOIB`.
pub const RDMA_PS_IPOIB: u16 = 0x0002;
/// `RDMA_PS_IB`.
pub const RDMA_PS_IB: u16 = 0x013f;
/// `RDMA_PS_TCP`.
pub const RDMA_PS_TCP: u16 = 0x0106;
/// `RDMA_PS_UDP`.
pub const RDMA_PS_UDP: u16 = 0x0111;

/// `RDMA_USER_CM_CMD_CREATE_ID`.
pub const RDMA_USER_CM_CMD_CREATE_ID: u32 = 0;
/// `RDMA_USER_CM_CMD_DESTROY_ID`.
pub const RDMA_USER_CM_CMD_DESTROY_ID: u32 = 1;
/// `RDMA_USER_CM_CMD_BIND_IP`.
pub const RDMA_USER_CM_CMD_BIND_IP: u32 = 2;
/// `RDMA_USER_CM_CMD_RESOLVE_IP`.
pub const RDMA_USER_CM_CMD_RESOLVE_IP: u32 = 3;
/// `RDMA_USER_CM_CMD_RESOLVE_ROUTE`.
pub const RDMA_USER_CM_CMD_RESOLVE_ROUTE: u32 = 4;
/// `RDMA_USER_CM_CMD_CONNECT`.
pub const RDMA_USER_CM_CMD_CONNECT: u32 = 6;
/// `RDMA_USER_CM_CMD_LISTEN`.
pub const RDMA_USER_CM_CMD_LISTEN: u32 = 7;
/// `RDMA_USER_CM_CMD_DISCONNECT`.
pub const RDMA_USER_CM_CMD_DISCONNECT: u32 = 10;
/// `RDMA_USER_CM_CMD_GET_EVENT`.
pub const RDMA_USER_CM_CMD_GET_EVENT: u32 = 12;

/// `enum rdma_cm_event_type` values.
pub const RDMA_CM_EVENT_ADDR_RESOLVED: u32 = 0;
/// `RDMA_CM_EVENT_ROUTE_RESOLVED`.
pub const RDMA_CM_EVENT_ROUTE_RESOLVED: u32 = 2;
/// `RDMA_CM_EVENT_ESTABLISHED`.
pub const RDMA_CM_EVENT_ESTABLISHED: u32 = 9;
/// `RDMA_CM_EVENT_DISCONNECTED`.
pub const RDMA_CM_EVENT_DISCONNECTED: u32 = 10;

/// `struct rdma_ucm_cmd_hdr` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UcmCmdHdr {
    /// `RDMA_USER_CM_CMD_*`.
    pub cmd: u32,
    /// Payload length in bytes.
    pub in_len: u16,
    /// Output buffer length in bytes.
    pub out_len: u16,
}

/// `struct rdma_ucm_create_id` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UcmCreateIdReq {
    /// Caller opaque identifier echoed in events.
    pub uid: u64,
    /// User response pointer (`struct rdma_ucm_create_id_resp`).
    pub response: u64,
    /// Port space (`RDMA_PS_*`).
    pub ps: u16,
    /// Queue pair type (`IB_QPT_*`).
    pub qp_type: u8,
    /// Reserved, must be zero.
    pub reserved: [u8; 5],
}

/// `struct rdma_ucm_create_id_resp` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UcmCreateIdResp {
    /// Newly allocated CM ID handle.
    pub id: u32,
}

/// `struct rdma_ucm_destroy_id` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UcmDestroyIdReq {
    /// User response pointer (`struct rdma_ucm_destroy_id_resp`).
    pub response: u64,
    /// CM ID handle to destroy.
    pub id: u32,
    /// Reserved, must be zero.
    pub reserved: u32,
}

const _: () = {
    assert!(size_of::<UcmCmdHdr>() == 8);
    assert!(size_of::<UcmCreateIdReq>() == 24);
    assert!(offset_of!(UcmCreateIdReq, ps) == 16);
    assert!(offset_of!(UcmCreateIdReq, qp_type) == 18);
    assert!(size_of::<UcmCreateIdResp>() == 4);
    assert!(size_of::<UcmDestroyIdReq>() == 16);
};

/// Connection state of one `rdma_cm` identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UcmaState {
    /// Newly created.
    Idle,
    /// Bound to a local address.
    Bound,
    /// Remote address resolved.
    AddrResolved,
    /// Path route resolved.
    RouteResolved,
    /// Listening for incoming connections.
    Listening,
    /// Outgoing connection established.
    Connected,
    /// Disconnected.
    Disconnected,
}

/// Returns whether `ps` is a recognized `enum rdma_ucm_port_space` value.
pub const fn is_valid_ucma_port_space(ps: u16) -> bool {
    matches!(ps, RDMA_PS_IPOIB | RDMA_PS_IB | RDMA_PS_TCP | RDMA_PS_UDP)
}

/// Checks whether a `ucma` state transition for `cmd` is allowed.
pub const fn ucma_transition(cur: UcmaState, cmd: u32) -> Result<UcmaState, UverbsError> {
    match (cur, cmd) {
        (UcmaState::Idle, RDMA_USER_CM_CMD_BIND_IP) => Ok(UcmaState::Bound),
        (UcmaState::Idle | UcmaState::Bound, RDMA_USER_CM_CMD_RESOLVE_IP) => {
            Ok(UcmaState::AddrResolved)
        }
        (UcmaState::AddrResolved, RDMA_USER_CM_CMD_RESOLVE_ROUTE) => Ok(UcmaState::RouteResolved),
        (UcmaState::Bound, RDMA_USER_CM_CMD_LISTEN) => Ok(UcmaState::Listening),
        (UcmaState::RouteResolved, RDMA_USER_CM_CMD_CONNECT) => Ok(UcmaState::Connected),
        (UcmaState::Connected, RDMA_USER_CM_CMD_DISCONNECT) => Ok(UcmaState::Disconnected),
        _ => Err(UverbsError::Inval),
    }
}

/// One queued `rdma_cm` event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UcmaEvent {
    /// Caller `uid` supplied to `CREATE_ID`.
    pub uid: u64,
    /// CM ID handle.
    pub id: u32,
    /// `RDMA_CM_EVENT_*`.
    pub event: u32,
    /// Status code (`0` on success).
    pub status: i32,
}

/// Entry tracked per live `rdma_cm` ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UcmaIdEntry {
    /// Handle.
    pub id: u32,
    /// Caller opaque token.
    pub uid: u64,
    /// Port space.
    pub ps: u16,
    /// QP type.
    pub qp_type: u8,
    /// Current CM lifecycle state.
    pub state: UcmaState,
    /// Events queued/reported for this ID.
    pub events_reported: u32,
}

/// Pure-safe per-open state for `/dev/infiniband/rdma_cm`.
#[derive(Debug)]
pub struct UcmaFile {
    next_id: u32,
    ids: Vec<UcmaIdEntry>,
    events: VecDeque<UcmaEvent>,
}

impl Default for UcmaFile {
    fn default() -> Self {
        Self::new()
    }
}

impl UcmaFile {
    /// Creates an empty `rdma_cm` file handle.
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            ids: Vec::new(),
            events: VecDeque::new(),
        }
    }

    /// Number of live CM IDs.
    pub fn id_count(&self) -> usize {
        self.ids.len()
    }

    /// Allocates a new CM ID in `Idle` state.
    pub fn create_id(&mut self, req: &UcmCreateIdReq) -> Result<u32, UverbsError> {
        if !is_valid_ucma_port_space(req.ps) || req.reserved != [0; 5] {
            return Err(UverbsError::Inval);
        }
        if self.ids.len() >= MAX_UCMA_IDS {
            return Err(UverbsError::NoMem);
        }
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(UverbsError::NoMem)?;
        self.ids.push(UcmaIdEntry {
            id,
            uid: req.uid,
            ps: req.ps,
            qp_type: req.qp_type,
            state: UcmaState::Idle,
            events_reported: 0,
        });
        Ok(id)
    }

    /// Destroys a live CM ID and returns its reported event count.
    pub fn destroy_id(&mut self, id: u32) -> Result<u32, UverbsError> {
        let Some(pos) = self.ids.iter().position(|e| e.id == id) else {
            return Err(UverbsError::NoEnt);
        };
        let entry = self.ids.remove(pos);
        self.events.retain(|ev| ev.id != id);
        Ok(entry.events_reported)
    }

    /// Advances `id` along `cmd` and queues the matching synthetic CM event.
    pub fn step(&mut self, id: u32, cmd: u32) -> Result<UcmaState, UverbsError> {
        let entry = self
            .ids
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(UverbsError::NoEnt)?;
        let next = ucma_transition(entry.state, cmd)?;
        entry.state = next;
        let event = match cmd {
            RDMA_USER_CM_CMD_RESOLVE_IP => Some(RDMA_CM_EVENT_ADDR_RESOLVED),
            RDMA_USER_CM_CMD_RESOLVE_ROUTE => Some(RDMA_CM_EVENT_ROUTE_RESOLVED),
            RDMA_USER_CM_CMD_CONNECT => Some(RDMA_CM_EVENT_ESTABLISHED),
            RDMA_USER_CM_CMD_DISCONNECT => Some(RDMA_CM_EVENT_DISCONNECTED),
            _ => None,
        };
        if let Some(ev_type) = event {
            entry.events_reported = entry.events_reported.saturating_add(1);
            self.events.push_back(UcmaEvent {
                uid: entry.uid,
                id,
                event: ev_type,
                status: 0,
            });
        }
        Ok(next)
    }

    /// Pops the oldest pending CM event, if any.
    pub fn pop_event(&mut self) -> Option<UcmaEvent> {
        self.events.pop_front()
    }

    /// Tears down all IDs and queued events on close.
    pub fn teardown(&mut self) {
        self.ids.clear();
        self.events.clear();
    }
}

/// Decodes a `rdma_cm` write command header.
pub fn decode_ucm_hdr(buf: &[u8]) -> Result<(UcmCmdHdr, &[u8]), UverbsError> {
    if buf.len() < 8 {
        return Err(UverbsError::Inval);
    }
    let cmd = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let in_len = u16::from_le_bytes([buf[4], buf[5]]);
    let out_len = u16::from_le_bytes([buf[6], buf[7]]);
    let need = 8usize
        .checked_add(usize::from(in_len))
        .ok_or(UverbsError::Inval)?;
    if buf.len() < need {
        return Err(UverbsError::Inval);
    }
    Ok((
        UcmCmdHdr {
            cmd,
            in_len,
            out_len,
        },
        &buf[8..need],
    ))
}

/// Decodes `struct rdma_ucm_create_id` from `body`.
pub fn decode_ucm_create_id(body: &[u8]) -> Result<UcmCreateIdReq, UverbsError> {
    if body.len() < 24 {
        return Err(UverbsError::NoSpc);
    }
    let uid = u64::from_le_bytes([
        body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
    ]);
    let response = u64::from_le_bytes([
        body[8], body[9], body[10], body[11], body[12], body[13], body[14], body[15],
    ]);
    let ps = u16::from_le_bytes([body[16], body[17]]);
    let qp_type = body[18];
    let reserved = [body[19], body[20], body[21], body[22], body[23]];
    Ok(UcmCreateIdReq {
        uid,
        response,
        ps,
        qp_type,
        reserved,
    })
}

/// Decodes `struct rdma_ucm_destroy_id` from `body`.
pub fn decode_ucm_destroy_id(body: &[u8]) -> Result<UcmDestroyIdReq, UverbsError> {
    if body.len() < 16 {
        return Err(UverbsError::NoSpc);
    }
    let response = u64::from_le_bytes([
        body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
    ]);
    let id = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
    let reserved = u32::from_le_bytes([body[12], body[13], body[14], body[15]]);
    if reserved != 0 {
        return Err(UverbsError::Inval);
    }
    Ok(UcmDestroyIdReq {
        response,
        id,
        reserved,
    })
}

// ---------------------------------------------------------------------------
// sysfs attribute formatters (/sys/class/infiniband/*)
// ---------------------------------------------------------------------------

/// Formats a 64-bit GUID as Linux `node_guid` / `sys_image_guid` (`xxxx:xxxx:xxxx:xxxx\n`).
pub fn format_guid_colon(guid: u64) -> String {
    let mut s = String::with_capacity(20);
    let _ = writeln!(
        s,
        "{:04x}:{:04x}:{:04x}:{:04x}",
        (guid >> 48) & 0xffff,
        (guid >> 32) & 0xffff,
        (guid >> 16) & 0xffff,
        guid & 0xffff
    );
    s
}

/// Formats an InfiniBand port state as Linux `ports/<n>/state`.
pub const fn format_port_state(state: u8) -> &'static str {
    match state {
        1 => "1: DOWN\n",
        2 => "2: INIT\n",
        3 => "3: ARMED\n",
        4 => "4: ACTIVE\n",
        _ => "0: NOP\n",
    }
}

/// Formats an InfiniBand physical port state as Linux `ports/<n>/phys_state`.
pub const fn format_phys_state(phys_state: u8) -> &'static str {
    match phys_state {
        3 => "3: Disabled\n",
        5 => "5: LinkUp\n",
        _ => "1: Sleep\n",
    }
}

/// Formats an InfiniBand link layer as Linux `ports/<n>/link_layer`.
pub const fn format_link_layer(link_layer: u8) -> &'static str {
    match link_layer {
        2 => "Ethernet\n",
        _ => "InfiniBand\n",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rcq_flags_and_reorder_window() {
        let off = RcqCapabilities::default();
        assert!(validate_rcq_qp_flags(off, 0).is_ok());
        assert_eq!(validate_rcq_qp_flags(off, 1), Err(UverbsError::OpNotSupp));

        let on = RcqCapabilities {
            supported: true,
            sign_bit: 7,
            comp_mask: IONIC_CTX_CMASK_IONIC_FLAGS,
            max_reorder_window: 4,
        };
        assert!(validate_rcq_qp_flags(on, 1).is_ok());
        assert_eq!(validate_rcq_qp_flags(on, 2), Err(UverbsError::Inval));

        let mut rq = ReorderCqTracker::new(4).unwrap();
        assert!(rq.push(2, 0x20).unwrap().is_empty());
        assert!(rq.push(1, 0x10).unwrap().is_empty());
        assert_eq!(rq.pending_len(), 2);
        let drained = rq.push(0, 0x00).unwrap();
        assert_eq!(drained, alloc::vec![(0, 0x00), (1, 0x10), (2, 0x20)]);
        assert_eq!(rq.next_seq(), 3);
        assert_eq!(rq.push(10, 0xaa), Err(UverbsError::Inval));
    }

    #[test]
    fn ioctl_hdr_and_attrs_roundtrip() {
        let attr = IoctlAttr {
            attr_id: UVERBS_ATTR_NUM_COMP_VECTORS,
            len: 4,
            flags: UVERBS_ATTR_F_MANDATORY,
            attr_data: 0,
            data: 0x1000,
        };
        let mut buf = Vec::new();
        buf.extend_from_slice(&(40u16).to_le_bytes());
        buf.extend_from_slice(&UVERBS_OBJECT_DEVICE.to_le_bytes());
        buf.extend_from_slice(&UVERBS_METHOD_QUERY_CONTEXT.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&attr.encode());
        let hdr = decode_ioctl_hdr(&buf).unwrap();
        assert_eq!(hdr.object_id, UVERBS_OBJECT_DEVICE);
        assert_eq!(hdr.method_id, UVERBS_METHOD_QUERY_CONTEXT);
        let attrs = decode_ioctl_attrs(&buf, hdr).unwrap();
        assert_eq!(attrs, alloc::vec![attr]);
        // Non-zero reserved1 rejected.
        buf[8] = 1;
        assert_eq!(decode_ioctl_hdr(&buf), Err(UverbsError::Inval));
    }

    #[test]
    fn netlink_rdma_and_sysfs_format() {
        let info = NldevInfo {
            dev_index: 1,
            dev_name: "moss0",
            fw_ver: "0.2.2",
            port_count: 1,
            node_guid: 0x4d4f_5353_0000_0001,
            sys_image_guid: 0x4d4f_5353_0000_0001,
            node_type: RDMA_NODE_IB_CA,
        };
        let msg = encode_nldev_get_reply(7, 42, info);
        let (len, ty, flags, seq, pid) = parse_nlmsg_header(&msg).unwrap();
        assert_eq!(len as usize, msg.len());
        assert_eq!(rdma_nl_client(ty), RDMA_NL_NLDEV);
        assert_eq!(rdma_nl_op(ty), RDMA_NLDEV_CMD_GET);
        assert_eq!(flags, NLM_F_MULTI);
        assert_eq!((seq, pid), (7, 42));
        assert!(msg.windows(5).any(|w| w == b"moss0"));
        assert_eq!(
            format_guid_colon(0x4d4f_5353_0000_0001),
            "4d4f:5353:0000:0001\n"
        );
        assert_eq!(format_port_state(1), "1: DOWN\n");
        assert_eq!(format_phys_state(3), "3: Disabled\n");
        assert_eq!(format_link_layer(2), "Ethernet\n");
    }

    #[test]
    fn ucma_lifecycle_and_validation() {
        let mut cm = UcmaFile::new();
        let bad = UcmCreateIdReq {
            ps: 0xffff,
            ..UcmCreateIdReq::default()
        };
        assert_eq!(cm.create_id(&bad), Err(UverbsError::Inval));
        let id = cm
            .create_id(&UcmCreateIdReq {
                uid: 0xbeef,
                ps: RDMA_PS_TCP,
                qp_type: 2,
                ..UcmCreateIdReq::default()
            })
            .unwrap();
        assert_eq!(
            cm.step(id, RDMA_USER_CM_CMD_CONNECT),
            Err(UverbsError::Inval)
        );
        assert_eq!(cm.step(id, RDMA_USER_CM_CMD_BIND_IP), Ok(UcmaState::Bound));
        assert_eq!(
            cm.step(id, RDMA_USER_CM_CMD_RESOLVE_IP),
            Ok(UcmaState::AddrResolved)
        );
        assert_eq!(
            cm.step(id, RDMA_USER_CM_CMD_RESOLVE_ROUTE),
            Ok(UcmaState::RouteResolved)
        );
        assert_eq!(
            cm.step(id, RDMA_USER_CM_CMD_CONNECT),
            Ok(UcmaState::Connected)
        );
        assert_eq!(
            cm.step(id, RDMA_USER_CM_CMD_DISCONNECT),
            Ok(UcmaState::Disconnected)
        );
        assert_eq!(cm.pop_event().unwrap().event, RDMA_CM_EVENT_ADDR_RESOLVED);
        assert_eq!(cm.pop_event().unwrap().event, RDMA_CM_EVENT_ROUTE_RESOLVED);
        assert_eq!(cm.pop_event().unwrap().event, RDMA_CM_EVENT_ESTABLISHED);
        assert_eq!(cm.pop_event().unwrap().event, RDMA_CM_EVENT_DISCONNECTED);
        assert_eq!(cm.destroy_id(id), Ok(4));
        assert_eq!(cm.destroy_id(id), Err(UverbsError::NoEnt));
    }
}
