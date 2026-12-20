//! Linux `ib_user_verbs.h` write-ABI layouts and the legacy `write(2)` command decoder.
//!
//! [`decode_write`] takes the kernel-owned snapshot of one `write(2)` on a uverbs device
//! and applies the checks of Linux `ib_uverbs_write`, `verify_hdr` and `uverbs_request`
//! in the same order, so every rejection carries the errno Linux returns.

use libkernel_security::toctou::CopyOnceSlice;
use libkernel_security::uaccess::validate_user_slice;

/// `IB_USER_VERBS_ABI_VERSION`, reported through sysfs `abi_version`.
pub const ABI_VERSION: u32 = 6;

/// `IB_USER_VERBS_CMD_COMMAND_MASK`.
pub const CMD_COMMAND_MASK: u32 = 0xff;
/// `IB_USER_VERBS_CMD_FLAG_EXTENDED`.
pub const CMD_FLAG_EXTENDED: u32 = 0x8000_0000;

/// `IB_USER_VERBS_CMD_GET_CONTEXT`.
pub const CMD_GET_CONTEXT: u32 = 0;
/// `IB_USER_VERBS_CMD_QUERY_DEVICE`.
pub const CMD_QUERY_DEVICE: u32 = 1;
/// `IB_USER_VERBS_CMD_QUERY_PORT`.
pub const CMD_QUERY_PORT: u32 = 2;
/// `IB_USER_VERBS_CMD_ALLOC_PD`.
pub const CMD_ALLOC_PD: u32 = 3;
/// `IB_USER_VERBS_CMD_DEALLOC_PD`.
pub const CMD_DEALLOC_PD: u32 = 4;
/// `IB_USER_VERBS_CMD_REG_MR`.
pub const CMD_REG_MR: u32 = 9;
/// `IB_USER_VERBS_CMD_DEREG_MR`.
pub const CMD_DEREG_MR: u32 = 13;
/// `IB_USER_VERBS_CMD_CREATE_CQ`.
pub const CMD_CREATE_CQ: u32 = 18;
/// `IB_USER_VERBS_CMD_DESTROY_CQ`.
pub const CMD_DESTROY_CQ: u32 = 20;
/// `IB_USER_VERBS_CMD_POLL_CQ`.
pub const CMD_POLL_CQ: u32 = 21;
/// `IB_USER_VERBS_CMD_CREATE_QP`.
pub const CMD_CREATE_QP: u32 = 23;
/// `IB_USER_VERBS_CMD_QUERY_QP`.
pub const CMD_QUERY_QP: u32 = 24;
/// `IB_USER_VERBS_CMD_MODIFY_QP`.
pub const CMD_MODIFY_QP: u32 = 25;
/// `IB_USER_VERBS_CMD_DESTROY_QP`.
pub const CMD_DESTROY_QP: u32 = 26;
/// `IB_USER_VERBS_CMD_POST_SEND`.
pub const CMD_POST_SEND: u32 = 27;
/// `IB_USER_VERBS_CMD_POST_RECV`.
pub const CMD_POST_RECV: u32 = 28;
/// `IB_USER_VERBS_CMD_CREATE_SRQ`.
pub const CMD_CREATE_SRQ: u32 = 31;
/// `IB_USER_VERBS_CMD_MODIFY_SRQ`.
pub const CMD_MODIFY_SRQ: u32 = 32;
/// `IB_USER_VERBS_CMD_QUERY_SRQ`.
pub const CMD_QUERY_SRQ: u32 = 33;
/// `IB_USER_VERBS_CMD_DESTROY_SRQ`.
pub const CMD_DESTROY_SRQ: u32 = 34;
/// `IB_USER_VERBS_CMD_POST_SRQ_RECV`.
pub const CMD_POST_SRQ_RECV: u32 = 35;
/// Moss extended write-ABI command for `ibv_reg_dmabuf_mr` (`DAB-375` / `M6.6`).
///
/// Upstream Linux exposes `reg_dmabuf_mr` over the ioctl ABI rather than
/// `ib_user_verbs.h` legacy `EX_CMD` numbers (which stop at `0x40`). Moss assigns
/// `CMD_FLAG_EXTENDED | 0x45` on the extended write ABI using `ExCmdHdr`.
pub const CMD_EX_REG_DMABUF_MR: u32 = CMD_FLAG_EXTENDED | 0x45;

/// `sizeof(struct ib_uverbs_cmd_hdr)`.
pub const CMD_HDR_SIZE: usize = 8;
/// `sizeof(struct ib_uverbs_ex_cmd_hdr)`.
pub const EX_CMD_HDR_SIZE: usize = 16;

/// Error returned by the uverbs write decoder, one variant per Linux errno.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UverbsError {
    /// `EINVAL`: malformed header, word counts, or reserved bits.
    Inval,
    /// `ENOSPC`: request or response buffer smaller than the command's struct.
    NoSpc,
    /// `EOPNOTSUPP`: unknown command or non-zero bytes past a fixed-size request.
    OpNotSupp,
    /// `EFAULT`: response pointer is not a valid user range.
    Fault,
    /// `ENOENT`: object handle names no live object of this file.
    NoEnt,
    /// `ENOMEM`: device or file object limit reached.
    NoMem,
    /// `EBUSY`: object still has dependents.
    Busy,
    /// `EAGAIN`: the caller's per-user object quota is spent, as Linux returns when an
    /// rdma cgroup limit is reached.
    Again,
    /// `EACCES`: access flags are invalid or deny the requested operation.
    Access,
}

impl UverbsError {
    /// Linux errno (positive) returned to userspace for this error.
    pub const fn errno(self) -> i32 {
        match self {
            Self::Inval => 22,
            Self::NoSpc => 28,
            Self::OpNotSupp => 95,
            Self::Fault => 14,
            Self::NoEnt => 2,
            Self::NoMem => 12,
            Self::Busy => 16,
            Self::Again => 11,
            Self::Access => 13,
        }
    }
}

impl From<crate::RdmaError> for UverbsError {
    fn from(err: crate::RdmaError) -> Self {
        match err {
            crate::RdmaError::TableFull | crate::RdmaError::QuotaExceeded => Self::NoMem,
            crate::RdmaError::Busy => Self::Busy,
            crate::RdmaError::AccessDenied => Self::Access,
            _ => Self::Inval,
        }
    }
}

impl From<libkernel_security::SecurityError> for UverbsError {
    fn from(err: libkernel_security::SecurityError) -> Self {
        match err {
            libkernel_security::SecurityError::Efault => Self::Fault,
            libkernel_security::SecurityError::Eperm
            | libkernel_security::SecurityError::Einval => Self::Inval,
        }
    }
}

/// `struct ib_uverbs_cmd_hdr`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CmdHdr {
    /// Command index, with [`CMD_FLAG_EXTENDED`] for the extended ABI.
    pub command: u32,
    /// Request length: 4-byte words including this header, or 8-byte words of core
    /// request when extended.
    pub in_words: u16,
    /// Response length: 4-byte words, or 8-byte words of core response when extended.
    pub out_words: u16,
}

/// `struct ib_uverbs_ex_cmd_hdr`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExCmdHdr {
    /// User address of the response buffer, or zero for none.
    pub response: u64,
    /// Provider request length in 8-byte words.
    pub provider_in_words: u16,
    /// Provider response length in 8-byte words.
    pub provider_out_words: u16,
    /// Must be zero.
    pub cmd_hdr_reserved: u32,
}

/// `struct ib_uverbs_get_context`, also the layout of `ib_uverbs_query_device` and
/// `ib_uverbs_alloc_pd`: a lone response pointer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResponseReq {
    /// User address of the response buffer.
    pub response: u64,
}

/// `struct ib_uverbs_get_context_resp`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GetContextResp {
    /// File descriptor of the async event file.
    pub async_fd: u32,
    /// Number of completion vectors.
    pub num_comp_vectors: u32,
}

/// `struct ib_uverbs_query_device_resp`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct QueryDeviceResp {
    pub fw_ver: u64,
    /// Big-endian on the wire (`__be64`).
    pub node_guid: u64,
    /// Big-endian on the wire (`__be64`).
    pub sys_image_guid: u64,
    pub max_mr_size: u64,
    pub page_size_cap: u64,
    pub vendor_id: u32,
    pub vendor_part_id: u32,
    pub hw_ver: u32,
    pub max_qp: u32,
    pub max_qp_wr: u32,
    pub device_cap_flags: u32,
    pub max_sge: u32,
    pub max_sge_rd: u32,
    pub max_cq: u32,
    pub max_cqe: u32,
    pub max_mr: u32,
    pub max_pd: u32,
    pub max_qp_rd_atom: u32,
    pub max_ee_rd_atom: u32,
    pub max_res_rd_atom: u32,
    pub max_qp_init_rd_atom: u32,
    pub max_ee_init_rd_atom: u32,
    pub atomic_cap: u32,
    pub max_ee: u32,
    pub max_rdd: u32,
    pub max_mw: u32,
    pub max_raw_ipv6_qp: u32,
    pub max_raw_ethy_qp: u32,
    pub max_mcast_grp: u32,
    pub max_mcast_qp_attach: u32,
    pub max_total_mcast_qp_attach: u32,
    pub max_ah: u32,
    pub max_fmr: u32,
    pub max_map_per_fmr: u32,
    pub max_srq: u32,
    pub max_srq_wr: u32,
    pub max_srq_sge: u32,
    pub max_pkeys: u16,
    pub local_ca_ack_delay: u8,
    pub phys_port_cnt: u8,
    pub reserved: [u8; 4],
}

/// `struct ib_uverbs_query_port`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueryPortReq {
    /// User address of the response buffer.
    pub response: u64,
    /// One-based port number.
    pub port_num: u8,
    /// Ignored, as in Linux.
    pub reserved: [u8; 7],
}

/// `struct ib_uverbs_query_port_resp`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct QueryPortResp {
    pub port_cap_flags: u32,
    pub max_msg_sz: u32,
    pub bad_pkey_cntr: u32,
    pub qkey_viol_cntr: u32,
    pub gid_tbl_len: u32,
    pub pkey_tbl_len: u16,
    pub lid: u16,
    pub sm_lid: u16,
    pub state: u8,
    pub max_mtu: u8,
    pub active_mtu: u8,
    pub lmc: u8,
    pub max_vl_num: u8,
    pub sm_sl: u8,
    pub subnet_timeout: u8,
    pub init_type_reply: u8,
    pub active_width: u8,
    pub active_speed: u8,
    pub phys_state: u8,
    pub link_layer: u8,
    pub flags: u8,
    pub reserved: u8,
}

/// `struct ib_uverbs_alloc_pd_resp`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocPdResp {
    /// Handle of the new protection domain.
    pub pd_handle: u32,
}

/// `struct ib_uverbs_dealloc_pd`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeallocPdReq {
    /// Handle of the protection domain to free.
    pub pd_handle: u32,
}

/// `struct ib_uverbs_reg_mr` (40 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegMrReq {
    /// User address of `struct ib_uverbs_reg_mr_resp`.
    pub response: u64,
    /// Start user virtual address.
    pub start: u64,
    /// Length in bytes.
    pub length: u64,
    /// HCA virtual address (`IOVA`).
    pub hca_va: u64,
    /// Owning protection domain handle.
    pub pd_handle: u32,
    /// `enum ib_access_flags` bitmask.
    pub access_flags: u32,
}

/// `struct ib_uverbs_reg_mr_resp` (12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegMrResp {
    /// Handle of the registered memory region.
    pub mr_handle: u32,
    /// Local key.
    pub lkey: u32,
    /// Remote key.
    pub rkey: u32,
}

/// `struct ib_uverbs_dereg_mr` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeregMrReq {
    /// Handle of the memory region to deregister.
    pub mr_handle: u32,
}

/// Extended write-ABI request for [`CMD_EX_REG_DMABUF_MR`] (40 bytes, 5 × 8-byte words).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegDmabufMrReq {
    /// Byte offset within the backing `dma-buf`.
    pub offset: u64,
    /// Length of the mapped region in bytes.
    pub length: u64,
    /// HCA I/O virtual address base.
    pub iova: u64,
    /// Owning protection domain handle.
    pub pd_handle: u32,
    /// Open `dma-buf` file descriptor in the caller's fd table.
    pub fd: i32,
    /// `enum ib_access_flags` bitmask.
    pub access_flags: u32,
    /// Reserved, must be zero.
    pub reserved: u32,
}

/// Extended write-ABI response for [`CMD_EX_REG_DMABUF_MR`] (16 bytes, 2 × 8-byte words).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegDmabufMrResp {
    /// Handle of the registered memory region.
    pub mr_handle: u32,
    /// Local key.
    pub lkey: u32,
    /// Remote key.
    pub rkey: u32,
    /// Reserved, always zero.
    pub reserved: u32,
}

const _: () = {
    assert!(core::mem::size_of::<RegDmabufMrReq>() == 40);
    assert!(core::mem::offset_of!(RegDmabufMrReq, offset) == 0);
    assert!(core::mem::offset_of!(RegDmabufMrReq, length) == 8);
    assert!(core::mem::offset_of!(RegDmabufMrReq, iova) == 16);
    assert!(core::mem::offset_of!(RegDmabufMrReq, pd_handle) == 24);
    assert!(core::mem::offset_of!(RegDmabufMrReq, fd) == 28);
    assert!(core::mem::offset_of!(RegDmabufMrReq, access_flags) == 32);
    assert!(core::mem::offset_of!(RegDmabufMrReq, reserved) == 36);
    assert!(core::mem::size_of::<RegDmabufMrResp>() == 16);
    assert!(core::mem::offset_of!(RegDmabufMrResp, mr_handle) == 0);
    assert!(core::mem::offset_of!(RegDmabufMrResp, lkey) == 4);
    assert!(core::mem::offset_of!(RegDmabufMrResp, rkey) == 8);
    assert!(core::mem::offset_of!(RegDmabufMrResp, reserved) == 12);
};

/// Validates a `dma-buf` MR byte range against `dmabuf_size` and
/// [`crate::loopback::MAX_LOOPBACK_MSG_LEN`] without overflow.
pub const fn validate_dmabuf_range(
    offset: u64,
    length: u64,
    dmabuf_size: u64,
) -> Result<(), crate::RdmaError> {
    if length == 0 {
        return Err(crate::RdmaError::InvalidArgument);
    }
    if length > crate::loopback::MAX_LOOPBACK_MSG_LEN as u64 {
        return Err(crate::RdmaError::OutOfBounds);
    }
    let Some(end) = offset.checked_add(length) else {
        return Err(crate::RdmaError::OutOfBounds);
    };
    if end > dmabuf_size {
        return Err(crate::RdmaError::OutOfBounds);
    }
    Ok(())
}

/// `struct ib_uverbs_create_cq` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CreateCqReq {
    /// User address of `struct ib_uverbs_create_cq_resp`.
    pub response: u64,
    /// User-supplied opaque handle.
    pub user_handle: u64,
    /// Requested minimum completion queue entries.
    pub cqe: u32,
    /// Completion vector.
    pub comp_vector: u32,
    /// Completion event channel fd, or `-1`.
    pub comp_channel: i32,
    /// Reserved, must be zero.
    pub reserved: u32,
}

/// `struct ib_uverbs_create_cq_resp` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CreateCqResp {
    /// Handle of the new completion queue.
    pub cq_handle: u32,
    /// Actual completion queue entries allocated.
    pub cqe: u32,
}

/// `struct ib_uverbs_destroy_cq` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DestroyCqReq {
    /// User address of `struct ib_uverbs_destroy_cq_resp`.
    pub response: u64,
    /// Handle of the completion queue to destroy.
    pub cq_handle: u32,
    /// Reserved.
    pub reserved: u32,
}

/// `struct ib_uverbs_destroy_cq_resp` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DestroyCqResp {
    /// Completion events reported.
    pub comp_events_reported: u32,
    /// Async events reported.
    pub async_events_reported: u32,
}

/// `struct ib_uverbs_poll_cq` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollCqReq {
    /// User address of `struct ib_uverbs_poll_cq_resp`.
    pub response: u64,
    /// Handle of the completion queue to poll.
    pub cq_handle: u32,
    /// Maximum number of work completions requested.
    pub ne: u32,
}

/// Header of `struct ib_uverbs_poll_cq_resp` (8 bytes), followed by `count` entries of
/// `struct ib_uverbs_wc` (48 bytes each).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollCqRespHdr {
    /// Number of work completions returned.
    pub count: u32,
    /// Reserved padding.
    pub reserved: u32,
}

/// `struct ib_uverbs_create_qp` (56 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct CreateQpReq {
    pub response: u64,
    pub user_handle: u64,
    pub pd_handle: u32,
    pub send_cq_handle: u32,
    pub recv_cq_handle: u32,
    pub srq_handle: u32,
    pub max_send_wr: u32,
    pub max_recv_wr: u32,
    pub max_send_sge: u32,
    pub max_recv_sge: u32,
    pub max_inline_data: u32,
    pub sq_sig_all: u8,
    pub qp_type: u8,
    pub is_srq: u8,
    pub reserved: u8,
}

/// `struct ib_uverbs_create_qp_resp` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct CreateQpResp {
    pub qp_handle: u32,
    pub qpn: u32,
    pub max_send_wr: u32,
    pub max_recv_wr: u32,
    pub max_send_sge: u32,
    pub max_recv_sge: u32,
    pub max_inline_data: u32,
    pub reserved: u32,
}

/// `struct ib_uverbs_destroy_qp` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DestroyQpReq {
    /// User address of `struct ib_uverbs_destroy_qp_resp`.
    pub response: u64,
    /// Handle of the queue pair to destroy.
    pub qp_handle: u32,
    /// Reserved.
    pub reserved: u32,
}

/// `struct ib_uverbs_destroy_qp_resp` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DestroyQpResp {
    /// Events reported on this QP.
    pub events_reported: u32,
}

/// `struct ib_uverbs_post_send` header (24 bytes), followed by interleaved
/// `ib_uverbs_send_wr` and `ib_uverbs_sge` entries.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PostSendReq {
    /// User address of `struct ib_uverbs_post_send_resp`.
    pub response: u64,
    /// Handle of the target queue pair.
    pub qp_handle: u32,
    /// Number of work requests following this header.
    pub wr_count: u32,
    /// Total number of SGE entries across all work requests.
    pub sge_count: u32,
    /// Stride in bytes of each work request header (must be `>= 56`).
    pub wqe_size: u32,
}

/// `struct ib_uverbs_post_send_resp` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PostSendResp {
    /// 1-based index of the failing work request, or 0 on success.
    pub bad_wr: u32,
}

/// `struct ib_uverbs_qp_dest` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct QpDest {
    pub dgid: [u8; 16],
    pub flow_label: u32,
    pub dlid: u16,
    pub reserved: u16,
    pub sgid_index: u8,
    pub hop_limit: u8,
    pub traffic_class: u8,
    pub sl: u8,
    pub src_path_bits: u8,
    pub static_rate: u8,
    pub is_global: u8,
    pub port_num: u8,
}

/// `struct ib_uverbs_modify_qp` (112 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct ModifyQpReq {
    pub dest: QpDest,
    pub alt_dest: QpDest,
    pub qp_handle: u32,
    pub attr_mask: u32,
    pub qkey: u32,
    pub rq_psn: u32,
    pub sq_psn: u32,
    pub dest_qp_num: u32,
    pub qp_access_flags: u32,
    pub pkey_index: u16,
    pub alt_pkey_index: u16,
    pub qp_state: u8,
    pub cur_qp_state: u8,
    pub path_mtu: u8,
    pub path_mig_state: u8,
    pub en_sqd_async_notify: u8,
    pub max_rd_atomic: u8,
    pub max_dest_rd_atomic: u8,
    pub min_rnr_timer: u8,
    pub port_num: u8,
    pub timeout: u8,
    pub retry_cnt: u8,
    pub rnr_retry: u8,
    pub alt_port_num: u8,
    pub alt_timeout: u8,
    pub reserved: [u8; 2],
}

/// `struct ib_uverbs_post_recv` / `struct ib_uverbs_post_srq_recv` header (24 bytes),
/// followed by interleaved `ib_uverbs_recv_wr` and `ib_uverbs_sge` entries.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PostRecvReq {
    /// User address of `struct ib_uverbs_post_recv_resp`.
    pub response: u64,
    /// Target QP or SRQ handle.
    pub handle: u32,
    /// Number of receive work requests following this header.
    pub wr_count: u32,
    /// Total number of SGE entries across all work requests.
    pub sge_count: u32,
    /// Stride in bytes of each receive work request header (must be `>= 16`).
    pub wqe_size: u32,
}

/// `struct ib_uverbs_post_recv_resp` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PostRecvResp {
    /// 1-based index of the failing work request, or 0 on success.
    pub bad_wr: u32,
}

/// `struct ib_uverbs_create_srq` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct CreateSrqReq {
    pub response: u64,
    pub user_handle: u64,
    pub pd_handle: u32,
    pub max_wr: u32,
    pub max_sge: u32,
    pub srq_limit: u32,
}

/// `struct ib_uverbs_create_srq_resp` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct CreateSrqResp {
    pub srq_handle: u32,
    pub max_wr: u32,
    pub max_sge: u32,
    pub srqn: u32,
}

/// `struct ib_uverbs_destroy_srq` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DestroySrqReq {
    /// User address of `struct ib_uverbs_destroy_srq_resp`.
    pub response: u64,
    /// Handle of the shared receive queue to destroy.
    pub srq_handle: u32,
    /// Reserved.
    pub reserved: u32,
}

/// `struct ib_uverbs_query_qp` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct QueryQpReq {
    pub response: u64,
    pub qp_handle: u32,
    pub attr_mask: u32,
}

/// `struct ib_uverbs_query_qp_resp` (128 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct QueryQpResp {
    pub dest: QpDest,
    pub alt_dest: QpDest,
    pub max_send_wr: u32,
    pub max_recv_wr: u32,
    pub max_send_sge: u32,
    pub max_recv_sge: u32,
    pub max_inline_data: u32,
    pub qkey: u32,
    pub rq_psn: u32,
    pub sq_psn: u32,
    pub dest_qp_num: u32,
    pub qp_access_flags: u32,
    pub pkey_index: u16,
    pub alt_pkey_index: u16,
    pub qp_state: u8,
    pub cur_qp_state: u8,
    pub path_mtu: u8,
    pub path_mig_state: u8,
    pub sq_draining: u8,
    pub max_rd_atomic: u8,
    pub max_dest_rd_atomic: u8,
    pub min_rnr_timer: u8,
    pub port_num: u8,
    pub timeout: u8,
    pub retry_cnt: u8,
    pub rnr_retry: u8,
    pub alt_port_num: u8,
    pub alt_timeout: u8,
    pub sq_sig_all: u8,
    pub reserved: [u8; 5],
}

/// `struct ib_uverbs_modify_srq` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct ModifySrqReq {
    pub srq_handle: u32,
    pub attr_mask: u32,
    pub max_wr: u32,
    pub srq_limit: u32,
}

/// `struct ib_uverbs_query_srq` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct QuerySrqReq {
    pub response: u64,
    pub srq_handle: u32,
    pub reserved: u32,
}

/// `struct ib_uverbs_query_srq_resp` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct QuerySrqResp {
    pub max_wr: u32,
    pub max_sge: u32,
    pub srq_limit: u32,
    pub reserved: u32,
}

/// `struct ib_uverbs_destroy_srq_resp` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DestroySrqResp {
    /// Events reported on this SRQ.
    pub events_reported: u32,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<CmdHdr>() == CMD_HDR_SIZE);
    assert!(offset_of!(CmdHdr, in_words) == 4);
    assert!(offset_of!(CmdHdr, out_words) == 6);
    assert!(size_of::<ExCmdHdr>() == EX_CMD_HDR_SIZE);
    assert!(offset_of!(ExCmdHdr, provider_in_words) == 8);
    assert!(offset_of!(ExCmdHdr, provider_out_words) == 10);
    assert!(offset_of!(ExCmdHdr, cmd_hdr_reserved) == 12);
    assert!(size_of::<ResponseReq>() == 8);
    assert!(size_of::<GetContextResp>() == 8);
    assert!(offset_of!(GetContextResp, num_comp_vectors) == 4);
    assert!(size_of::<QueryDeviceResp>() == 176);
    assert!(offset_of!(QueryDeviceResp, node_guid) == 8);
    assert!(offset_of!(QueryDeviceResp, page_size_cap) == 32);
    assert!(offset_of!(QueryDeviceResp, vendor_id) == 40);
    assert!(offset_of!(QueryDeviceResp, device_cap_flags) == 60);
    assert!(offset_of!(QueryDeviceResp, atomic_cap) == 108);
    assert!(offset_of!(QueryDeviceResp, max_srq_sge) == 164);
    assert!(offset_of!(QueryDeviceResp, max_pkeys) == 168);
    assert!(offset_of!(QueryDeviceResp, local_ca_ack_delay) == 170);
    assert!(offset_of!(QueryDeviceResp, phys_port_cnt) == 171);
    assert!(offset_of!(QueryDeviceResp, reserved) == 172);
    assert!(size_of::<QueryPortReq>() == 16);
    assert!(offset_of!(QueryPortReq, port_num) == 8);
    assert!(size_of::<QueryPortResp>() == 40);
    assert!(offset_of!(QueryPortResp, gid_tbl_len) == 16);
    assert!(offset_of!(QueryPortResp, pkey_tbl_len) == 20);
    assert!(offset_of!(QueryPortResp, sm_lid) == 24);
    assert!(offset_of!(QueryPortResp, state) == 26);
    assert!(offset_of!(QueryPortResp, subnet_timeout) == 32);
    assert!(offset_of!(QueryPortResp, link_layer) == 37);
    assert!(offset_of!(QueryPortResp, reserved) == 39);
    assert!(size_of::<AllocPdResp>() == 4);
    assert!(size_of::<DeallocPdReq>() == 4);
    assert!(size_of::<RegMrReq>() == 40);
    assert!(offset_of!(RegMrReq, start) == 8);
    assert!(offset_of!(RegMrReq, length) == 16);
    assert!(offset_of!(RegMrReq, hca_va) == 24);
    assert!(offset_of!(RegMrReq, pd_handle) == 32);
    assert!(offset_of!(RegMrReq, access_flags) == 36);
    assert!(size_of::<RegMrResp>() == 12);
    assert!(offset_of!(RegMrResp, lkey) == 4);
    assert!(offset_of!(RegMrResp, rkey) == 8);
    assert!(size_of::<DeregMrReq>() == 4);
    assert!(size_of::<CreateCqReq>() == 32);
    assert!(offset_of!(CreateCqReq, user_handle) == 8);
    assert!(offset_of!(CreateCqReq, cqe) == 16);
    assert!(offset_of!(CreateCqReq, comp_vector) == 20);
    assert!(offset_of!(CreateCqReq, comp_channel) == 24);
    assert!(offset_of!(CreateCqReq, reserved) == 28);
    assert!(size_of::<CreateCqResp>() == 8);
    assert!(offset_of!(CreateCqResp, cqe) == 4);
    assert!(size_of::<DestroyCqReq>() == 16);
    assert!(offset_of!(DestroyCqReq, cq_handle) == 8);
    assert!(size_of::<DestroyCqResp>() == 8);
    assert!(offset_of!(DestroyCqResp, async_events_reported) == 4);
    assert!(size_of::<PollCqReq>() == 16);
    assert!(offset_of!(PollCqReq, cq_handle) == 8);
    assert!(offset_of!(PollCqReq, ne) == 12);
    assert!(size_of::<PollCqRespHdr>() == 8);
    assert!(offset_of!(PollCqRespHdr, reserved) == 4);
    assert!(size_of::<CreateQpReq>() == 56);
    assert!(offset_of!(CreateQpReq, pd_handle) == 16);
    assert!(offset_of!(CreateQpReq, send_cq_handle) == 20);
    assert!(offset_of!(CreateQpReq, recv_cq_handle) == 24);
    assert!(offset_of!(CreateQpReq, srq_handle) == 28);
    assert!(offset_of!(CreateQpReq, max_send_wr) == 32);
    assert!(offset_of!(CreateQpReq, max_recv_wr) == 36);
    assert!(offset_of!(CreateQpReq, max_send_sge) == 40);
    assert!(offset_of!(CreateQpReq, max_recv_sge) == 44);
    assert!(offset_of!(CreateQpReq, max_inline_data) == 48);
    assert!(offset_of!(CreateQpReq, sq_sig_all) == 52);
    assert!(offset_of!(CreateQpReq, qp_type) == 53);
    assert!(offset_of!(CreateQpReq, is_srq) == 54);
    assert!(offset_of!(CreateQpReq, reserved) == 55);
    assert!(size_of::<CreateQpResp>() == 32);
    assert!(offset_of!(CreateQpResp, qpn) == 4);
    assert!(offset_of!(CreateQpResp, max_send_wr) == 8);
    assert!(offset_of!(CreateQpResp, max_inline_data) == 24);
    assert!(offset_of!(CreateQpResp, reserved) == 28);
    assert!(size_of::<DestroyQpReq>() == 16);
    assert!(offset_of!(DestroyQpReq, qp_handle) == 8);
    assert!(size_of::<DestroyQpResp>() == 4);
    assert!(size_of::<PostSendReq>() == 24);
    assert!(offset_of!(PostSendReq, qp_handle) == 8);
    assert!(offset_of!(PostSendReq, wr_count) == 12);
    assert!(offset_of!(PostSendReq, sge_count) == 16);
    assert!(offset_of!(PostSendReq, wqe_size) == 20);
    assert!(size_of::<PostSendResp>() == 4);
    assert!(size_of::<QpDest>() == 32);
    assert!(offset_of!(QpDest, flow_label) == 16);
    assert!(offset_of!(QpDest, dlid) == 20);
    assert!(offset_of!(QpDest, sgid_index) == 24);
    assert!(offset_of!(QpDest, port_num) == 31);
    assert!(size_of::<ModifyQpReq>() == 112);
    assert!(offset_of!(ModifyQpReq, alt_dest) == 32);
    assert!(offset_of!(ModifyQpReq, qp_handle) == 64);
    assert!(offset_of!(ModifyQpReq, attr_mask) == 68);
    assert!(offset_of!(ModifyQpReq, qkey) == 72);
    assert!(offset_of!(ModifyQpReq, rq_psn) == 76);
    assert!(offset_of!(ModifyQpReq, sq_psn) == 80);
    assert!(offset_of!(ModifyQpReq, dest_qp_num) == 84);
    assert!(offset_of!(ModifyQpReq, qp_access_flags) == 88);
    assert!(offset_of!(ModifyQpReq, pkey_index) == 92);
    assert!(offset_of!(ModifyQpReq, qp_state) == 96);
    assert!(offset_of!(ModifyQpReq, cur_qp_state) == 97);
    assert!(offset_of!(ModifyQpReq, port_num) == 104);
    assert!(offset_of!(ModifyQpReq, reserved) == 110);
    assert!(size_of::<QueryQpReq>() == 16);
    assert!(offset_of!(QueryQpReq, qp_handle) == 8);
    assert!(offset_of!(QueryQpReq, attr_mask) == 12);
    assert!(size_of::<QueryQpResp>() == 128);
    assert!(offset_of!(QueryQpResp, max_send_wr) == 64);
    assert!(offset_of!(QueryQpResp, dest_qp_num) == 96);
    assert!(offset_of!(QueryQpResp, qp_state) == 108);
    assert!(offset_of!(QueryQpResp, port_num) == 116);
    assert!(offset_of!(QueryQpResp, sq_sig_all) == 122);
    assert!(offset_of!(QueryQpResp, reserved) == 123);
    assert!(size_of::<ModifySrqReq>() == 16);
    assert!(offset_of!(ModifySrqReq, srq_limit) == 12);
    assert!(size_of::<QuerySrqReq>() == 16);
    assert!(offset_of!(QuerySrqReq, srq_handle) == 8);
    assert!(size_of::<QuerySrqResp>() == 16);
    assert!(offset_of!(QuerySrqResp, srq_limit) == 8);
    assert!(size_of::<PostRecvReq>() == 24);
    assert!(offset_of!(PostRecvReq, handle) == 8);
    assert!(offset_of!(PostRecvReq, wr_count) == 12);
    assert!(offset_of!(PostRecvReq, sge_count) == 16);
    assert!(offset_of!(PostRecvReq, wqe_size) == 20);
    assert!(size_of::<PostRecvResp>() == 4);
    assert!(size_of::<CreateSrqReq>() == 32);
    assert!(offset_of!(CreateSrqReq, pd_handle) == 16);
    assert!(offset_of!(CreateSrqReq, max_wr) == 20);
    assert!(offset_of!(CreateSrqReq, max_sge) == 24);
    assert!(offset_of!(CreateSrqReq, srq_limit) == 28);
    assert!(size_of::<CreateSrqResp>() == 16);
    assert!(offset_of!(CreateSrqResp, srqn) == 12);
    assert!(size_of::<DestroySrqReq>() == 16);
    assert!(offset_of!(DestroySrqReq, srq_handle) == 8);
    assert!(size_of::<DestroySrqResp>() == 4);
};

/// Static description of one write-ABI method, mirroring Linux
/// `struct uverbs_api_write_method`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Method {
    /// Extended (`CMD_FLAG_EXTENDED`) method.
    pub is_ex: bool,
    /// Request begins with a `response` pointer.
    pub has_resp: bool,
    /// Bytes past the core request and response belong to the provider driver.
    pub has_udata: bool,
    /// Size of the core request struct.
    pub req_size: usize,
    /// Size of the core response struct.
    pub resp_size: usize,
}

const fn legacy(req_size: usize, resp_size: usize, has_udata: bool) -> Method {
    Method {
        is_ex: false,
        has_resp: resp_size != 0,
        has_udata,
        req_size,
        resp_size,
    }
}

/// Looks up the method for a header `command`, as Linux `uapi_get_method`. Bits outside
/// the index and extended flag are `EINVAL`; unimplemented methods are `EOPNOTSUPP`.
pub const fn method(command: u32) -> Result<Method, UverbsError> {
    if command & !(CMD_FLAG_EXTENDED | CMD_COMMAND_MASK) != 0 {
        return Err(UverbsError::Inval);
    }
    if command & CMD_FLAG_EXTENDED != 0 {
        return match command {
            CMD_EX_REG_DMABUF_MR => Ok(Method {
                is_ex: true,
                has_resp: true,
                has_udata: true,
                req_size: 40,
                resp_size: 16,
            }),
            _ => Err(UverbsError::OpNotSupp),
        };
    }
    match command {
        CMD_GET_CONTEXT => Ok(legacy(8, 8, true)),
        CMD_QUERY_DEVICE => Ok(legacy(8, 176, false)),
        CMD_QUERY_PORT => Ok(legacy(16, 40, false)),
        CMD_ALLOC_PD => Ok(legacy(8, 4, true)),
        CMD_DEALLOC_PD => Ok(legacy(4, 0, false)),
        CMD_REG_MR => Ok(legacy(40, 12, true)),
        CMD_DEREG_MR => Ok(legacy(4, 0, false)),
        CMD_CREATE_CQ => Ok(legacy(32, 8, true)),
        CMD_DESTROY_CQ => Ok(legacy(16, 8, false)),
        CMD_POLL_CQ => Ok(legacy(16, 8, false)),
        CMD_CREATE_QP => Ok(legacy(56, 32, true)),
        CMD_QUERY_QP => Ok(legacy(16, 128, true)),
        CMD_MODIFY_QP => Ok(legacy(112, 0, true)),
        CMD_DESTROY_QP => Ok(legacy(16, 4, false)),
        CMD_POST_SEND => Ok(legacy(24, 4, false)),
        CMD_POST_RECV => Ok(legacy(24, 4, false)),
        CMD_CREATE_SRQ => Ok(legacy(32, 16, true)),
        CMD_MODIFY_SRQ => Ok(legacy(16, 0, true)),
        CMD_QUERY_SRQ => Ok(legacy(16, 16, true)),
        CMD_DESTROY_SRQ => Ok(legacy(16, 4, false)),
        CMD_POST_SRQ_RECV => Ok(legacy(24, 4, false)),
        _ => Err(UverbsError::OpNotSupp),
    }
}

/// Lengths of the request and response areas after header validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lengths {
    /// Core request bytes following the header(s).
    pub core_in: usize,
    /// Core response bytes at the response address.
    pub core_out: usize,
    /// Provider request bytes following the core request.
    pub driver_in: usize,
    /// Provider response bytes following the core response.
    pub driver_out: usize,
}

/// Validates a legacy header against `count` bytes written, as Linux `verify_hdr`.
pub const fn verify_legacy(hdr: CmdHdr, count: usize, m: Method) -> Result<Lengths, UverbsError> {
    if hdr.in_words as usize * 4 != count {
        return Err(UverbsError::Inval);
    }
    if count < m.req_size + CMD_HDR_SIZE {
        return Err(UverbsError::NoSpc);
    }
    let out = hdr.out_words as usize * 4;
    if out < m.resp_size {
        return Err(UverbsError::NoSpc);
    }
    let in_len = count - CMD_HDR_SIZE;
    Ok(match (m.has_udata, m.has_resp) {
        (true, true) => Lengths {
            core_in: m.req_size,
            core_out: m.resp_size,
            driver_in: in_len - m.req_size,
            driver_out: out - m.resp_size,
        },
        (true, false) => Lengths {
            core_in: m.req_size,
            core_out: 0,
            driver_in: in_len - m.req_size,
            driver_out: 0,
        },
        (false, true) => Lengths {
            core_in: in_len,
            core_out: out,
            driver_in: 0,
            driver_out: 0,
        },
        (false, false) => Lengths {
            core_in: in_len,
            core_out: 0,
            driver_in: 0,
            driver_out: 0,
        },
    })
}

/// Validates an extended header against `count` bytes written, as Linux `verify_hdr`.
pub fn verify_ex(
    hdr: CmdHdr,
    ex: ExCmdHdr,
    count: usize,
    m: Method,
) -> Result<Lengths, UverbsError> {
    let count = count
        .checked_sub(CMD_HDR_SIZE + EX_CMD_HDR_SIZE)
        .ok_or(UverbsError::Inval)?;
    let core_in = usize::from(hdr.in_words) * 8;
    let driver_in = usize::from(ex.provider_in_words) * 8;
    if core_in + driver_in != count {
        return Err(UverbsError::Inval);
    }
    if core_in < m.req_size {
        return Err(UverbsError::NoSpc);
    }
    if ex.cmd_hdr_reserved != 0 {
        return Err(UverbsError::Inval);
    }
    let core_out = usize::from(hdr.out_words) * 8;
    let driver_out = usize::from(ex.provider_out_words) * 8;
    if ex.response != 0 {
        if core_out == 0 && driver_out == 0 {
            return Err(UverbsError::Inval);
        }
        if core_out < m.resp_size {
            return Err(UverbsError::NoSpc);
        }
        validate_user_slice(ex.response, core_out + driver_out)?;
    } else if core_out != 0 || driver_out != 0 {
        return Err(UverbsError::Inval);
    }
    Ok(Lengths {
        core_in,
        core_out,
        driver_in,
        driver_out,
    })
}

/// Provider-private request bytes and response capacity of a udata command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Udata<'a> {
    /// Provider request bytes, borrowed from the snapshot.
    pub inbuf: &'a [u8],
    /// Provider response bytes, written after the core response.
    pub outlen: usize,
}

/// A decoded, header-validated legacy uverbs command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    /// `IB_USER_VERBS_CMD_GET_CONTEXT`.
    GetContext {
        /// User address of the response.
        response: u64,
        /// Provider data.
        udata: Udata<'a>,
    },
    /// `IB_USER_VERBS_CMD_QUERY_DEVICE`.
    QueryDevice {
        /// User address of the response.
        response: u64,
    },
    /// `IB_USER_VERBS_CMD_QUERY_PORT`.
    QueryPort {
        /// User address of the response.
        response: u64,
        /// One-based port number, not yet checked against the device.
        port_num: u8,
    },
    /// `IB_USER_VERBS_CMD_ALLOC_PD`.
    AllocPd {
        /// User address of the response.
        response: u64,
        /// Provider data.
        udata: Udata<'a>,
    },
    /// `IB_USER_VERBS_CMD_DEALLOC_PD`.
    DeallocPd {
        /// Protection domain handle.
        pd_handle: u32,
    },
    /// `IB_USER_VERBS_CMD_REG_MR`.
    RegMr {
        /// Parsed request fields.
        req: RegMrReq,
        /// Provider data.
        udata: Udata<'a>,
    },
    /// `IB_USER_VERBS_CMD_DEREG_MR`.
    DeregMr {
        /// Memory region handle.
        mr_handle: u32,
    },
    /// `IB_USER_VERBS_CMD_CREATE_CQ`.
    CreateCq {
        /// Parsed request fields.
        req: CreateCqReq,
        /// Provider data.
        udata: Udata<'a>,
    },
    /// `IB_USER_VERBS_CMD_DESTROY_CQ`.
    DestroyCq {
        /// User address of the response.
        response: u64,
        /// Completion queue handle.
        cq_handle: u32,
    },
    /// `IB_USER_VERBS_CMD_POLL_CQ`.
    PollCq {
        /// User address of the response.
        response: u64,
        /// Completion queue handle.
        cq_handle: u32,
        /// Maximum number of completions requested.
        ne: u32,
    },
    /// `IB_USER_VERBS_CMD_CREATE_QP`.
    CreateQp {
        /// Parsed request fields.
        req: CreateQpReq,
        /// Provider data.
        udata: Udata<'a>,
    },
    /// `IB_USER_VERBS_CMD_DESTROY_QP`.
    DestroyQp {
        /// User address of the response.
        response: u64,
        /// Queue pair handle.
        qp_handle: u32,
    },
    /// `IB_USER_VERBS_CMD_POST_SEND`.
    PostSend {
        /// Parsed request header.
        req: PostSendReq,
        /// Interleaved `ib_uverbs_send_wr` and `ib_uverbs_sge` bytes from the snapshot.
        payload: &'a [u8],
    },
    /// `IB_USER_VERBS_CMD_MODIFY_QP`.
    ModifyQp {
        /// Parsed request fields.
        req: ModifyQpReq,
        /// Provider data.
        udata: Udata<'a>,
    },
    /// `IB_USER_VERBS_CMD_QUERY_QP`.
    QueryQp {
        /// Parsed request fields.
        req: QueryQpReq,
        /// Provider data.
        udata: Udata<'a>,
    },
    /// `IB_USER_VERBS_CMD_MODIFY_SRQ`.
    ModifySrq {
        /// Parsed request fields.
        req: ModifySrqReq,
        /// Provider data.
        udata: Udata<'a>,
    },
    /// `IB_USER_VERBS_CMD_QUERY_SRQ`.
    QuerySrq {
        /// Parsed request fields.
        req: QuerySrqReq,
        /// Provider data.
        udata: Udata<'a>,
    },
    /// `IB_USER_VERBS_CMD_POST_RECV`.
    PostRecv {
        /// Parsed request header.
        req: PostRecvReq,
        /// Interleaved `ib_uverbs_recv_wr` and `ib_uverbs_sge` bytes from the snapshot.
        payload: &'a [u8],
    },
    /// `IB_USER_VERBS_CMD_CREATE_SRQ`.
    CreateSrq {
        /// Parsed request fields.
        req: CreateSrqReq,
        /// Provider data.
        udata: Udata<'a>,
    },
    /// `IB_USER_VERBS_CMD_DESTROY_SRQ`.
    DestroySrq {
        /// User address of the response.
        response: u64,
        /// SRQ handle.
        srq_handle: u32,
    },
    /// `IB_USER_VERBS_CMD_POST_SRQ_RECV`.
    PostSrqRecv {
        /// Parsed request header.
        req: PostRecvReq,
        /// Interleaved `ib_uverbs_recv_wr` and `ib_uverbs_sge` bytes from the snapshot.
        payload: &'a [u8],
    },
    /// Extended write-ABI [`CMD_EX_REG_DMABUF_MR`].
    RegDmabufMr {
        /// User address of [`RegDmabufMrResp`].
        response: u64,
        /// Parsed request fields.
        req: RegDmabufMrReq,
        /// Provider data.
        udata: Udata<'a>,
    },
}

/// A decoded command with its core response length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteCmd<'a> {
    /// The command and its arguments.
    pub command: Command<'a>,
    /// Bytes of user response buffer for the core response, see [`response_copy`].
    pub core_out: usize,
}

fn take_hdr(src: &mut CopyOnceSlice<'_>) -> Result<CmdHdr, UverbsError> {
    let command = src.take_u32_le()?;
    let words = src.take_u32_le()?;
    Ok(CmdHdr {
        command,
        in_words: words as u16,
        out_words: (words >> 16) as u16,
    })
}

/// Copies a fixed request, as Linux `uverbs_request`: a short request is zero-extended,
/// and bytes past the struct must be zero or the command is `EOPNOTSUPP`.
fn take_request<const N: usize>(
    src: &mut CopyOnceSlice<'_>,
    core_in: usize,
) -> Result<[u8; N], UverbsError> {
    let bytes = src.take_bytes(core_in)?;
    let mut req = [0u8; N];
    let n = core_in.min(N);
    req[..n].copy_from_slice(&bytes[..n]);
    if bytes[n..].iter().any(|&b| b != 0) {
        return Err(UverbsError::OpNotSupp);
    }
    Ok(req)
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    let mut le = [0u8; 8];
    le.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(le)
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    let mut le = [0u8; 4];
    le.copy_from_slice(&b[off..off + 4]);
    u32::from_le_bytes(le)
}

/// Decodes one legacy uverbs `write(2)` from its kernel-owned snapshot `buf`.
///
/// Never reads outside `buf`, and every returned slice borrows from it.
pub fn decode_write(buf: &[u8]) -> Result<WriteCmd<'_>, UverbsError> {
    if buf.len() < CMD_HDR_SIZE {
        return Err(UverbsError::Inval);
    }
    let mut src = CopyOnceSlice::from_kernel_snapshot(buf);
    let hdr = take_hdr(&mut src)?;
    let m = method(hdr.command)?;
    if m.is_ex {
        let ex_bytes = src.take_bytes(EX_CMD_HDR_SIZE)?;
        let ex = ExCmdHdr {
            response: u64_at(ex_bytes, 0),
            provider_in_words: u16::from_le_bytes([ex_bytes[8], ex_bytes[9]]),
            provider_out_words: u16::from_le_bytes([ex_bytes[10], ex_bytes[11]]),
            cmd_hdr_reserved: u32_at(ex_bytes, 12),
        };
        let len = verify_ex(hdr, ex, buf.len(), m)?;
        if ex.response == 0 {
            return Err(UverbsError::Inval);
        }
        let b = take_request::<40>(&mut src, len.core_in)?;
        let udata = Udata {
            inbuf: src.take_bytes(len.driver_in)?,
            outlen: len.driver_out,
        };
        let fd = u32_at(&b, 28) as i32;
        let reserved = u32_at(&b, 36);
        if fd < 0 || reserved != 0 {
            return Err(UverbsError::Inval);
        }
        return Ok(WriteCmd {
            command: Command::RegDmabufMr {
                response: ex.response,
                req: RegDmabufMrReq {
                    offset: u64_at(&b, 0),
                    length: u64_at(&b, 8),
                    iova: u64_at(&b, 16),
                    pd_handle: u32_at(&b, 24),
                    fd,
                    access_flags: u32_at(&b, 32),
                    reserved,
                },
                udata,
            },
            core_out: len.core_out,
        });
    }
    let len = verify_legacy(hdr, buf.len(), m)?;
    let command = match hdr.command {
        CMD_GET_CONTEXT | CMD_ALLOC_PD => {
            let req = take_request::<8>(&mut src, len.core_in)?;
            let udata = Udata {
                inbuf: src.take_bytes(len.driver_in)?,
                outlen: len.driver_out,
            };
            let response = u64_at(&req, 0);
            if hdr.command == CMD_GET_CONTEXT {
                Command::GetContext { response, udata }
            } else {
                Command::AllocPd { response, udata }
            }
        }
        CMD_QUERY_DEVICE => Command::QueryDevice {
            response: u64_at(&take_request::<8>(&mut src, len.core_in)?, 0),
        },
        CMD_QUERY_PORT => {
            let req = take_request::<16>(&mut src, len.core_in)?;
            Command::QueryPort {
                response: u64_at(&req, 0),
                port_num: req[8],
            }
        }
        CMD_DEALLOC_PD => Command::DeallocPd {
            pd_handle: u32_at(&take_request::<4>(&mut src, len.core_in)?, 0),
        },
        CMD_REG_MR => {
            let b = take_request::<40>(&mut src, len.core_in)?;
            let udata = Udata {
                inbuf: src.take_bytes(len.driver_in)?,
                outlen: len.driver_out,
            };
            Command::RegMr {
                req: RegMrReq {
                    response: u64_at(&b, 0),
                    start: u64_at(&b, 8),
                    length: u64_at(&b, 16),
                    hca_va: u64_at(&b, 24),
                    pd_handle: u32_at(&b, 32),
                    access_flags: u32_at(&b, 36),
                },
                udata,
            }
        }
        CMD_DEREG_MR => Command::DeregMr {
            mr_handle: u32_at(&take_request::<4>(&mut src, len.core_in)?, 0),
        },
        CMD_CREATE_CQ => {
            let b = take_request::<32>(&mut src, len.core_in)?;
            let udata = Udata {
                inbuf: src.take_bytes(len.driver_in)?,
                outlen: len.driver_out,
            };
            Command::CreateCq {
                req: CreateCqReq {
                    response: u64_at(&b, 0),
                    user_handle: u64_at(&b, 8),
                    cqe: u32_at(&b, 16),
                    comp_vector: u32_at(&b, 20),
                    comp_channel: u32_at(&b, 24) as i32,
                    reserved: u32_at(&b, 28),
                },
                udata,
            }
        }
        CMD_DESTROY_CQ => {
            let b = take_request::<16>(&mut src, len.core_in)?;
            Command::DestroyCq {
                response: u64_at(&b, 0),
                cq_handle: u32_at(&b, 8),
            }
        }
        CMD_POLL_CQ => {
            let b = take_request::<16>(&mut src, len.core_in)?;
            Command::PollCq {
                response: u64_at(&b, 0),
                cq_handle: u32_at(&b, 8),
                ne: u32_at(&b, 12),
            }
        }
        CMD_CREATE_QP => {
            let b = take_request::<56>(&mut src, len.core_in)?;
            let udata = Udata {
                inbuf: src.take_bytes(len.driver_in)?,
                outlen: len.driver_out,
            };
            Command::CreateQp {
                req: CreateQpReq {
                    response: u64_at(&b, 0),
                    user_handle: u64_at(&b, 8),
                    pd_handle: u32_at(&b, 16),
                    send_cq_handle: u32_at(&b, 20),
                    recv_cq_handle: u32_at(&b, 24),
                    srq_handle: u32_at(&b, 28),
                    max_send_wr: u32_at(&b, 32),
                    max_recv_wr: u32_at(&b, 36),
                    max_send_sge: u32_at(&b, 40),
                    max_recv_sge: u32_at(&b, 44),
                    max_inline_data: u32_at(&b, 48),
                    sq_sig_all: b[52],
                    qp_type: b[53],
                    is_srq: b[54],
                    reserved: b[55],
                },
                udata,
            }
        }
        CMD_DESTROY_QP => {
            let b = take_request::<16>(&mut src, len.core_in)?;
            Command::DestroyQp {
                response: u64_at(&b, 0),
                qp_handle: u32_at(&b, 8),
            }
        }
        CMD_QUERY_QP => {
            let b = take_request::<16>(&mut src, len.core_in)?;
            let udata = Udata {
                inbuf: src.take_bytes(len.driver_in)?,
                outlen: len.driver_out,
            };
            Command::QueryQp {
                req: QueryQpReq {
                    response: u64_at(&b, 0),
                    qp_handle: u32_at(&b, 8),
                    attr_mask: u32_at(&b, 12),
                },
                udata,
            }
        }
        CMD_MODIFY_SRQ => {
            let b = take_request::<16>(&mut src, len.core_in)?;
            let udata = Udata {
                inbuf: src.take_bytes(len.driver_in)?,
                outlen: len.driver_out,
            };
            Command::ModifySrq {
                req: ModifySrqReq {
                    srq_handle: u32_at(&b, 0),
                    attr_mask: u32_at(&b, 4),
                    max_wr: u32_at(&b, 8),
                    srq_limit: u32_at(&b, 12),
                },
                udata,
            }
        }
        CMD_QUERY_SRQ => {
            let b = take_request::<16>(&mut src, len.core_in)?;
            let udata = Udata {
                inbuf: src.take_bytes(len.driver_in)?,
                outlen: len.driver_out,
            };
            Command::QuerySrq {
                req: QuerySrqReq {
                    response: u64_at(&b, 0),
                    srq_handle: u32_at(&b, 8),
                    reserved: u32_at(&b, 12),
                },
                udata,
            }
        }
        CMD_MODIFY_QP => {
            let b = take_request::<112>(&mut src, len.core_in)?;
            let udata = Udata {
                inbuf: src.take_bytes(len.driver_in)?,
                outlen: len.driver_out,
            };
            let take_dest = |slice: &[u8]| {
                let mut dgid = [0u8; 16];
                dgid.copy_from_slice(&slice[0..16]);
                QpDest {
                    dgid,
                    flow_label: u32_at(slice, 16),
                    dlid: u16::from_le_bytes([slice[20], slice[21]]),
                    reserved: u16::from_le_bytes([slice[22], slice[23]]),
                    sgid_index: slice[24],
                    hop_limit: slice[25],
                    traffic_class: slice[26],
                    sl: slice[27],
                    src_path_bits: slice[28],
                    static_rate: slice[29],
                    is_global: slice[30],
                    port_num: slice[31],
                }
            };
            Command::ModifyQp {
                req: ModifyQpReq {
                    dest: take_dest(&b[0..32]),
                    alt_dest: take_dest(&b[32..64]),
                    qp_handle: u32_at(&b, 64),
                    attr_mask: u32_at(&b, 68),
                    qkey: u32_at(&b, 72),
                    rq_psn: u32_at(&b, 76),
                    sq_psn: u32_at(&b, 80),
                    dest_qp_num: u32_at(&b, 84),
                    qp_access_flags: u32_at(&b, 88),
                    pkey_index: u16::from_le_bytes([b[92], b[93]]),
                    alt_pkey_index: u16::from_le_bytes([b[94], b[95]]),
                    qp_state: b[96],
                    cur_qp_state: b[97],
                    path_mtu: b[98],
                    path_mig_state: b[99],
                    en_sqd_async_notify: b[100],
                    max_rd_atomic: b[101],
                    max_dest_rd_atomic: b[102],
                    min_rnr_timer: b[103],
                    port_num: b[104],
                    timeout: b[105],
                    retry_cnt: b[106],
                    rnr_retry: b[107],
                    alt_port_num: b[108],
                    alt_timeout: b[109],
                    reserved: [b[110], b[111]],
                },
                udata,
            }
        }
        CMD_POST_RECV | CMD_POST_SRQ_RECV => {
            let b = src.take_bytes(24)?;
            let req = PostRecvReq {
                response: u64_at(b, 0),
                handle: u32_at(b, 8),
                wr_count: u32_at(b, 12),
                sge_count: u32_at(b, 16),
                wqe_size: u32_at(b, 20),
            };
            let payload_len = len.core_in - 24;
            let payload = src.take_bytes(payload_len)?;
            crate::loopback::validate_post_recv_layout(
                req.wr_count,
                req.sge_count,
                req.wqe_size,
                payload.len(),
            )?;
            if hdr.command == CMD_POST_RECV {
                Command::PostRecv { req, payload }
            } else {
                Command::PostSrqRecv { req, payload }
            }
        }
        CMD_CREATE_SRQ => {
            let b = take_request::<32>(&mut src, len.core_in)?;
            let udata = Udata {
                inbuf: src.take_bytes(len.driver_in)?,
                outlen: len.driver_out,
            };
            Command::CreateSrq {
                req: CreateSrqReq {
                    response: u64_at(&b, 0),
                    user_handle: u64_at(&b, 8),
                    pd_handle: u32_at(&b, 16),
                    max_wr: u32_at(&b, 20),
                    max_sge: u32_at(&b, 24),
                    srq_limit: u32_at(&b, 28),
                },
                udata,
            }
        }
        CMD_DESTROY_SRQ => {
            let b = take_request::<16>(&mut src, len.core_in)?;
            Command::DestroySrq {
                response: u64_at(&b, 0),
                srq_handle: u32_at(&b, 8),
            }
        }
        _ => {
            // CMD_POST_SEND: 24-byte header followed by interleaved WRs and SGEs.
            let b = src.take_bytes(24)?;
            let req = PostSendReq {
                response: u64_at(b, 0),
                qp_handle: u32_at(b, 8),
                wr_count: u32_at(b, 12),
                sge_count: u32_at(b, 16),
                wqe_size: u32_at(b, 20),
            };
            let payload_len = len.core_in - 24;
            let payload = src.take_bytes(payload_len)?;
            crate::loopback::validate_post_send_layout(
                req.wr_count,
                req.sge_count,
                req.wqe_size,
                payload.len(),
            )?;
            Command::PostSend { req, payload }
        }
    };
    Ok(WriteCmd {
        command,
        core_out: len.core_out,
    })
}

/// How a core response of `resp_len` bytes lands in a user buffer of `out_len` bytes, as
/// Linux `uverbs_response`: copy the overlap, then zero any extra user bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseCopy {
    /// Bytes of the response struct copied out.
    pub copy: usize,
    /// Bytes zeroed after it.
    pub zero: usize,
}

/// Plans a core response copy.
pub const fn response_copy(resp_len: usize, out_len: usize) -> ResponseCopy {
    if out_len < resp_len {
        ResponseCopy {
            copy: out_len,
            zero: 0,
        }
    } else {
        ResponseCopy {
            copy: resp_len,
            zero: out_len - resp_len,
        }
    }
}

struct Out<const N: usize> {
    buf: [u8; N],
    off: usize,
}

impl<const N: usize> Out<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            off: 0,
        }
    }

    fn put(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf[self.off..self.off + bytes.len()].copy_from_slice(bytes);
        self.off += bytes.len();
        self
    }

    fn finish(&self) -> [u8; N] {
        debug_assert_eq!(self.off, N);
        self.buf
    }
}

impl GetContextResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 8] {
        Out::<8>::new()
            .put(&self.async_fd.to_le_bytes())
            .put(&self.num_comp_vectors.to_le_bytes())
            .finish()
    }
}

impl AllocPdResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 4] {
        self.pd_handle.to_le_bytes()
    }
}

impl RegMrResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 12] {
        Out::<12>::new()
            .put(&self.mr_handle.to_le_bytes())
            .put(&self.lkey.to_le_bytes())
            .put(&self.rkey.to_le_bytes())
            .finish()
    }
}

impl RegDmabufMrResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 16] {
        Out::<16>::new()
            .put(&self.mr_handle.to_le_bytes())
            .put(&self.lkey.to_le_bytes())
            .put(&self.rkey.to_le_bytes())
            .put(&self.reserved.to_le_bytes())
            .finish()
    }
}

impl CreateCqResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 8] {
        Out::<8>::new()
            .put(&self.cq_handle.to_le_bytes())
            .put(&self.cqe.to_le_bytes())
            .finish()
    }
}

impl DestroyCqResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 8] {
        Out::<8>::new()
            .put(&self.comp_events_reported.to_le_bytes())
            .put(&self.async_events_reported.to_le_bytes())
            .finish()
    }
}

impl PollCqRespHdr {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 8] {
        Out::<8>::new()
            .put(&self.count.to_le_bytes())
            .put(&self.reserved.to_le_bytes())
            .finish()
    }
}

impl CreateQpResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 32] {
        Out::<32>::new()
            .put(&self.qp_handle.to_le_bytes())
            .put(&self.qpn.to_le_bytes())
            .put(&self.max_send_wr.to_le_bytes())
            .put(&self.max_recv_wr.to_le_bytes())
            .put(&self.max_send_sge.to_le_bytes())
            .put(&self.max_recv_sge.to_le_bytes())
            .put(&self.max_inline_data.to_le_bytes())
            .put(&self.reserved.to_le_bytes())
            .finish()
    }
}

impl DestroyQpResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 4] {
        self.events_reported.to_le_bytes()
    }
}

impl PostSendResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 4] {
        self.bad_wr.to_le_bytes()
    }
}

impl PostRecvResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 4] {
        self.bad_wr.to_le_bytes()
    }
}

impl CreateSrqResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 16] {
        Out::<16>::new()
            .put(&self.srq_handle.to_le_bytes())
            .put(&self.max_wr.to_le_bytes())
            .put(&self.max_sge.to_le_bytes())
            .put(&self.srqn.to_le_bytes())
            .finish()
    }
}

impl DestroySrqResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 4] {
        self.events_reported.to_le_bytes()
    }
}

impl QuerySrqResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 16] {
        Out::<16>::new()
            .put(&self.max_wr.to_le_bytes())
            .put(&self.max_sge.to_le_bytes())
            .put(&self.srq_limit.to_le_bytes())
            .put(&self.reserved.to_le_bytes())
            .finish()
    }
}

impl QueryQpResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 128] {
        let mut out = Out::<128>::new();
        for dest in [self.dest, self.alt_dest] {
            out.put(&dest.dgid)
                .put(&dest.flow_label.to_le_bytes())
                .put(&dest.dlid.to_le_bytes())
                .put(&dest.reserved.to_le_bytes())
                .put(&[
                    dest.sgid_index,
                    dest.hop_limit,
                    dest.traffic_class,
                    dest.sl,
                    dest.src_path_bits,
                    dest.static_rate,
                    dest.is_global,
                    dest.port_num,
                ]);
        }
        for v in [
            self.max_send_wr,
            self.max_recv_wr,
            self.max_send_sge,
            self.max_recv_sge,
            self.max_inline_data,
            self.qkey,
            self.rq_psn,
            self.sq_psn,
            self.dest_qp_num,
            self.qp_access_flags,
        ] {
            out.put(&v.to_le_bytes());
        }
        out.put(&self.pkey_index.to_le_bytes())
            .put(&self.alt_pkey_index.to_le_bytes())
            .put(&[
                self.qp_state,
                self.cur_qp_state,
                self.path_mtu,
                self.path_mig_state,
                self.sq_draining,
                self.max_rd_atomic,
                self.max_dest_rd_atomic,
                self.min_rnr_timer,
                self.port_num,
                self.timeout,
                self.retry_cnt,
                self.rnr_retry,
                self.alt_port_num,
                self.alt_timeout,
                self.sq_sig_all,
            ])
            .put(&self.reserved)
            .finish()
    }
}

impl QueryDeviceResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 176] {
        let mut out = Out::<176>::new();
        out.put(&self.fw_ver.to_le_bytes())
            .put(&self.node_guid.to_be_bytes())
            .put(&self.sys_image_guid.to_be_bytes())
            .put(&self.max_mr_size.to_le_bytes())
            .put(&self.page_size_cap.to_le_bytes());
        for v in [
            self.vendor_id,
            self.vendor_part_id,
            self.hw_ver,
            self.max_qp,
            self.max_qp_wr,
            self.device_cap_flags,
            self.max_sge,
            self.max_sge_rd,
            self.max_cq,
            self.max_cqe,
            self.max_mr,
            self.max_pd,
            self.max_qp_rd_atom,
            self.max_ee_rd_atom,
            self.max_res_rd_atom,
            self.max_qp_init_rd_atom,
            self.max_ee_init_rd_atom,
            self.atomic_cap,
            self.max_ee,
            self.max_rdd,
            self.max_mw,
            self.max_raw_ipv6_qp,
            self.max_raw_ethy_qp,
            self.max_mcast_grp,
            self.max_mcast_qp_attach,
            self.max_total_mcast_qp_attach,
            self.max_ah,
            self.max_fmr,
            self.max_map_per_fmr,
            self.max_srq,
            self.max_srq_wr,
            self.max_srq_sge,
        ] {
            out.put(&v.to_le_bytes());
        }
        out.put(&self.max_pkeys.to_le_bytes())
            .put(&[self.local_ca_ack_delay, self.phys_port_cnt])
            .put(&self.reserved)
            .finish()
    }
}

impl QueryPortResp {
    /// Wire encoding.
    pub fn encode(&self) -> [u8; 40] {
        let mut out = Out::<40>::new();
        for v in [
            self.port_cap_flags,
            self.max_msg_sz,
            self.bad_pkey_cntr,
            self.qkey_viol_cntr,
            self.gid_tbl_len,
        ] {
            out.put(&v.to_le_bytes());
        }
        for v in [self.pkey_tbl_len, self.lid, self.sm_lid] {
            out.put(&v.to_le_bytes());
        }
        out.put(&[
            self.state,
            self.max_mtu,
            self.active_mtu,
            self.lmc,
            self.max_vl_num,
            self.sm_sl,
            self.subnet_timeout,
            self.init_type_reply,
            self.active_width,
            self.active_speed,
            self.phys_state,
            self.link_layer,
            self.flags,
            self.reserved,
        ])
        .finish()
    }
}
