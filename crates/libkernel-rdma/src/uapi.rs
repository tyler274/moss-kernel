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
        }
    }
}

impl From<crate::RdmaError> for UverbsError {
    fn from(err: crate::RdmaError) -> Self {
        match err {
            crate::RdmaError::TableFull | crate::RdmaError::QuotaExceeded => Self::NoMem,
            crate::RdmaError::Busy => Self::Busy,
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
        return Err(UverbsError::OpNotSupp);
    }
    match command {
        CMD_GET_CONTEXT => Ok(legacy(8, 8, true)),
        CMD_QUERY_DEVICE => Ok(legacy(8, 176, false)),
        CMD_QUERY_PORT => Ok(legacy(16, 40, false)),
        CMD_ALLOC_PD => Ok(legacy(8, 4, true)),
        CMD_DEALLOC_PD => Ok(legacy(4, 0, false)),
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
        _ => Command::DeallocPd {
            pd_handle: u32_at(&take_request::<4>(&mut src, len.core_in)?, 0),
        },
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
