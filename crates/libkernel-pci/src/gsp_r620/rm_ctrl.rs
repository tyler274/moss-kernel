//! Pure-safe GSP-RM `GSP_RM_CONTROL` wire framing and RM handle/object
//! lifetime tracking (`RM_ALLOC` / `RM_FREE`).
//!
//! Zero `unsafe`, zero heap allocation (`no_std`), and zero `kani::assume`
//! formal verification harnesses. Layouts mirror the MIT-licensed
//! `NVIDIA/open-gpu-kernel-modules` headers (`rpc_gsp_rm_control_v03_00`).

use core::mem::{offset_of, size_of};

use super::{CallError, NV_OK};

/// `NV_VGPU_MSG_FUNCTION_GSP_RM_CONTROL`.
pub const NV_VGPU_MSG_FUNCTION_GSP_RM_CONTROL: u32 = 104;
/// Maximum `params` bytes accepted in one `GSP_RM_CONTROL` call.
pub const RM_CONTROL_MAX_PARAMS: usize = 4096;

/// Well-known `NV2080_CTRL_*` and `NV0073_CTRL_*` control command IDs.
pub mod ctrl {
    /// `NV2080_CTRL_CMD_GPU_GET_NAME_STRING`.
    pub const GPU_GET_NAME_STRING: u32 = 0x2080_0110;
    /// `NV2080_CTRL_CMD_FB_GET_INFO`.
    pub const FB_GET_INFO: u32 = 0x2080_1301;
    /// `NV0073_CTRL_CMD_SYSTEM_GET_SUPPORTED`.
    pub const DISP_GET_SUPPORTED: u32 = 0x0073_0101;
    /// `NV0073_CTRL_CMD_SYSTEM_GET_CONNECT_STATE`.
    pub const DISP_GET_CONNECT_STATE: u32 = 0x0073_0104;
    /// `NV0073_CTRL_CMD_SPECIFIC_GET_EDID_V2`.
    pub const DISP_GET_EDID_V2: u32 = 0x0073_021d;
}

/// `#[repr(C)]` mirror of `rpc_gsp_rm_control_v03_00` before `params[]`.
#[allow(dead_code)]
mod layout {
    #[repr(C)]
    pub struct RpcGspRmControl {
        pub h_client: u32,
        pub h_object: u32,
        pub cmd: u32,
        pub status: u32,
        pub params_size: u32,
        pub flags: u32,
    }
}

use layout::RpcGspRmControl;

const _: () = {
    assert!(size_of::<RpcGspRmControl>() == 24);
    assert!(offset_of!(RpcGspRmControl, h_client) == 0);
    assert!(offset_of!(RpcGspRmControl, h_object) == 4);
    assert!(offset_of!(RpcGspRmControl, cmd) == 8);
    assert!(offset_of!(RpcGspRmControl, status) == 12);
    assert!(offset_of!(RpcGspRmControl, params_size) == 16);
    assert!(offset_of!(RpcGspRmControl, flags) == 20);
};

/// Size of the `rpc_gsp_rm_control_v03_00` header before `params[]`.
pub const RM_CONTROL_HDR_SIZE: usize = size_of::<RpcGspRmControl>();

fn put32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn get32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(*buf[off..].first_chunk().expect("offset checked by caller"))
}

/// Decoded header of one `rpc_gsp_rm_control_v03_00` packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmControlHeader {
    /// Owning RM client handle.
    pub h_client: u32,
    /// Target RM object handle.
    pub h_object: u32,
    /// Control command ID (e.g. [`ctrl::DISP_GET_CONNECT_STATE`]).
    pub cmd: u32,
    /// Returned `NV_STATUS` (`0` = `NV_OK`).
    pub status: u32,
    /// Byte length of trailing `params[]`.
    pub params_size: u32,
    /// Command flags.
    pub flags: u32,
}

impl RmControlHeader {
    /// Encodes this header into `RM_CONTROL_HDR_SIZE` little-endian bytes.
    pub fn to_le_bytes(&self) -> [u8; RM_CONTROL_HDR_SIZE] {
        let mut out = [0u8; RM_CONTROL_HDR_SIZE];
        put32(
            &mut out,
            offset_of!(RpcGspRmControl, h_client),
            self.h_client,
        );
        put32(
            &mut out,
            offset_of!(RpcGspRmControl, h_object),
            self.h_object,
        );
        put32(&mut out, offset_of!(RpcGspRmControl, cmd), self.cmd);
        put32(&mut out, offset_of!(RpcGspRmControl, status), self.status);
        put32(
            &mut out,
            offset_of!(RpcGspRmControl, params_size),
            self.params_size,
        );
        put32(&mut out, offset_of!(RpcGspRmControl, flags), self.flags);
        out
    }

    /// Decodes a `rpc_gsp_rm_control_v03_00` header from `buf`.
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < RM_CONTROL_HDR_SIZE {
            return None;
        }
        Some(Self {
            h_client: get32(buf, offset_of!(RpcGspRmControl, h_client)),
            h_object: get32(buf, offset_of!(RpcGspRmControl, h_object)),
            cmd: get32(buf, offset_of!(RpcGspRmControl, cmd)),
            status: get32(buf, offset_of!(RpcGspRmControl, status)),
            params_size: get32(buf, offset_of!(RpcGspRmControl, params_size)),
            flags: get32(buf, offset_of!(RpcGspRmControl, flags)),
        })
    }
}

/// One typed `GSP_RM_CONTROL` command request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmControl<'a> {
    /// Owning RM client handle (`!= 0`).
    pub h_client: u32,
    /// Target RM object handle (`!= 0`).
    pub h_object: u32,
    /// Control command identifier.
    pub cmd: u32,
    /// Request flags.
    pub flags: u32,
    /// Serialized command parameters.
    pub params: &'a [u8],
}

impl<'a> RmControl<'a> {
    /// Encodes header + `params` into `out`, returning total bytes written.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<usize, CallError> {
        let function = NV_VGPU_MSG_FUNCTION_GSP_RM_CONTROL;
        if self.h_client == 0 || self.h_object == 0 || self.params.len() > RM_CONTROL_MAX_PARAMS {
            return Err(CallError::BadReply { function });
        }
        let total = RM_CONTROL_HDR_SIZE
            .checked_add(self.params.len())
            .ok_or(CallError::BadReply { function })?;
        if out.len() < total {
            return Err(CallError::BadReply { function });
        }
        let hdr = RmControlHeader {
            h_client: self.h_client,
            h_object: self.h_object,
            cmd: self.cmd,
            status: NV_OK,
            params_size: self.params.len() as u32,
            flags: self.flags,
        };
        out[..RM_CONTROL_HDR_SIZE].copy_from_slice(&hdr.to_le_bytes());
        out[RM_CONTROL_HDR_SIZE..total].copy_from_slice(self.params);
        Ok(total)
    }

    /// Validates an echoed `GSP_RM_CONTROL` reply, returning the returned
    /// parameter slice on `NV_OK`.
    pub fn check_reply<'r>(&self, reply: &'r [u8]) -> Result<&'r [u8], CallError> {
        let function = NV_VGPU_MSG_FUNCTION_GSP_RM_CONTROL;
        let Some(hdr) = RmControlHeader::decode(reply) else {
            return Err(CallError::BadReply { function });
        };
        if hdr.h_client != self.h_client || hdr.h_object != self.h_object || hdr.cmd != self.cmd {
            return Err(CallError::BadReply { function });
        }
        if hdr.status != NV_OK {
            return Err(CallError::Status {
                function,
                status: hdr.status,
            });
        }
        let params_len = hdr.params_size as usize;
        let end = RM_CONTROL_HDR_SIZE
            .checked_add(params_len)
            .ok_or(CallError::BadReply { function })?;
        if params_len > RM_CONTROL_MAX_PARAMS || end > reply.len() {
            return Err(CallError::BadReply { function });
        }
        Ok(&reply[RM_CONTROL_HDR_SIZE..end])
    }
}

/// One live RM object entry inside [`RmObjectTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmObjectEntry {
    /// Owning client handle (`h_root`).
    pub h_client: u32,
    /// Parent object handle (`0` only for a root `NV01_ROOT` client).
    pub h_parent: u32,
    /// Unique object handle (`!= 0`).
    pub h_object: u32,
    /// RM class ID (e.g. `0x0000`, `0x0080`, `0x2080`, `0x0073`).
    pub h_class: u32,
}

/// Errors returned by [`RmObjectTable`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RmObjectError {
    /// Zero client or object handle is invalid.
    ZeroHandle,
    /// Handle already exists under the owning client.
    DuplicateHandle,
    /// Parent handle does not exist under the owning client.
    InvalidParent,
    /// Object cannot be freed while child objects still reference it.
    HasChildren,
    /// Object handle was not found under the owning client.
    NotFound,
    /// Table capacity exhausted.
    TableFull,
}

/// Fixed-capacity pure-safe RM object hierarchy table enforcing unique handles,
/// valid parent links, and fail-closed parent-free protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmObjectTable<const MAX_HANDLES: usize> {
    slots: [Option<RmObjectEntry>; MAX_HANDLES],
    count: usize,
}

impl<const MAX_HANDLES: usize> Default for RmObjectTable<MAX_HANDLES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_HANDLES: usize> RmObjectTable<MAX_HANDLES> {
    /// Creates an empty RM object table.
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_HANDLES],
            count: 0,
        }
    }

    /// Number of live objects tracked.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` when no RM objects are registered.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Looks up `(h_client, h_object)`.
    pub const fn get(&self, h_client: u32, h_object: u32) -> Option<RmObjectEntry> {
        let mut i = 0;
        while i < MAX_HANDLES {
            if let Some(e) = self.slots[i]
                && e.h_client == h_client
                && e.h_object == h_object
            {
                return Some(e);
            }
            i += 1;
        }
        None
    }

    /// Registers a newly allocated RM object (`RM_ALLOC`).
    ///
    /// A root object (`h_parent == 0`) requires `h_object == h_client`.
    /// Every non-root object requires `(h_client, h_parent)` to already exist.
    pub const fn alloc(
        &mut self,
        h_client: u32,
        h_parent: u32,
        h_object: u32,
        h_class: u32,
    ) -> Result<(), RmObjectError> {
        if h_client == 0 || h_object == 0 {
            return Err(RmObjectError::ZeroHandle);
        }
        if h_parent == 0 {
            if h_object != h_client {
                return Err(RmObjectError::InvalidParent);
            }
        } else if self.get(h_client, h_parent).is_none() {
            return Err(RmObjectError::InvalidParent);
        }
        if self.get(h_client, h_object).is_some() {
            return Err(RmObjectError::DuplicateHandle);
        }
        let mut free_idx = None;
        let mut i = 0;
        while i < MAX_HANDLES {
            if self.slots[i].is_none() {
                free_idx = Some(i);
                break;
            }
            i += 1;
        }
        let Some(idx) = free_idx else {
            return Err(RmObjectError::TableFull);
        };
        self.slots[idx] = Some(RmObjectEntry {
            h_client,
            h_parent,
            h_object,
            h_class,
        });
        self.count += 1;
        Ok(())
    }

    /// Returns `true` when `(h_client, h_object)` is currently registered.
    pub const fn has_object(&self, h_client: u32, h_object: u32) -> bool {
        self.get(h_client, h_object).is_some()
    }

    /// Counts direct children of `(h_client, h_parent)`.
    pub const fn child_count(&self, h_client: u32, h_parent: u32) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < MAX_HANDLES {
            if let Some(e) = self.slots[i]
                && e.h_client == h_client
                && e.h_parent == h_parent
            {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Counts all live objects owned by `h_client`.
    pub const fn client_count(&self, h_client: u32) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < MAX_HANDLES {
            if let Some(e) = self.slots[i]
                && e.h_client == h_client
            {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Frees every leaf object owned by `h_client` repeatedly until the whole
    /// client tree is empty, returning the number of objects released.
    /// Guarantees zero leaked handles under any finite DAG depth.
    pub const fn free_client_subtree(&mut self, h_client: u32) -> usize {
        let mut freed = 0;
        let mut pass = 0;
        while pass < MAX_HANDLES {
            let mut progress = false;
            let mut i = 0;
            while i < MAX_HANDLES {
                if let Some(e) = self.slots[i]
                    && e.h_client == h_client
                    && self.child_count(h_client, e.h_object) == 0
                {
                    self.slots[i] = None;
                    self.count -= 1;
                    freed += 1;
                    progress = true;
                }
                i += 1;
            }
            if !progress {
                break;
            }
            pass += 1;
        }
        freed
    }

    /// Frees an existing RM object (`RM_FREE`), failing closed if any child
    /// object still names it as `h_parent`.
    pub const fn free(&mut self, h_client: u32, h_object: u32) -> Result<(), RmObjectError> {
        if h_client == 0 || h_object == 0 {
            return Err(RmObjectError::ZeroHandle);
        }
        let mut target = None;
        let mut i = 0;
        while i < MAX_HANDLES {
            if let Some(e) = self.slots[i]
                && e.h_client == h_client
            {
                if e.h_parent == h_object {
                    return Err(RmObjectError::HasChildren);
                }
                if e.h_object == h_object {
                    target = Some(i);
                }
            }
            i += 1;
        }
        let Some(idx) = target else {
            return Err(RmObjectError::NotFound);
        };
        self.slots[idx] = None;
        self.count -= 1;
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn rm_ctrl_encode_decode_header_bounds() {
        let h_client: u32 = kani::any();
        let h_object: u32 = kani::any();
        let cmd: u32 = kani::any();
        let flags: u32 = kani::any();
        let params: [u8; 4] = kani::any();
        let req = RmControl {
            h_client,
            h_object,
            cmd,
            flags,
            params: &params,
        };
        let mut wire = [0u8; RM_CONTROL_HDR_SIZE + 4];
        if let Ok(n) = req.encode_into(&mut wire) {
            assert_eq!(n, RM_CONTROL_HDR_SIZE + 4);
            assert!(h_client != 0 && h_object != 0);
            let Ok(out) = req.check_reply(&wire[..n]) else {
                panic!("echoed RM_CONTROL reply must succeed");
            };
            assert_eq!(out.len(), params.len());
            assert_eq!(out[0], params[0]);
            assert_eq!(out[1], params[1]);
            assert_eq!(out[2], params[2]);
            assert_eq!(out[3], params[3]);
            let trunc = (params[0] as usize) % RM_CONTROL_HDR_SIZE;
            assert!(RmControlHeader::decode(&wire[..trunc]).is_none());
        } else {
            assert!(h_client == 0 || h_object == 0);
        }
    }

    #[kani::proof]
    fn rm_object_table_prevents_parent_free_and_duplicates() {
        let mut tbl = RmObjectTable::<4>::new();
        let c: u32 = kani::any();
        let d: u32 = kani::any();
        let cls: u32 = kani::any();
        if tbl.alloc(c, 0, c, 0x0000).is_ok() {
            assert!(c != 0);
            assert_eq!(
                tbl.alloc(c, 0, c, 0x0000),
                Err(RmObjectError::DuplicateHandle)
            );
            if tbl.alloc(c, c, d, cls).is_ok() {
                assert!(d != 0 && d != c);
                assert_eq!(tbl.free(c, c), Err(RmObjectError::HasChildren));
                assert!(tbl.free(c, d).is_ok());
                assert!(tbl.free(c, c).is_ok());
                assert!(tbl.is_empty());
            }
        }
    }

    #[kani::proof]
    fn rm_object_table_subtree_free_leaks_zero() {
        let mut tbl = RmObjectTable::<3>::new();
        let c: u32 = kani::any();
        let d: u32 = kani::any();
        let s: u32 = kani::any();
        if tbl.alloc(c, 0, c, 0x0000).is_ok() {
            let _ = tbl.alloc(c, c, d, 0x0080);
            let _ = tbl.alloc(c, d, s, 0x2080);
            let before = tbl.client_count(c);
            let freed = tbl.free_client_subtree(c);
            assert_eq!(freed, before);
            assert_eq!(tbl.client_count(c), 0);
            assert!(tbl.is_empty());
        }
    }
}
