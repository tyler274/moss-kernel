//! Linux 7.2 `sys_bpf(2)` UAPI envelope (`common_attrs`), command decoding, map types,
//! and shared error codes (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! # Extensible attribute contract
//! Follows Linux's `copy_struct_from_user` / extensible-`uattr` rule:
//! - Callers passing a buffer shorter than the known struct size have trailing fields
//!   zero-extended.
//! - Callers passing a buffer larger than the known struct size are accepted **only** if
//!   every trailing byte beyond the known size is zero; any non-zero extension byte is
//!   rejected with [`BpfError::TooBig`] (`-E2BIG`).

use core::fmt;

/// Maximum accepted byte size for a single `bpf_attr` or `common_attrs` buffer.
pub const MAX_BPF_ATTR_SIZE: usize = 4096;
/// Maximum accepted `log_size` for verifier/stream diagnostic buffers (16 MiB).
pub const MAX_BPF_LOG_SIZE: u32 = 16 * 1024 * 1024;
/// Base v1 byte size of [`BpfCommonAttr`] (`log_buf`, `log_size`, `log_level`, `log_true_size`, `flags`).
pub const BPF_COMMON_ATTR_SIZE_V1: usize = 24;
/// Minimum byte length of `BPF_MAP_CREATE` attributes we parse.
pub const BPF_MAP_CREATE_ATTR_SIZE_V1: usize = 72;
/// Base v1 byte size of `BPF_MAP_{LOOKUP,UPDATE,DELETE}_ELEM` / `BPF_MAP_GET_NEXT_KEY` attributes.
pub const BPF_MAP_ELEM_ATTR_SIZE_V1: usize = 32;
/// Base v1 byte size of `BPF_PROG_LOAD` attributes (`prog_type`..=`attach_prog_fd`).
pub const BPF_PROG_LOAD_ATTR_SIZE_V1: usize = 80;
/// Base v1 byte size of `BPF_TOKEN_CREATE` attributes (`flags`, `bpffs_fd`).
pub const BPF_TOKEN_CREATE_ATTR_SIZE_V1: usize = 8;
/// Base v1 byte size of `BPF_LINK_CREATE` attributes (`prog_fd`..=`target_btf_id`).
pub const BPF_LINK_CREATE_ATTR_SIZE_V1: usize = 24;
/// Base v1 byte size of `BPF_OBJ_PIN` / `BPF_OBJ_GET` attributes.
pub const BPF_OBJ_ATTR_SIZE_V1: usize = 24;
/// Base v1 byte size of `BPF_PROG_RUN` (`BPF_PROG_TEST_RUN`) attributes.
pub const BPF_PROG_TEST_RUN_ATTR_SIZE_V1: usize = 64;
/// Base v1 byte size of `BPF_PROG_STREAM_READ_BY_FD` attributes.
pub const BPF_PROG_STREAM_READ_ATTR_SIZE_V1: usize = 24;
/// Base v1 byte size of Linux 7.4 `BPF_PROG_STREAM_OPEN` attributes (`prog_fd`, `stream_id`, `flags`).
pub const BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1: usize = 12;
/// Linux 7.4 `BPF_PROG_STREAM_OPEN` flag: non-blocking stream FD (`BPF_F_STREAM_NONBLOCK`).
pub const BPF_F_STREAM_NONBLOCK: u32 = 1 << 0;
/// Maximum single `BPF_PROG_STREAM_READ_BY_FD` read length (64 KiB).
pub const MAX_BPF_STREAM_READ_LEN: u32 = 64 * 1024;
/// Linux `BPF_PROG_TYPE_STRUCT_OPS` discriminant (`27`, used by `sched_ext`).
pub const BPF_PROG_TYPE_STRUCT_OPS: u32 = 27;
/// Linux `BPF_PROG_TYPE_LSM` discriminant (`29`).
pub const BPF_PROG_TYPE_LSM: u32 = 29;
/// Maximum time slice budget allowed for `sched_ext` `struct_ops` dispatch (100 ms).
pub const MAX_SCX_SLICE_NS: u64 = 100_000_000;
/// Bitmask of recognized `sched_ext` `struct_ops` flags (`0` in v1).
pub const SCX_OPS_KNOWN_FLAGS: u64 = 0;
/// Maximum input/output data buffer size accepted by `BPF_PROG_TEST_RUN` (64 KiB).
pub const MAX_BPF_TEST_RUN_DATA_SIZE: u32 = 64 * 1024;
/// Maximum input/output context buffer size accepted by `BPF_PROG_TEST_RUN` (4 KiB).
pub const MAX_BPF_TEST_RUN_CTX_SIZE: u32 = 4096;
/// Maximum iteration count accepted by `BPF_PROG_TEST_RUN`.
pub const MAX_BPF_TEST_RUN_REPEAT: u32 = 1024;
/// Maximum number of 8-byte eBPF instructions accepted in a single `BPF_PROG_LOAD`.
pub const MAX_BPF_PROG_INSNS: u32 = 16_384;
/// Fixed object name length (`BPF_OBJ_NAME_LEN`).
pub const BPF_OBJ_NAME_LEN: usize = 16;

/// Log level bitmask accepted in [`BpfCommonAttr::log_level`].
pub const BPF_LOG_LEVEL_MASK: u32 = 0x7;

/// Update flags: create new element or update existing (`BPF_ANY`).
pub const BPF_ANY: u64 = 0;
/// Update flags: fail if element already exists (`BPF_NOEXIST`).
pub const BPF_NOEXIST: u64 = 1;
/// Update flags: fail if element does not exist (`BPF_EXIST`).
pub const BPF_EXIST: u64 = 2;

/// Map flag: disable preallocation (`BPF_F_NO_PREALLOC`).
pub const BPF_F_NO_PREALLOC: u32 = 1 << 0;
/// Map flag: read-only from BPF program (`BPF_F_RDONLY_PROG`).
pub const BPF_F_RDONLY_PROG: u32 = 1 << 7;
/// Map flag: write-only from BPF program (`BPF_F_WRONLY_PROG`).
pub const BPF_F_WRONLY_PROG: u32 = 1 << 8;
/// Map flag: map is `mmap`-able (`BPF_F_MMAPABLE`).
pub const BPF_F_MMAPABLE: u32 = 1 << 10;
/// Linux 7.4 map flag: send `SIGSEGV` instead of inserting a page on arena fault (`BPF_F_SEGV_ON_FAULT`).
pub const BPF_F_SEGV_ON_FAULT: u32 = 1 << 17;
/// Linux 7.4 map flag: do not translate kernel `bpf_arena` pointers to user pointers (`BPF_F_NO_USER_CONV`).
pub const BPF_F_NO_USER_CONV: u32 = 1 << 18;
/// Linux 7.4 map flag: enable BPF ringbuf overwrite mode (`BPF_F_RB_OVERWRITE`).
pub const BPF_F_RB_OVERWRITE: u32 = 1 << 19;
// Note: Linux v7.4 (`include/uapi/linux/bpf.h` at tag `v7.4` / `87b69755cfd3`)
// does not define a `BPF_F_ARENA_SCALAR` flag; unknown map flag bits remain
// rejected fail-closed by `BPF_MAP_FLAGS_KNOWN_MASK`.

/// Bitmask of map flags currently recognized by `libkernel-bpf`.
pub const BPF_MAP_FLAGS_KNOWN_MASK: u32 =
    BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG | BPF_F_WRONLY_PROG | BPF_F_MMAPABLE;

/// Shared error type for `sys_bpf` UAPI, maps, arena, `bpffs`, and `bpf_stream`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfError {
    /// Invalid argument or malformed attribute (`-EINVAL`).
    InvalidArg,
    /// Quota or physical backing memory exhausted (`-ENOMEM`).
    NoMem,
    /// Key, path, or object not found (`-ENOENT`).
    NoEnt,
    /// Key or pin path already exists (`-EEXIST`).
    Exist,
    /// Operation not supported for this map/object type (`-EOPNOTSUPP`).
    NotSupp,
    /// Syscall sub-command not yet implemented (`-ENOSYS`).
    NoSys,
    /// Extensible attribute has non-zero unknown tail bytes or exceeds limits (`-E2BIG`).
    TooBig,
    /// Resource currently busy or pinned/held (`-EBUSY`).
    Busy,
    /// Ring buffer temporarily empty or full (`-EAGAIN`).
    Again,
    /// Insufficient capacity or ring space (`-ENOSPC`).
    NoSpace,
    /// Bad file descriptor or object ID (`-EBADF`).
    BadFd,
    /// Operation not permitted (`-EPERM`).
    Perm,
    /// Out-of-bounds offset or invalid address access (`-EFAULT`).
    Fault,
    /// Pin path or object name exceeds limit (`-ENAMETOOLONG`).
    NameTooLong,
    /// Arithmetic overflow during sizing or accounting (`-EOVERFLOW`).
    Overflow,
}

impl BpfError {
    /// Convert this error into its negative Linux `errno` value.
    #[inline]
    pub const fn to_errno(self) -> i32 {
        match self {
            Self::InvalidArg => -22,
            Self::NoMem => -12,
            Self::NoEnt => -2,
            Self::Exist => -17,
            Self::NotSupp => -95,
            Self::NoSys => -38,
            Self::TooBig => -7,
            Self::Busy => -16,
            Self::Again => -11,
            Self::NoSpace => -28,
            Self::BadFd => -9,
            Self::Perm => -1,
            Self::Fault => -14,
            Self::NameTooLong => -36,
            Self::Overflow => -75,
        }
    }
}

impl fmt::Display for BpfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bpf error (errno {})", self.to_errno())
    }
}

/// Core `sys_bpf(2)` command discriminants matching Linux `uapi/linux/bpf.h`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfCmd {
    /// `BPF_MAP_CREATE` (0).
    MapCreate = 0,
    /// `BPF_MAP_LOOKUP_ELEM` (1).
    MapLookupElem = 1,
    /// `BPF_MAP_UPDATE_ELEM` (2).
    MapUpdateElem = 2,
    /// `BPF_MAP_DELETE_ELEM` (3).
    MapDeleteElem = 3,
    /// `BPF_MAP_GET_NEXT_KEY` (4).
    MapGetNextKey = 4,
    /// `BPF_PROG_LOAD` (5).
    ProgLoad = 5,
    /// `BPF_OBJ_PIN` (6).
    ObjPin = 6,
    /// `BPF_OBJ_GET` (7).
    ObjGet = 7,
    /// `BPF_PROG_RUN` / `BPF_PROG_TEST_RUN` (10).
    ProgRun = 10,
    /// `BPF_LINK_CREATE` (28).
    LinkCreate = 28,
    /// `BPF_TOKEN_CREATE` (36).
    TokenCreate = 36,
    /// `BPF_PROG_STREAM_READ_BY_FD` (37, Linux v7.4 `enum bpf_cmd`).
    ProgStreamReadByFd = 37,
    /// `BPF_PROG_STREAM_OPEN` (39, Linux v7.4 `enum bpf_cmd`).
    ProgStreamOpen = 39,
}

impl BpfCmd {
    /// Decode a raw `cmd` integer passed to `sys_bpf(2)`.
    #[inline]
    pub const fn from_raw(raw: u32) -> Result<Self, BpfError> {
        match raw {
            0 => Ok(Self::MapCreate),
            1 => Ok(Self::MapLookupElem),
            2 => Ok(Self::MapUpdateElem),
            3 => Ok(Self::MapDeleteElem),
            4 => Ok(Self::MapGetNextKey),
            5 => Ok(Self::ProgLoad),
            6 => Ok(Self::ObjPin),
            7 => Ok(Self::ObjGet),
            10 => Ok(Self::ProgRun),
            28 => Ok(Self::LinkCreate),
            36 => Ok(Self::TokenCreate),
            37 => Ok(Self::ProgStreamReadByFd),
            39 => Ok(Self::ProgStreamOpen),
            _ => Err(BpfError::InvalidArg),
        }
    }
}

/// Supported BPF map types matching Linux `uapi/linux/bpf.h` discriminants.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfMapType {
    /// `BPF_MAP_TYPE_HASH` (1).
    Hash = 1,
    /// `BPF_MAP_TYPE_ARRAY` (2).
    Array = 2,
    /// `BPF_MAP_TYPE_PERCPU_HASH` (5).
    PercpuHash = 5,
    /// `BPF_MAP_TYPE_PERCPU_ARRAY` (6).
    PercpuArray = 6,
    /// `BPF_MAP_TYPE_LRU_HASH` (9).
    LruHash = 9,
    /// `BPF_MAP_TYPE_LRU_PERCPU_HASH` (10).
    LruPercpuHash = 10,
    /// `BPF_MAP_TYPE_LPM_TRIE` (11).
    LpmTrie = 11,
    /// `BPF_MAP_TYPE_DEVMAP` (14).
    DevMap = 14,
    /// `BPF_MAP_TYPE_SOCKMAP` (15).
    SockMap = 15,
    /// `BPF_MAP_TYPE_XSKMAP` (17).
    XskMap = 17,
    /// `BPF_MAP_TYPE_SK_STORAGE` (24).
    SkStorage = 24,
    /// `BPF_MAP_TYPE_RINGBUF` (27).
    RingBuf = 27,
    /// `BPF_MAP_TYPE_INODE_STORAGE` (28).
    InodeStorage = 28,
    /// `BPF_MAP_TYPE_TASK_STORAGE` (29).
    TaskStorage = 29,
    /// `BPF_MAP_TYPE_USER_RINGBUF` (30).
    UserRingBuf = 30,
    /// `BPF_MAP_TYPE_ARENA` (33).
    Arena = 33,
}

impl BpfMapType {
    /// Decode a raw `map_type` integer.
    #[inline]
    pub const fn from_raw(raw: u32) -> Result<Self, BpfError> {
        match raw {
            1 => Ok(Self::Hash),
            2 => Ok(Self::Array),
            5 => Ok(Self::PercpuHash),
            6 => Ok(Self::PercpuArray),
            9 => Ok(Self::LruHash),
            10 => Ok(Self::LruPercpuHash),
            11 => Ok(Self::LpmTrie),
            14 => Ok(Self::DevMap),
            15 => Ok(Self::SockMap),
            17 => Ok(Self::XskMap),
            24 => Ok(Self::SkStorage),
            27 => Ok(Self::RingBuf),
            28 => Ok(Self::InodeStorage),
            29 => Ok(Self::TaskStorage),
            30 => Ok(Self::UserRingBuf),
            33 => Ok(Self::Arena),
            _ => Err(BpfError::InvalidArg),
        }
    }

    /// True when this map stores an independent value slot per logical CPU.
    #[inline]
    pub const fn is_percpu(self) -> bool {
        matches!(
            self,
            Self::PercpuHash | Self::PercpuArray | Self::LruPercpuHash
        )
    }

    /// True when this map is a local-storage map keyed by a kernel object ID.
    #[inline]
    pub const fn is_local_storage(self) -> bool {
        matches!(
            self,
            Self::TaskStorage | Self::InodeStorage | Self::SkStorage
        )
    }

    /// True when this map is a ring buffer (`RINGBUF` or `USER_RINGBUF`).
    #[inline]
    pub const fn is_ringbuf(self) -> bool {
        matches!(self, Self::RingBuf | Self::UserRingBuf)
    }
}

/// Validates an extensible Linux `bpf_attr` / `common_attrs` byte buffer.
///
/// Rejects buffers larger than [`MAX_BPF_ATTR_SIZE`] with [`BpfError::InvalidArg`] and
/// rejects any non-zero trailing byte past `known_size` with [`BpfError::TooBig`] (`-E2BIG`).
/// Returns the active prefix `&raw[..raw.len().min(known_size)]`.
#[inline]
pub fn validate_extensible_attr(raw: &[u8], known_size: usize) -> Result<&[u8], BpfError> {
    if raw.len() > MAX_BPF_ATTR_SIZE {
        return Err(BpfError::InvalidArg);
    }
    if raw.len() > known_size && raw[known_size..].iter().any(|&b| b != 0) {
        return Err(BpfError::TooBig);
    }
    let end = if raw.len() < known_size {
        raw.len()
    } else {
        known_size
    };
    Ok(&raw[..end])
}

#[inline]
fn read_u32_le_zero_ext(buf: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    if off < buf.len() {
        let avail = buf.len() - off;
        let take = if avail < 4 { avail } else { 4 };
        b[..take].copy_from_slice(&buf[off..off + take]);
    }
    u32::from_le_bytes(b)
}

#[inline]
fn read_u64_le_zero_ext(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    if off < buf.len() {
        let avail = buf.len() - off;
        let take = if avail < 8 { avail } else { 8 };
        b[..take].copy_from_slice(&buf[off..off + take]);
    }
    u64::from_le_bytes(b)
}

/// Linux 7.2 `common_attrs` extensible syscall envelope (`struct bpf_common_attr`).
///
/// Carries cross-command diagnostic log parameters and reserved v1 flags.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BpfCommonAttr {
    /// Userspace pointer to diagnostic log buffer (`0` when unused).
    pub log_buf: u64,
    /// Byte length of `log_buf` (`0` when `log_buf == 0`).
    pub log_size: u32,
    /// Requested log verbosity bitmask (must fit [`BPF_LOG_LEVEL_MASK`]).
    pub log_level: u32,
    /// Output field filled with full log byte length (must be `0` on syscall entry).
    pub log_true_size: u32,
    /// Reserved extension flags (must be `0` in v1).
    pub flags: u32,
}

impl BpfCommonAttr {
    /// Decode and validate a versioned `common_attrs` byte buffer.
    ///
    /// Shorter buffers are zero-extended; longer buffers must carry only zeros beyond
    /// [`BPF_COMMON_ATTR_SIZE_V1`].
    pub fn decode(raw: &[u8]) -> Result<Self, BpfError> {
        let prefix = validate_extensible_attr(raw, BPF_COMMON_ATTR_SIZE_V1)?;
        let attr = Self {
            log_buf: read_u64_le_zero_ext(prefix, 0),
            log_size: read_u32_le_zero_ext(prefix, 8),
            log_level: read_u32_le_zero_ext(prefix, 12),
            log_true_size: read_u32_le_zero_ext(prefix, 16),
            flags: read_u32_le_zero_ext(prefix, 20),
        };
        attr.validate()?;
        Ok(attr)
    }

    /// Encode this envelope into its 24-byte little-endian v1 wire representation.
    pub const fn encode_le(&self) -> [u8; BPF_COMMON_ATTR_SIZE_V1] {
        let mut out = [0u8; BPF_COMMON_ATTR_SIZE_V1];
        let b0 = self.log_buf.to_le_bytes();
        let b1 = self.log_size.to_le_bytes();
        let b2 = self.log_level.to_le_bytes();
        let b3 = self.log_true_size.to_le_bytes();
        let b4 = self.flags.to_le_bytes();
        let mut i = 0;
        while i < 8 {
            out[i] = b0[i];
            i += 1;
        }
        let mut i = 0;
        while i < 4 {
            out[8 + i] = b1[i];
            out[12 + i] = b2[i];
            out[16 + i] = b3[i];
            out[20 + i] = b4[i];
            i += 1;
        }
        out
    }

    /// Validate v1 invariants on log buffer pairing, verbosity mask, and reserved fields.
    pub const fn validate(&self) -> Result<(), BpfError> {
        if self.flags != 0 || self.log_true_size != 0 {
            return Err(BpfError::InvalidArg);
        }
        if (self.log_level & !BPF_LOG_LEVEL_MASK) != 0 {
            return Err(BpfError::InvalidArg);
        }
        if self.log_size > MAX_BPF_LOG_SIZE {
            return Err(BpfError::InvalidArg);
        }
        if (self.log_buf == 0) != (self.log_size == 0) {
            return Err(BpfError::InvalidArg);
        }
        if self.log_level != 0 && self.log_buf == 0 {
            return Err(BpfError::InvalidArg);
        }
        Ok(())
    }
}

/// Decoded `BPF_MAP_CREATE` attribute prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfMapCreateAttr {
    /// Map kind discriminant.
    pub map_type: BpfMapType,
    /// Key size in bytes.
    pub key_size: u32,
    /// Value size in bytes.
    pub value_size: u32,
    /// Maximum entries (or ring capacity in bytes / arena pages depending on map type).
    pub max_entries: u32,
    /// Map creation flag bits (`BPF_F_*`).
    pub map_flags: u32,
    /// Optional NUMA node hint (0 when unset).
    pub numa_node: u32,
    /// Optional map-specific extra field (e.g. arena page count hint or flags).
    pub map_extra: u64,
    /// NUL-terminated map name (`BPF_OBJ_NAME_LEN` bytes).
    pub map_name: [u8; BPF_OBJ_NAME_LEN],
}

impl BpfMapCreateAttr {
    /// Decode and validate a `BPF_MAP_CREATE` attribute buffer.
    ///
    /// Wire offsets follow the Moss v1 ABI slice:
    /// - `0..4`: `map_type` (`u32`)
    /// - `4..8`: `key_size` (`u32`)
    /// - `8..12`: `value_size` (`u32`)
    /// - `12..16`: `max_entries` (`u32`)
    /// - `16..20`: `map_flags` (`u32`)
    /// - `20..24`: `inner_map_fd` (`u32`, must be 0)
    /// - `24..28`: `numa_node` (`u32`)
    /// - `28..44`: `map_name` (`[u8; 16]`)
    /// - `44..48`: `map_ifindex` (`u32`, must be 0)
    /// - `48..64`: reserved zeros (`16` bytes)
    /// - `64..72`: `map_extra` (`u64`)
    pub fn decode(raw: &[u8]) -> Result<Self, BpfError> {
        let prefix = validate_extensible_attr(raw, BPF_MAP_CREATE_ATTR_SIZE_V1)?;
        let map_type = BpfMapType::from_raw(read_u32_le_zero_ext(prefix, 0))?;
        let key_size = read_u32_le_zero_ext(prefix, 4);
        let value_size = read_u32_le_zero_ext(prefix, 8);
        let max_entries = read_u32_le_zero_ext(prefix, 12);
        let map_flags = read_u32_le_zero_ext(prefix, 16);
        let inner_map_fd = read_u32_le_zero_ext(prefix, 20);
        let numa_node = read_u32_le_zero_ext(prefix, 24);
        let mut map_name = [0u8; BPF_OBJ_NAME_LEN];
        if prefix.len() > 28 {
            let avail = prefix.len() - 28;
            let take = if avail < BPF_OBJ_NAME_LEN {
                avail
            } else {
                BPF_OBJ_NAME_LEN
            };
            map_name[..take].copy_from_slice(&prefix[28..28 + take]);
        }
        let map_ifindex = read_u32_le_zero_ext(prefix, 44);
        let map_extra = read_u64_le_zero_ext(prefix, 64);

        if inner_map_fd != 0 || map_ifindex != 0 {
            return Err(BpfError::InvalidArg);
        }
        if (map_flags & !BPF_MAP_FLAGS_KNOWN_MASK) != 0 {
            return Err(BpfError::InvalidArg);
        }
        if (map_flags & BPF_F_RDONLY_PROG) != 0 && (map_flags & BPF_F_WRONLY_PROG) != 0 {
            return Err(BpfError::InvalidArg);
        }
        // Reserved bytes 48..64 must be zero.
        let rsv_start = 48;
        let rsv_end = 64.min(prefix.len());
        if rsv_start < rsv_end && prefix[rsv_start..rsv_end].iter().any(|&b| b != 0) {
            return Err(BpfError::InvalidArg);
        }

        Ok(Self {
            map_type,
            key_size,
            value_size,
            max_entries,
            map_flags,
            numa_node,
            map_extra,
            map_name,
        })
    }

    /// Encode this attribute into a 72-byte little-endian buffer.
    pub const fn encode_le(&self) -> [u8; BPF_MAP_CREATE_ATTR_SIZE_V1] {
        let mut out = [0u8; BPF_MAP_CREATE_ATTR_SIZE_V1];
        let mt = (self.map_type as u32).to_le_bytes();
        let ks = self.key_size.to_le_bytes();
        let vs = self.value_size.to_le_bytes();
        let me = self.max_entries.to_le_bytes();
        let mf = self.map_flags.to_le_bytes();
        let nn = self.numa_node.to_le_bytes();
        let ex = self.map_extra.to_le_bytes();
        let mut i = 0;
        while i < 4 {
            out[i] = mt[i];
            out[4 + i] = ks[i];
            out[8 + i] = vs[i];
            out[12 + i] = me[i];
            out[16 + i] = mf[i];
            out[24 + i] = nn[i];
            i += 1;
        }
        let mut i = 0;
        while i < BPF_OBJ_NAME_LEN {
            out[28 + i] = self.map_name[i];
            i += 1;
        }
        let mut i = 0;
        while i < 8 {
            out[64 + i] = ex[i];
            i += 1;
        }
        out
    }
}

/// Validated `sys_bpf(2)` syscall request envelope pairing command and `common_attrs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfSyscallRequest {
    /// Decoded command discriminant.
    pub cmd: BpfCmd,
    /// Validated `attr` byte length.
    pub attr_size: usize,
    /// Validated Linux 7.2 `common_attrs` envelope.
    pub common: BpfCommonAttr,
}

impl BpfSyscallRequest {
    /// Decode a raw `sys_bpf(cmd, attr, size)` call together with an optional `common_attrs` slice.
    pub fn decode(cmd: u32, attr_size: usize, common_raw: &[u8]) -> Result<Self, BpfError> {
        let cmd = BpfCmd::from_raw(cmd)?;
        if attr_size > MAX_BPF_ATTR_SIZE {
            return Err(BpfError::InvalidArg);
        }
        let common = BpfCommonAttr::decode(common_raw)?;
        Ok(Self {
            cmd,
            attr_size,
            common,
        })
    }
}

/// Decoded `BPF_MAP_{LOOKUP,UPDATE,DELETE}_ELEM` and `BPF_MAP_GET_NEXT_KEY` attribute prefix.
///
/// Matches Linux `uapi/linux/bpf.h` layout:
/// - `0..4`: `map_fd` (`u32`)
/// - `4..8`: padding (must be `0`)
/// - `8..16`: `key` (`u64` user pointer)
/// - `16..24`: `value_or_next_key` (`u64` user pointer)
/// - `24..32`: `flags` (`u64`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfMapElemAttr {
    /// Target BPF map file descriptor.
    pub map_fd: u32,
    /// Userspace pointer to key bytes (`0` allowed only for `BPF_MAP_GET_NEXT_KEY`).
    pub key: u64,
    /// Userspace pointer to value or `next_key` buffer (`0` required for `BPF_MAP_DELETE_ELEM`).
    pub value_or_next_key: u64,
    /// Operation flags (`BPF_ANY` / `BPF_NOEXIST` / `BPF_EXIST` for update; `0` otherwise).
    pub flags: u64,
}

impl BpfMapElemAttr {
    fn decode_raw(raw: &[u8]) -> Result<Self, BpfError> {
        let prefix = validate_extensible_attr(raw, BPF_MAP_ELEM_ATTR_SIZE_V1)?;
        let map_fd = read_u32_le_zero_ext(prefix, 0);
        let pad = read_u32_le_zero_ext(prefix, 4);
        let key = read_u64_le_zero_ext(prefix, 8);
        let value_or_next_key = read_u64_le_zero_ext(prefix, 16);
        let flags = read_u64_le_zero_ext(prefix, 24);
        if pad != 0 {
            return Err(BpfError::InvalidArg);
        }
        Ok(Self {
            map_fd,
            key,
            value_or_next_key,
            flags,
        })
    }

    /// Decode and validate attributes for `BPF_MAP_LOOKUP_ELEM`.
    pub fn decode_lookup(raw: &[u8]) -> Result<Self, BpfError> {
        let attr = Self::decode_raw(raw)?;
        if attr.key == 0 || attr.value_or_next_key == 0 || attr.flags != 0 {
            return Err(BpfError::InvalidArg);
        }
        Ok(attr)
    }

    /// Decode and validate attributes for `BPF_MAP_UPDATE_ELEM`.
    pub fn decode_update(raw: &[u8]) -> Result<Self, BpfError> {
        let attr = Self::decode_raw(raw)?;
        if attr.key == 0
            || attr.value_or_next_key == 0
            || !matches!(attr.flags, BPF_ANY | BPF_NOEXIST | BPF_EXIST)
        {
            return Err(BpfError::InvalidArg);
        }
        Ok(attr)
    }

    /// Decode and validate attributes for `BPF_MAP_DELETE_ELEM`.
    pub fn decode_delete(raw: &[u8]) -> Result<Self, BpfError> {
        let attr = Self::decode_raw(raw)?;
        if attr.key == 0 || attr.value_or_next_key != 0 || attr.flags != 0 {
            return Err(BpfError::InvalidArg);
        }
        Ok(attr)
    }

    /// Decode and validate attributes for `BPF_MAP_GET_NEXT_KEY`.
    pub fn decode_get_next_key(raw: &[u8]) -> Result<Self, BpfError> {
        let attr = Self::decode_raw(raw)?;
        if attr.value_or_next_key == 0 || attr.flags != 0 {
            return Err(BpfError::InvalidArg);
        }
        Ok(attr)
    }

    /// Encode this attribute into its 32-byte little-endian v1 wire representation.
    pub const fn encode_le(&self) -> [u8; BPF_MAP_ELEM_ATTR_SIZE_V1] {
        let mut out = [0u8; BPF_MAP_ELEM_ATTR_SIZE_V1];
        let fd = self.map_fd.to_le_bytes();
        let k = self.key.to_le_bytes();
        let v = self.value_or_next_key.to_le_bytes();
        let f = self.flags.to_le_bytes();
        let mut i = 0;
        while i < 4 {
            out[i] = fd[i];
            i += 1;
        }
        let mut i = 0;
        while i < 8 {
            out[8 + i] = k[i];
            out[16 + i] = v[i];
            out[24 + i] = f[i];
            i += 1;
        }
        out
    }
}

/// Decoded `BPF_PROG_LOAD` attribute prefix (`80` bytes).
///
/// Wire offsets match Linux `uapi/linux/bpf.h`:
/// - `0..4`: `prog_type` (`u32`)
/// - `4..8`: `insn_cnt` (`u32`)
/// - `8..16`: `insns` (`u64` user pointer)
/// - `16..24`: `license` (`u64` user pointer)
/// - `24..28`: `log_level` (`u32`)
/// - `28..32`: `log_size` (`u32`)
/// - `32..40`: `log_buf` (`u64` user pointer)
/// - `40..44`: `kern_version` (`u32`)
/// - `44..48`: `prog_flags` (`u32`, must be `0` in v1)
/// - `48..64`: `prog_name` (`[u8; 16]`)
/// - `64..68`: `prog_ifindex` (`u32`, must be `0` in v1)
/// - `68..72`: `expected_attach_type` (`u32`)
/// - `72..76`: `attach_btf_id` (`u32`)
/// - `76..80`: `attach_prog_fd` (`u32`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfProgLoadAttr {
    /// Linux `enum bpf_prog_type` discriminant.
    pub prog_type: u32,
    /// Number of 8-byte eBPF instructions (`1..=MAX_BPF_PROG_INSNS`).
    pub insn_cnt: u32,
    /// Userspace pointer to instruction array.
    pub insns: u64,
    /// Userspace pointer to NUL-terminated license string (`0` if omitted).
    pub license: u64,
    /// Verifier log verbosity bitmask (must fit [`BPF_LOG_LEVEL_MASK`]).
    pub log_level: u32,
    /// Verifier log buffer length in bytes (`0` when `log_buf == 0`).
    pub log_size: u32,
    /// Userspace pointer to verifier log buffer (`0` when unused).
    pub log_buf: u64,
    /// Target kernel version hint.
    pub kern_version: u32,
    /// Program load flags (must be `0` in v1).
    pub prog_flags: u32,
    /// NUL-terminated program name (`BPF_OBJ_NAME_LEN` bytes).
    pub prog_name: [u8; BPF_OBJ_NAME_LEN],
    /// Optional network interface index (must be `0` in v1).
    pub prog_ifindex: u32,
    /// Expected attach type discriminant.
    pub expected_attach_type: u32,
    /// Optional attach BTF type ID.
    pub attach_btf_id: u32,
    /// Optional attach target program FD.
    pub attach_prog_fd: u32,
}

impl BpfProgLoadAttr {
    /// Decode and validate a `BPF_PROG_LOAD` attribute buffer.
    pub fn decode(raw: &[u8]) -> Result<Self, BpfError> {
        let prefix = validate_extensible_attr(raw, BPF_PROG_LOAD_ATTR_SIZE_V1)?;
        let prog_type = read_u32_le_zero_ext(prefix, 0);
        let insn_cnt = read_u32_le_zero_ext(prefix, 4);
        let insns = read_u64_le_zero_ext(prefix, 8);
        let license = read_u64_le_zero_ext(prefix, 16);
        let log_level = read_u32_le_zero_ext(prefix, 24);
        let log_size = read_u32_le_zero_ext(prefix, 28);
        let log_buf = read_u64_le_zero_ext(prefix, 32);
        let kern_version = read_u32_le_zero_ext(prefix, 40);
        let prog_flags = read_u32_le_zero_ext(prefix, 44);
        let mut prog_name = [0u8; BPF_OBJ_NAME_LEN];
        if prefix.len() > 48 {
            let avail = prefix.len() - 48;
            let take = if avail < BPF_OBJ_NAME_LEN {
                avail
            } else {
                BPF_OBJ_NAME_LEN
            };
            prog_name[..take].copy_from_slice(&prefix[48..48 + take]);
        }
        let prog_ifindex = read_u32_le_zero_ext(prefix, 64);
        let expected_attach_type = read_u32_le_zero_ext(prefix, 68);
        let attach_btf_id = read_u32_le_zero_ext(prefix, 72);
        let attach_prog_fd = read_u32_le_zero_ext(prefix, 76);

        let attr = Self {
            prog_type,
            insn_cnt,
            insns,
            license,
            log_level,
            log_size,
            log_buf,
            kern_version,
            prog_flags,
            prog_name,
            prog_ifindex,
            expected_attach_type,
            attach_btf_id,
            attach_prog_fd,
        };
        attr.validate()?;
        Ok(attr)
    }

    /// Validate v1 `BPF_PROG_LOAD` invariants.
    pub const fn validate(&self) -> Result<(), BpfError> {
        if self.insn_cnt == 0 || self.insn_cnt > MAX_BPF_PROG_INSNS || self.insns == 0 {
            return Err(BpfError::InvalidArg);
        }
        if self.prog_flags != 0 || self.prog_ifindex != 0 {
            return Err(BpfError::InvalidArg);
        }
        if (self.log_level & !BPF_LOG_LEVEL_MASK) != 0 {
            return Err(BpfError::InvalidArg);
        }
        if self.log_size > MAX_BPF_LOG_SIZE {
            return Err(BpfError::InvalidArg);
        }
        if (self.log_buf == 0) != (self.log_size == 0) {
            return Err(BpfError::InvalidArg);
        }
        if self.log_level != 0 && self.log_buf == 0 {
            return Err(BpfError::InvalidArg);
        }
        Ok(())
    }

    /// Encode this attribute into its 80-byte little-endian v1 wire representation.
    pub const fn encode_le(&self) -> [u8; BPF_PROG_LOAD_ATTR_SIZE_V1] {
        let mut out = [0u8; BPF_PROG_LOAD_ATTR_SIZE_V1];
        let pt = self.prog_type.to_le_bytes();
        let ic = self.insn_cnt.to_le_bytes();
        let ins = self.insns.to_le_bytes();
        let lic = self.license.to_le_bytes();
        let ll = self.log_level.to_le_bytes();
        let ls = self.log_size.to_le_bytes();
        let lb = self.log_buf.to_le_bytes();
        let kv = self.kern_version.to_le_bytes();
        let pf = self.prog_flags.to_le_bytes();
        let pi = self.prog_ifindex.to_le_bytes();
        let eat = self.expected_attach_type.to_le_bytes();
        let btf = self.attach_btf_id.to_le_bytes();
        let apf = self.attach_prog_fd.to_le_bytes();
        let mut i = 0;
        while i < 4 {
            out[i] = pt[i];
            out[4 + i] = ic[i];
            out[24 + i] = ll[i];
            out[28 + i] = ls[i];
            out[40 + i] = kv[i];
            out[44 + i] = pf[i];
            out[64 + i] = pi[i];
            out[68 + i] = eat[i];
            out[72 + i] = btf[i];
            out[76 + i] = apf[i];
            i += 1;
        }
        let mut i = 0;
        while i < 8 {
            out[8 + i] = ins[i];
            out[16 + i] = lic[i];
            out[32 + i] = lb[i];
            i += 1;
        }
        let mut i = 0;
        while i < BPF_OBJ_NAME_LEN {
            out[48 + i] = self.prog_name[i];
            i += 1;
        }
        out
    }
}

/// Decoded `BPF_TOKEN_CREATE` attribute prefix (`8` bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfTokenCreateAttr {
    /// Reserved flags (must be `0` in v1).
    pub flags: u32,
    /// `bpffs` mount or parent token file descriptor.
    pub bpffs_fd: u32,
}

impl BpfTokenCreateAttr {
    /// Decode and validate a `BPF_TOKEN_CREATE` attribute buffer.
    pub fn decode(raw: &[u8]) -> Result<Self, BpfError> {
        let prefix = validate_extensible_attr(raw, BPF_TOKEN_CREATE_ATTR_SIZE_V1)?;
        let flags = read_u32_le_zero_ext(prefix, 0);
        let bpffs_fd = read_u32_le_zero_ext(prefix, 4);
        if flags != 0 {
            return Err(BpfError::InvalidArg);
        }
        Ok(Self { flags, bpffs_fd })
    }

    /// Encode this attribute into its 8-byte little-endian v1 wire representation.
    pub const fn encode_le(&self) -> [u8; BPF_TOKEN_CREATE_ATTR_SIZE_V1] {
        let mut out = [0u8; BPF_TOKEN_CREATE_ATTR_SIZE_V1];
        let f = self.flags.to_le_bytes();
        let fd = self.bpffs_fd.to_le_bytes();
        let mut i = 0;
        while i < 4 {
            out[i] = f[i];
            out[4 + i] = fd[i];
            i += 1;
        }
        out
    }
}

/// Decoded `BPF_LINK_CREATE` attribute prefix (`24` bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfLinkCreateAttr {
    /// Verified BPF program file descriptor.
    pub prog_fd: u32,
    /// Target object FD (or `ifindex` for net hooks).
    pub target_fd: u32,
    /// Linux `enum bpf_attach_type` discriminant.
    pub attach_type: u32,
    /// Link flags (must be `0` in v1).
    pub flags: u32,
    /// Optional target BTF type ID (`0` when unset).
    pub target_btf_id: u32,
}

impl BpfLinkCreateAttr {
    /// Decode and validate a `BPF_LINK_CREATE` attribute buffer.
    pub fn decode(raw: &[u8]) -> Result<Self, BpfError> {
        let prefix = validate_extensible_attr(raw, BPF_LINK_CREATE_ATTR_SIZE_V1)?;
        let prog_fd = read_u32_le_zero_ext(prefix, 0);
        let target_fd = read_u32_le_zero_ext(prefix, 4);
        let attach_type = read_u32_le_zero_ext(prefix, 8);
        let flags = read_u32_le_zero_ext(prefix, 12);
        let target_btf_id = read_u32_le_zero_ext(prefix, 16);
        let pad = read_u32_le_zero_ext(prefix, 20);
        if flags != 0 || pad != 0 {
            return Err(BpfError::InvalidArg);
        }
        Ok(Self {
            prog_fd,
            target_fd,
            attach_type,
            flags,
            target_btf_id,
        })
    }

    /// Encode this attribute into its 24-byte little-endian v1 wire representation.
    pub const fn encode_le(&self) -> [u8; BPF_LINK_CREATE_ATTR_SIZE_V1] {
        let mut out = [0u8; BPF_LINK_CREATE_ATTR_SIZE_V1];
        let pf = self.prog_fd.to_le_bytes();
        let tf = self.target_fd.to_le_bytes();
        let at = self.attach_type.to_le_bytes();
        let fl = self.flags.to_le_bytes();
        let btf = self.target_btf_id.to_le_bytes();
        let mut i = 0;
        while i < 4 {
            out[i] = pf[i];
            out[4 + i] = tf[i];
            out[8 + i] = at[i];
            out[12 + i] = fl[i];
            out[16 + i] = btf[i];
            i += 1;
        }
        out
    }
}

/// Decoded `BPF_OBJ_PIN` / `BPF_OBJ_GET` attribute prefix (`24` bytes).
///
/// Matches Linux `uapi/linux/bpf.h`:
/// - `0..8`: `pathname` (`u64` user pointer to NUL-terminated path)
/// - `8..12`: `bpf_fd` (`u32`, target object FD for `PIN`; must be `0` for `GET`)
/// - `12..16`: `file_flags` (`u32`, must be `0` in v1)
/// - `16..20`: `path_fd` (`i32`, must be `0` in v1)
/// - `20..24`: padding (`u32`, must be `0`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfObjAttr {
    /// Userspace pointer to NUL-terminated `bpffs` path string.
    pub pathname: u64,
    /// Object FD to pin (`0` required for `BPF_OBJ_GET`).
    pub bpf_fd: u32,
    /// Open/pin flags (must be `0` in v1).
    pub file_flags: u32,
    /// Directory FD hint (must be `0` in v1).
    pub path_fd: i32,
}

impl BpfObjAttr {
    fn decode_raw(raw: &[u8]) -> Result<Self, BpfError> {
        let prefix = validate_extensible_attr(raw, BPF_OBJ_ATTR_SIZE_V1)?;
        let pathname = read_u64_le_zero_ext(prefix, 0);
        let bpf_fd = read_u32_le_zero_ext(prefix, 8);
        let file_flags = read_u32_le_zero_ext(prefix, 12);
        let path_fd = read_u32_le_zero_ext(prefix, 16) as i32;
        let pad = read_u32_le_zero_ext(prefix, 20);
        if pathname == 0 || file_flags != 0 || path_fd != 0 || pad != 0 {
            return Err(BpfError::InvalidArg);
        }
        Ok(Self {
            pathname,
            bpf_fd,
            file_flags,
            path_fd,
        })
    }

    /// Decode and validate attributes for `BPF_OBJ_PIN`.
    pub fn decode_pin(raw: &[u8]) -> Result<Self, BpfError> {
        Self::decode_raw(raw)
    }

    /// Decode and validate attributes for `BPF_OBJ_GET`.
    pub fn decode_get(raw: &[u8]) -> Result<Self, BpfError> {
        let attr = Self::decode_raw(raw)?;
        if attr.bpf_fd != 0 {
            return Err(BpfError::InvalidArg);
        }
        Ok(attr)
    }

    /// Encode this attribute into its 24-byte little-endian v1 wire representation.
    pub const fn encode_le(&self) -> [u8; BPF_OBJ_ATTR_SIZE_V1] {
        let mut out = [0u8; BPF_OBJ_ATTR_SIZE_V1];
        let pn = self.pathname.to_le_bytes();
        let fd = self.bpf_fd.to_le_bytes();
        let ff = self.file_flags.to_le_bytes();
        let pfd = self.path_fd.to_le_bytes();
        let mut i = 0;
        while i < 8 {
            out[i] = pn[i];
            i += 1;
        }
        let mut i = 0;
        while i < 4 {
            out[8 + i] = fd[i];
            out[12 + i] = ff[i];
            out[16 + i] = pfd[i];
            i += 1;
        }
        out
    }
}

/// Decoded `BPF_PROG_RUN` (`BPF_PROG_TEST_RUN`) attribute prefix (`64` bytes).
///
/// Wire offsets match Linux `uapi/linux/bpf.h`:
/// - `0..4`: `prog_fd` (`u32`)
/// - `4..8`: `retval` (`u32`, out)
/// - `8..12`: `data_size_in` (`u32`)
/// - `12..16`: `data_size_out` (`u32`)
/// - `16..24`: `data_in` (`u64`)
/// - `24..32`: `data_out` (`u64`)
/// - `32..36`: `repeat` (`u32`)
/// - `36..40`: `duration` (`u32`, out)
/// - `40..44`: `ctx_size_in` (`u32`)
/// - `44..48`: `ctx_size_out` (`u32`)
/// - `48..56`: `ctx_in` (`u64`)
/// - `56..64`: `ctx_out` (`u64`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfProgTestRunAttr {
    /// Verified BPF program FD to execute.
    pub prog_fd: u32,
    /// Output return value (`R0` low 32 bits).
    pub retval: u32,
    /// Byte length of input packet/data buffer.
    pub data_size_in: u32,
    /// Byte length of output packet/data buffer.
    pub data_size_out: u32,
    /// Userspace pointer to input packet/data buffer.
    pub data_in: u64,
    /// Userspace pointer to output packet/data buffer.
    pub data_out: u64,
    /// Execution repeat count (`0` means `1`; capped at [`MAX_BPF_TEST_RUN_REPEAT`]).
    pub repeat: u32,
    /// Output execution duration in nanoseconds.
    pub duration: u32,
    /// Byte length of input context buffer.
    pub ctx_size_in: u32,
    /// Byte length of output context buffer.
    pub ctx_size_out: u32,
    /// Userspace pointer to input context buffer.
    pub ctx_in: u64,
    /// Userspace pointer to output context buffer.
    pub ctx_out: u64,
}

impl BpfProgTestRunAttr {
    /// Decode and validate a `BPF_PROG_RUN` (`BPF_PROG_TEST_RUN`) attribute buffer.
    pub fn decode(raw: &[u8]) -> Result<Self, BpfError> {
        let prefix = validate_extensible_attr(raw, BPF_PROG_TEST_RUN_ATTR_SIZE_V1)?;
        let attr = Self {
            prog_fd: read_u32_le_zero_ext(prefix, 0),
            retval: read_u32_le_zero_ext(prefix, 4),
            data_size_in: read_u32_le_zero_ext(prefix, 8),
            data_size_out: read_u32_le_zero_ext(prefix, 12),
            data_in: read_u64_le_zero_ext(prefix, 16),
            data_out: read_u64_le_zero_ext(prefix, 24),
            repeat: read_u32_le_zero_ext(prefix, 32),
            duration: read_u32_le_zero_ext(prefix, 36),
            ctx_size_in: read_u32_le_zero_ext(prefix, 40),
            ctx_size_out: read_u32_le_zero_ext(prefix, 44),
            ctx_in: read_u64_le_zero_ext(prefix, 48),
            ctx_out: read_u64_le_zero_ext(prefix, 56),
        };
        attr.validate()?;
        Ok(attr)
    }

    /// Validate v1 `BPF_PROG_TEST_RUN` buffer pairing and size/repeat bounds.
    pub const fn validate(&self) -> Result<(), BpfError> {
        if self.data_size_in > MAX_BPF_TEST_RUN_DATA_SIZE
            || self.data_size_out > MAX_BPF_TEST_RUN_DATA_SIZE
            || self.ctx_size_in > MAX_BPF_TEST_RUN_CTX_SIZE
            || self.ctx_size_out > MAX_BPF_TEST_RUN_CTX_SIZE
            || self.repeat > MAX_BPF_TEST_RUN_REPEAT
        {
            return Err(BpfError::InvalidArg);
        }
        if (self.data_in == 0) != (self.data_size_in == 0)
            || (self.data_out == 0) != (self.data_size_out == 0)
            || (self.ctx_in == 0) != (self.ctx_size_in == 0)
            || (self.ctx_out == 0) != (self.ctx_size_out == 0)
        {
            return Err(BpfError::InvalidArg);
        }
        Ok(())
    }

    /// Effective iteration count (`1` when `repeat == 0`).
    #[inline]
    pub const fn effective_repeat(&self) -> u32 {
        if self.repeat == 0 { 1 } else { self.repeat }
    }

    /// Encode this attribute into its 64-byte little-endian v1 wire representation.
    pub const fn encode_le(&self) -> [u8; BPF_PROG_TEST_RUN_ATTR_SIZE_V1] {
        let mut out = [0u8; BPF_PROG_TEST_RUN_ATTR_SIZE_V1];
        let pfd = self.prog_fd.to_le_bytes();
        let rv = self.retval.to_le_bytes();
        let dsi = self.data_size_in.to_le_bytes();
        let dso = self.data_size_out.to_le_bytes();
        let di = self.data_in.to_le_bytes();
        let dout = self.data_out.to_le_bytes();
        let rep = self.repeat.to_le_bytes();
        let dur = self.duration.to_le_bytes();
        let csi = self.ctx_size_in.to_le_bytes();
        let cso = self.ctx_size_out.to_le_bytes();
        let ci = self.ctx_in.to_le_bytes();
        let cout = self.ctx_out.to_le_bytes();
        let mut i = 0;
        while i < 4 {
            out[i] = pfd[i];
            out[4 + i] = rv[i];
            out[8 + i] = dsi[i];
            out[12 + i] = dso[i];
            out[32 + i] = rep[i];
            out[36 + i] = dur[i];
            out[40 + i] = csi[i];
            out[44 + i] = cso[i];
            i += 1;
        }
        let mut i = 0;
        while i < 8 {
            out[16 + i] = di[i];
            out[24 + i] = dout[i];
            out[48 + i] = ci[i];
            out[56 + i] = cout[i];
            i += 1;
        }
        out
    }
}

/// Decoded `BPF_PROG_STREAM_READ_BY_FD` attribute prefix (`24` bytes).
///
/// Layout:
/// - `0..4`: `stream_id` (`u32`: `BPF_STREAM_STDOUT = 1` or `BPF_STREAM_STDERR = 2`)
/// - `4..8`: `prog_fd` (`u32`)
/// - `8..12`: `len` (`u32`, capped to [`MAX_BPF_STREAM_READ_LEN`])
/// - `12..16`: `flags` (`u32`, must be `0` in v1)
/// - `16..24`: `stream_buf` (`u64` user pointer; non-null iff `len > 0`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfProgStreamReadAttr {
    /// Target stream identifier (`1` stdout, `2` stderr).
    pub stream_id: u32,
    /// Verified BPF program FD owning the stream pair.
    pub prog_fd: u32,
    /// Requested maximum read byte count.
    pub len: u32,
    /// Reserved flags (must be `0` in v1).
    pub flags: u32,
    /// Userspace destination buffer pointer (`0` iff `len == 0`).
    pub stream_buf: u64,
}

impl BpfProgStreamReadAttr {
    /// Decode and validate a `BPF_PROG_STREAM_READ_BY_FD` attribute buffer.
    pub fn decode(raw: &[u8]) -> Result<Self, BpfError> {
        let prefix = validate_extensible_attr(raw, BPF_PROG_STREAM_READ_ATTR_SIZE_V1)?;
        let attr = Self {
            stream_id: read_u32_le_zero_ext(prefix, 0),
            prog_fd: read_u32_le_zero_ext(prefix, 4),
            len: read_u32_le_zero_ext(prefix, 8),
            flags: read_u32_le_zero_ext(prefix, 12),
            stream_buf: read_u64_le_zero_ext(prefix, 16),
        };
        attr.validate()?;
        Ok(attr)
    }

    /// Validate v1 stream-read invariants (`stream_id`, `flags`, length cap, pointer pairing).
    pub const fn validate(&self) -> Result<(), BpfError> {
        if self.stream_id != 1 && self.stream_id != 2 {
            return Err(BpfError::InvalidArg);
        }
        if self.flags != 0 || self.len > MAX_BPF_STREAM_READ_LEN {
            return Err(BpfError::InvalidArg);
        }
        if (self.stream_buf == 0) != (self.len == 0) {
            return Err(BpfError::InvalidArg);
        }
        Ok(())
    }

    /// Encode this attribute into its 24-byte little-endian v1 wire representation.
    pub const fn encode_le(&self) -> [u8; BPF_PROG_STREAM_READ_ATTR_SIZE_V1] {
        let mut out = [0u8; BPF_PROG_STREAM_READ_ATTR_SIZE_V1];
        let sid = self.stream_id.to_le_bytes();
        let pfd = self.prog_fd.to_le_bytes();
        let len = self.len.to_le_bytes();
        let fl = self.flags.to_le_bytes();
        let buf = self.stream_buf.to_le_bytes();
        let mut i = 0;
        while i < 4 {
            out[i] = sid[i];
            out[4 + i] = pfd[i];
            out[8 + i] = len[i];
            out[12 + i] = fl[i];
            i += 1;
        }
        let mut i = 0;
        while i < 8 {
            out[16 + i] = buf[i];
            i += 1;
        }
        out
    }
}

/// Decoded Linux v7.4 `BPF_PROG_STREAM_OPEN` attribute prefix (`12` bytes).
///
/// Layout matching `include/uapi/linux/bpf.h` (`prog_stream_open`):
/// - `0..4`: `prog_fd` (`u32`)
/// - `4..8`: `stream_id` (`u32`: `1` stdout or `2` stderr)
/// - `8..12`: `flags` (`u32`: subset of [`BPF_F_STREAM_NONBLOCK`])
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfProgStreamOpenAttr {
    /// Verified BPF program FD owning the stream pair.
    pub prog_fd: u32,
    /// Target stream identifier (`1` stdout, `2` stderr).
    pub stream_id: u32,
    /// Stream open flags (only [`BPF_F_STREAM_NONBLOCK`] is recognized).
    pub flags: u32,
}

impl BpfProgStreamOpenAttr {
    /// Decode and validate a `BPF_PROG_STREAM_OPEN` attribute buffer.
    pub fn decode(raw: &[u8]) -> Result<Self, BpfError> {
        let prefix = validate_extensible_attr(raw, BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1)?;
        let attr = Self {
            prog_fd: read_u32_le_zero_ext(prefix, 0),
            stream_id: read_u32_le_zero_ext(prefix, 4),
            flags: read_u32_le_zero_ext(prefix, 8),
        };
        attr.validate()?;
        Ok(attr)
    }

    /// Validate `stream_id` and recognized `flags` bits fail-closed.
    pub const fn validate(&self) -> Result<(), BpfError> {
        if self.stream_id != 1 && self.stream_id != 2 {
            return Err(BpfError::InvalidArg);
        }
        if (self.flags & !BPF_F_STREAM_NONBLOCK) != 0 {
            return Err(BpfError::InvalidArg);
        }
        Ok(())
    }

    /// Encode this attribute into its 12-byte little-endian v1 wire representation.
    pub const fn encode_le(&self) -> [u8; BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1] {
        let mut out = [0u8; BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1];
        let pfd = self.prog_fd.to_le_bytes();
        let sid = self.stream_id.to_le_bytes();
        let fl = self.flags.to_le_bytes();
        let mut i = 0;
        while i < 4 {
            out[i] = pfd[i];
            out[4 + i] = sid[i];
            out[8 + i] = fl[i];
            i += 1;
        }
        out
    }
}

/// Request envelope checking `sched_ext` (`BPF_PROG_TYPE_STRUCT_OPS`) `RT-M3` isolation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScxDispatchRequest {
    /// Bitmask of CPUs dedicated to hard-RT isolated tasks (`RT-M3`).
    pub rt_isolated_mask: u64,
    /// Bitmask of target CPUs the `sched_ext` program attempts to dispatch onto.
    pub target_cpu_mask: u64,
    /// Requested dispatch slice budget in nanoseconds.
    pub slice_ns: u64,
    /// `sched_ext` `struct_ops` flags (`0` in v1).
    pub ops_flags: u64,
}

/// Fail-closed `RT-M3` hard-RT isolation check for `sched_ext` (`BPF_PROG_TYPE_STRUCT_OPS`).
///
/// Rejects empty or overlapping target CPU masks touching hard-RT isolated cores,
/// zero or unbounded slice budgets, and unrecognized flags.
#[inline]
pub const fn check_scx_rt_isolation(req: ScxDispatchRequest) -> Result<(), BpfError> {
    if (req.ops_flags & !SCX_OPS_KNOWN_FLAGS) != 0 {
        return Err(BpfError::InvalidArg);
    }
    if req.slice_ns == 0 || req.slice_ns > MAX_SCX_SLICE_NS {
        return Err(BpfError::InvalidArg);
    }
    if req.target_cpu_mask == 0 {
        return Err(BpfError::InvalidArg);
    }
    if (req.target_cpu_mask & req.rt_isolated_mask) != 0 {
        return Err(BpfError::Perm);
    }
    Ok(())
}

/// Fail-closed policy validation for loading a `BPF_PROG_TYPE_LSM` program.
#[inline]
pub const fn check_lsm_attach_policy(
    attach_btf_id: u32,
    hooks_enabled: bool,
) -> Result<(), BpfError> {
    if !hooks_enabled {
        return Err(BpfError::Perm);
    }
    if attach_btf_id == 0 {
        return Err(BpfError::InvalidArg);
    }
    Ok(())
}

/// OpenBSD-style execution gate mode governing eBPF interpreter vs native JIT dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfJitGateMode {
    /// Fail closed: reject both native JIT and interpreter execution.
    Off,
    /// Never emit native code; execute verified bytecode in the pure-safe interpreter.
    InterpreterOnly,
    /// Permit native JIT only when `W^X` sealing holds and HVCI `VTL1` attestation passes.
    WxSealedJit,
}

/// Evaluates whether a verified BPF program may execute via native JIT (`Ok(true)`)
/// or interpreter (`Ok(false)`), failing closed on any policy or `W^X`/HVCI violation.
#[inline]
pub const fn check_jit_exec_gate(
    mode: BpfJitGateMode,
    hvci_enforced: bool,
    wx_sealed: bool,
    vtl1_attested: bool,
) -> Result<bool, BpfError> {
    match mode {
        BpfJitGateMode::Off => Err(BpfError::Perm),
        BpfJitGateMode::InterpreterOnly => Ok(false),
        BpfJitGateMode::WxSealedJit => {
            if !wx_sealed {
                return Err(BpfError::Perm);
            }
            if hvci_enforced && !vtl1_attested {
                return Err(BpfError::Perm);
            }
            Ok(true)
        }
    }
}
