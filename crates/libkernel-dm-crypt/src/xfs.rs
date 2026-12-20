//! Read-only XFS superblock (`XFSB`), Allocation Group headers (`AGF`, `AGI`,
//! `AGFL`), and CRC32C/bounds validator.
//!
//! Covers both XFS v4 and v5 (CRC-protected) on-disk formats using big-endian
//! field decoding matching Linux `fs/xfs/libxfs/xfs_format.h` and
//! `xfs_cksum.h`.

use core::fmt;

/// XFS superblock magic (`b"XFSB"`).
pub const XFS_SB_MAGIC: u32 = 0x5846_5342;

/// XFS AG free-space header magic (`b"XAGF"`).
pub const XFS_AGF_MAGIC: u32 = 0x5841_4746;

/// XFS AG inode header magic (`b"XAGI"`).
pub const XFS_AGI_MAGIC: u32 = 0x5841_4749;

/// XFS v5 AG freelist header magic (`b"XAFL"`).
pub const XFS_AGFL_MAGIC: u32 = 0x5841_464C;

/// Minimum supported XFS sector size (bytes).
pub const XFS_MIN_SECTOR_SIZE: u16 = 512;

/// Maximum supported XFS sector size (bytes).
pub const XFS_MAX_SECTOR_SIZE: u16 = 32768;

/// Minimum supported XFS filesystem block size (bytes).
pub const XFS_MIN_BLOCK_SIZE: u32 = 512;

/// Maximum supported XFS filesystem block size (bytes).
pub const XFS_MAX_BLOCK_SIZE: u32 = 65536;

/// Maximum B-tree height permitted in AG headers.
pub const XFS_BTREE_MAXLEVELS: u32 = 9;

/// XFS v5 `sb_crc` field offset within the superblock sector.
pub const XFS_SB_CRC_OFFSET: usize = 0xE0;

/// XFS v5 `agf_crc` field offset within the AGF sector.
pub const XFS_AGF_CRC_OFFSET: usize = 0xE0;

/// XFS v5 `agi_crc` field offset within the AGI sector.
pub const XFS_AGI_CRC_OFFSET: usize = 0x138;

/// XFS v5 `agfl_crc` field offset within the AGFL sector.
pub const XFS_AGFL_CRC_OFFSET: usize = 0x20;

/// Size of the v5 AGFL header in bytes before `agfl_bno[]`.
pub const XFS_AGFL_V5_HDR_LEN: usize = 36;

/// XFS incompatible feature bit indicating `sb_meta_uuid` is authoritative.
pub const XFS_SB_FEAT_INCOMPAT_META_UUID: u32 = 1 << 2;

/// XFS read-only compatible feature bit indicating a free inode B-tree.
pub const XFS_SB_FEAT_RO_COMPAT_FINOBT: u32 = 1 << 0;

/// Castagnoli CRC32C reflected polynomial (`0x82f6_3b78`).
const CRC32C_POLY: u32 = 0x82f6_3b78;

/// Precomputed 256-entry Castagnoli CRC32C lookup table (single iteration per
/// byte for fast runtime, Miri, and Kani execution).
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32C_POLY & mask);
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Updates a running CRC32C state (initialized with `!0u32`).
#[must_use]
pub fn crc32c_update(mut crc: u32, bytes: &[u8]) -> u32 {
    let mut i = 0;
    while i < bytes.len() {
        let idx = ((crc ^ u32::from(bytes[i])) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
        i += 1;
    }
    crc
}

/// Computes the standard finalized CRC32C (Castagnoli) digest over `bytes`.
///
/// Matches XFS's finalized checksum value (stored big-endian on disk).
#[must_use]
pub fn crc32c(bytes: &[u8]) -> u32 {
    !crc32c_update(!0u32, bytes)
}

/// Computes the XFS CRC32C over `buf` treating the 4-byte checksum field at
/// `cksum_offset..cksum_offset+4` as zeros.
#[must_use]
pub fn xfs_compute_cksum(buf: &[u8], cksum_offset: usize) -> Option<u32> {
    let end = cksum_offset.checked_add(4)?;
    if end > buf.len() {
        return None;
    }
    let zeros = [0u8; 4];
    let mut crc = crc32c_update(!0u32, &buf[..cksum_offset]);
    crc = crc32c_update(crc, &zeros);
    crc = crc32c_update(crc, &buf[end..]);
    Some(!crc)
}

/// Verifies a big-endian XFS CRC32C stored at `cksum_offset`.
#[must_use]
pub fn xfs_verify_cksum(buf: &[u8], cksum_offset: usize) -> bool {
    let Some(end) = cksum_offset.checked_add(4) else {
        return false;
    };
    if end > buf.len() {
        return false;
    }
    let stored = u32::from_be_bytes([
        buf[cksum_offset],
        buf[cksum_offset + 1],
        buf[cksum_offset + 2],
        buf[cksum_offset + 3],
    ]);
    xfs_compute_cksum(buf, cksum_offset) == Some(stored)
}

/// Errors returned by read-only XFS header validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XfsError {
    /// Input buffer is shorter than the required header or sector size.
    BufferTooShort,
    /// Header magic bytes do not match the expected XFS signature.
    InvalidMagic,
    /// Superblock or AG header format version is unsupported.
    UnsupportedVersion,
    /// Sector size is out of bounds or not a power of two.
    InvalidSectorSize,
    /// Block size is out of bounds, not a power of two, or `< sector_size`.
    InvalidBlockSize,
    /// Inode size or `inopblock` / log2 field is inconsistent.
    InvalidGeometry,
    /// Allocation group count, length, or `seqno` is invalid.
    InvalidAgGeometry,
    /// Free/total counters or `imax_pct` violate invariants.
    InvalidCounters,
    /// B-tree root block number or tree height is out of bounds.
    InvalidBtree,
    /// AG freelist indices/entries are out of bounds.
    InvalidAgfl,
    /// v5 CRC32C verification failed.
    ChecksumMismatch,
    /// v5 AG header UUID does not match the superblock effective metadata UUID.
    UuidMismatch,
    /// Arithmetic overflow while checking XFS sizes or offsets.
    BoundsOverflow,
}

impl fmt::Display for XfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort => f.write_str("XFS buffer shorter than header/sector size"),
            Self::InvalidMagic => f.write_str("invalid XFS header magic"),
            Self::UnsupportedVersion => f.write_str("unsupported XFS format version"),
            Self::InvalidSectorSize => f.write_str("invalid XFS sector size"),
            Self::InvalidBlockSize => f.write_str("invalid XFS block size"),
            Self::InvalidGeometry => f.write_str("inconsistent XFS geometry or log fields"),
            Self::InvalidAgGeometry => f.write_str("invalid XFS allocation group geometry"),
            Self::InvalidCounters => f.write_str("invalid XFS counter invariants"),
            Self::InvalidBtree => f.write_str("XFS B-tree root or level out of bounds"),
            Self::InvalidAgfl => f.write_str("invalid XFS AG freelist header or entry"),
            Self::ChecksumMismatch => f.write_str("XFS v5 CRC32C mismatch"),
            Self::UuidMismatch => f.write_str("XFS v5 AG header UUID mismatch"),
            Self::BoundsOverflow => f.write_str("XFS size/offset arithmetic overflow"),
        }
    }
}

/// Validated read-only view of an XFS superblock (`XFSB`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfsSuperblock {
    /// Filesystem format version (`4` or `5`).
    pub version: u8,
    /// Raw `sb_versionnum` flags word.
    pub version_num: u16,
    /// Filesystem block size in bytes.
    pub block_size: u32,
    /// Physical sector size in bytes.
    pub sector_size: u16,
    /// Inode size in bytes.
    pub inode_size: u16,
    /// Inodes per filesystem block.
    pub inopblock: u16,
    /// Total number of data blocks (`sb_dblocks`).
    pub dblocks: u64,
    /// Total realtime blocks (`sb_rblocks`).
    pub rblocks: u64,
    /// Total realtime extents (`sb_rextents`).
    pub rextents: u64,
    /// Filesystem UUID (`sb_uuid`).
    pub uuid: [u8; 16],
    /// Metadata UUID (`sb_meta_uuid`, populated on v5).
    pub meta_uuid: [u8; 16],
    /// Root directory inode number (`sb_rootino`).
    pub root_ino: u64,
    /// Size of each allocation group in blocks (`sb_agblocks`).
    pub ag_blocks: u32,
    /// Number of allocation groups (`sb_agcount`).
    pub ag_count: u32,
    /// `sb_inprogress` flag (`!= 0` indicates an unfinished `mkfs`).
    pub in_progress: bool,
    /// Maximum inode percentage (`<= 100`).
    pub imax_pct: u8,
    /// Allocated inodes (`sb_icount`).
    pub icount: u64,
    /// Free allocated inodes (`sb_ifree`).
    pub ifree: u64,
    /// Free data blocks (`sb_fdblocks`).
    pub fdblocks: u64,
    /// Free realtime extents (`sb_frextents`).
    pub frextents: u64,
    /// v5 incompatible features (`0` on v4).
    pub features_incompat: u32,
    /// v5 read-only compatible features (`0` on v4).
    pub features_ro_compat: u32,
}

impl XfsSuperblock {
    /// Parses and validates an XFS superblock from `buf`.
    ///
    /// For v5 superblocks, `buf` must contain at least `sb_sectsize` bytes so
    /// the full sector CRC32C can be verified.
    pub fn parse_and_verify(buf: &[u8]) -> Result<Self, XfsError> {
        Self::parse_and_verify_inner(buf, true)
    }

    pub(crate) fn parse_and_verify_inner(
        buf: &[u8],
        verify_v5_crc: bool,
    ) -> Result<Self, XfsError> {
        if buf.len() < 512 {
            return Err(XfsError::BufferTooShort);
        }
        let magic = read_be_u32(buf, 0x00)?;
        if magic != XFS_SB_MAGIC {
            return Err(XfsError::InvalidMagic);
        }

        let block_size = read_be_u32(buf, 0x04)?;
        if !(XFS_MIN_BLOCK_SIZE..=XFS_MAX_BLOCK_SIZE).contains(&block_size)
            || !block_size.is_power_of_two()
        {
            return Err(XfsError::InvalidBlockSize);
        }

        let dblocks = read_be_u64(buf, 0x08)?;
        let rblocks = read_be_u64(buf, 0x10)?;
        let rextents = read_be_u64(buf, 0x18)?;
        if dblocks == 0 {
            return Err(XfsError::InvalidAgGeometry);
        }

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[0x20..0x30]);

        let root_ino = read_be_u64(buf, 0x38)?;
        let ag_blocks = read_be_u32(buf, 0x54)?;
        let ag_count = read_be_u32(buf, 0x58)?;
        if ag_blocks < 5 || ag_count == 0 {
            return Err(XfsError::InvalidAgGeometry);
        }

        let expected_ag_count = dblocks.div_ceil(u64::from(ag_blocks));
        if expected_ag_count != u64::from(ag_count) {
            return Err(XfsError::InvalidAgGeometry);
        }

        let version_num = read_be_u16(buf, 0x64)?;
        let version = (version_num & 0x000F) as u8;
        if version != 4 && version != 5 {
            return Err(XfsError::UnsupportedVersion);
        }

        let sector_size = read_be_u16(buf, 0x66)?;
        if !(XFS_MIN_SECTOR_SIZE..=XFS_MAX_SECTOR_SIZE).contains(&sector_size)
            || !sector_size.is_power_of_two()
            || u32::from(sector_size) > block_size
        {
            return Err(XfsError::InvalidSectorSize);
        }
        if buf.len() < usize::from(sector_size) {
            return Err(XfsError::BufferTooShort);
        }

        // Verify v5 CRC32C before semantic geometry/counter checks so tampered
        // fields fail closed with ChecksumMismatch.
        let mut features_incompat = 0u32;
        let mut features_ro_compat = 0u32;
        let mut meta_uuid = uuid;
        if version == 5 {
            if verify_v5_crc
                && !xfs_verify_cksum(&buf[..usize::from(sector_size)], XFS_SB_CRC_OFFSET)
            {
                return Err(XfsError::ChecksumMismatch);
            }
            features_ro_compat = read_be_u32(buf, 0xD4)?;
            features_incompat = read_be_u32(buf, 0xD8)?;
            if (features_incompat & XFS_SB_FEAT_INCOMPAT_META_UUID) != 0 {
                meta_uuid.copy_from_slice(&buf[0xF8..0x108]);
            }
        }

        let inode_size = read_be_u16(buf, 0x68)?;
        if !(256..=2048).contains(&inode_size) || !inode_size.is_power_of_two() {
            return Err(XfsError::InvalidGeometry);
        }
        if version == 5 && inode_size < 512 {
            return Err(XfsError::InvalidGeometry);
        }

        let inopblock = read_be_u16(buf, 0x6A)?;
        if u32::from(inopblock) != block_size / u32::from(inode_size) {
            return Err(XfsError::InvalidGeometry);
        }

        let blocklog = buf[0x78];
        let sectlog = buf[0x79];
        let inodelog = buf[0x7A];
        let inopblog = buf[0x7B];
        let agblklog = buf[0x7C];

        if u32::from(blocklog) != block_size.trailing_zeros()
            || u32::from(sectlog) != sector_size.trailing_zeros()
            || u32::from(inodelog) != inode_size.trailing_zeros()
            || blocklog.checked_sub(inodelog) != Some(inopblog)
        {
            return Err(XfsError::InvalidGeometry);
        }

        if agblklog == 0 || agblklog > 32 {
            return Err(XfsError::InvalidAgGeometry);
        }
        let max_agblk = 1u64 << agblklog;
        let prev_agblk = 1u64 << (agblklog - 1);
        if u64::from(ag_blocks) > max_agblk || u64::from(ag_blocks) <= prev_agblk {
            return Err(XfsError::InvalidAgGeometry);
        }

        let in_progress = buf[0x7E] != 0;
        let imax_pct = buf[0x7F];
        if imax_pct > 100 {
            return Err(XfsError::InvalidCounters);
        }

        let icount = read_be_u64(buf, 0x80)?;
        let ifree = read_be_u64(buf, 0x88)?;
        let fdblocks = read_be_u64(buf, 0x90)?;
        let frextents = read_be_u64(buf, 0x98)?;
        if ifree > icount || fdblocks > dblocks || frextents > rextents {
            return Err(XfsError::InvalidCounters);
        }

        // Verify total byte size does not overflow u64.
        let _ = dblocks
            .checked_mul(u64::from(block_size))
            .ok_or(XfsError::BoundsOverflow)?;

        Ok(Self {
            version,
            version_num,
            block_size,
            sector_size,
            inode_size,
            inopblock,
            dblocks,
            rblocks,
            rextents,
            uuid,
            meta_uuid,
            root_ino,
            ag_blocks,
            ag_count,
            in_progress,
            imax_pct,
            icount,
            ifree,
            fdblocks,
            frextents,
            features_incompat,
            features_ro_compat,
        })
    }

    /// Returns `true` if this is a CRC-protected XFS v5 filesystem.
    #[must_use]
    pub const fn is_v5(&self) -> bool {
        self.version == 5
    }

    /// Returns the effective metadata UUID checked against AG headers on v5.
    #[must_use]
    pub const fn effective_meta_uuid(&self) -> [u8; 16] {
        if self.is_v5() && (self.features_incompat & XFS_SB_FEAT_INCOMPAT_META_UUID) != 0 {
            self.meta_uuid
        } else {
            self.uuid
        }
    }

    /// Returns the total data-device capacity in bytes (checked).
    #[must_use]
    pub fn total_data_bytes(&self) -> Option<u64> {
        self.dblocks.checked_mul(u64::from(self.block_size))
    }

    /// Returns the expected block length of allocation group `seqno`.
    #[must_use]
    pub fn expected_ag_length(&self, seqno: u32) -> Option<u32> {
        if seqno >= self.ag_count {
            return None;
        }
        if seqno + 1 < self.ag_count {
            return Some(self.ag_blocks);
        }
        let prior = u64::from(seqno).checked_mul(u64::from(self.ag_blocks))?;
        let rem = self.dblocks.checked_sub(prior)?;
        u32::try_from(rem).ok()
    }

    /// Maximum number of `u32` block entries that fit in one AGFL sector.
    #[must_use]
    pub fn agfl_max_entries(&self) -> usize {
        let hdr = if self.is_v5() { XFS_AGFL_V5_HDR_LEN } else { 0 };
        usize::from(self.sector_size).saturating_sub(hdr) / 4
    }
}

/// Validated read-only view of an XFS Allocation Group Free Space header (`AGF`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfsAgfHeader {
    /// Allocation group sequence number.
    pub seqno: u32,
    /// Allocation group length in filesystem blocks.
    pub length: u32,
    /// B-tree root block numbers (`[BNO, CNT, RMAP]`).
    pub roots: [u32; 3],
    /// B-tree heights (`[BNO, CNT, RMAP]`).
    pub levels: [u32; 3],
    /// AG freelist first active index.
    pub flfirst: u32,
    /// AG freelist last active index.
    pub fllast: u32,
    /// Number of active entries in the AG freelist.
    pub flcount: u32,
    /// Free blocks in this AG.
    pub free_blocks: u32,
    /// Longest contiguous free extent in this AG.
    pub longest: u32,
}

impl XfsAgfHeader {
    /// Parses and validates an `AGF` sector against `sb` and `expected_ag`.
    pub fn parse_and_verify(
        buf: &[u8],
        sb: &XfsSuperblock,
        expected_ag: u32,
    ) -> Result<Self, XfsError> {
        let sect_len = usize::from(sb.sector_size);
        if buf.len() < sect_len || sect_len < 0xE8 {
            return Err(XfsError::BufferTooShort);
        }
        if read_be_u32(buf, 0x00)? != XFS_AGF_MAGIC {
            return Err(XfsError::InvalidMagic);
        }
        if read_be_u32(buf, 0x04)? != 1 {
            return Err(XfsError::UnsupportedVersion);
        }

        let seqno = read_be_u32(buf, 0x08)?;
        let expected_len = sb
            .expected_ag_length(expected_ag)
            .ok_or(XfsError::InvalidAgGeometry)?;
        let length = read_be_u32(buf, 0x0C)?;
        if seqno != expected_ag || length == 0 || length != expected_len {
            return Err(XfsError::InvalidAgGeometry);
        }

        if sb.is_v5() {
            if !xfs_verify_cksum(&buf[..sect_len], XFS_AGF_CRC_OFFSET) {
                return Err(XfsError::ChecksumMismatch);
            }
            if buf[0x48..0x58] != sb.effective_meta_uuid() {
                return Err(XfsError::UuidMismatch);
            }
        }

        let roots = [
            read_be_u32(buf, 0x10)?,
            read_be_u32(buf, 0x14)?,
            read_be_u32(buf, 0x18)?,
        ];
        let levels = [
            read_be_u32(buf, 0x20)?,
            read_be_u32(buf, 0x24)?,
            read_be_u32(buf, 0x28)?,
        ];
        for i in 0..2 {
            if roots[i] >= length || levels[i] == 0 || levels[i] > XFS_BTREE_MAXLEVELS {
                return Err(XfsError::InvalidBtree);
            }
        }
        if levels[2] > XFS_BTREE_MAXLEVELS || (levels[2] > 0 && roots[2] >= length) {
            return Err(XfsError::InvalidBtree);
        }

        let flfirst = read_be_u32(buf, 0x30)?;
        let fllast = read_be_u32(buf, 0x34)?;
        let flcount = read_be_u32(buf, 0x38)?;
        let max_agfl = sb.agfl_max_entries() as u32;
        if flcount > max_agfl || (max_agfl > 0 && (flfirst >= max_agfl || fllast >= max_agfl)) {
            return Err(XfsError::InvalidAgfl);
        }

        let free_blocks = read_be_u32(buf, 0x3C)?;
        let longest = read_be_u32(buf, 0x40)?;
        if free_blocks > length || longest > free_blocks {
            return Err(XfsError::InvalidCounters);
        }

        Ok(Self {
            seqno,
            length,
            roots,
            levels,
            flfirst,
            fllast,
            flcount,
            free_blocks,
            longest,
        })
    }
}

/// Validated read-only view of an XFS Allocation Group Inode header (`AGI`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfsAgiHeader {
    /// Allocation group sequence number.
    pub seqno: u32,
    /// Allocation group length in filesystem blocks.
    pub length: u32,
    /// Total allocated inodes in this AG.
    pub count: u32,
    /// Inode B-tree root block number.
    pub root: u32,
    /// Inode B-tree height.
    pub level: u32,
    /// Free inodes in this AG.
    pub free_count: u32,
    /// Free inode B-tree root block number (v5 `finobt`).
    pub free_root: u32,
    /// Free inode B-tree height (v5 `finobt`).
    pub free_level: u32,
}

impl XfsAgiHeader {
    /// Parses and validates an `AGI` sector against `sb` and `expected_ag`.
    pub fn parse_and_verify(
        buf: &[u8],
        sb: &XfsSuperblock,
        expected_ag: u32,
    ) -> Result<Self, XfsError> {
        let sect_len = usize::from(sb.sector_size);
        if buf.len() < sect_len || sect_len < 0x150 {
            return Err(XfsError::BufferTooShort);
        }
        if read_be_u32(buf, 0x00)? != XFS_AGI_MAGIC {
            return Err(XfsError::InvalidMagic);
        }
        if read_be_u32(buf, 0x04)? != 1 {
            return Err(XfsError::UnsupportedVersion);
        }

        let seqno = read_be_u32(buf, 0x08)?;
        let expected_len = sb
            .expected_ag_length(expected_ag)
            .ok_or(XfsError::InvalidAgGeometry)?;
        let length = read_be_u32(buf, 0x0C)?;
        if seqno != expected_ag || length == 0 || length != expected_len {
            return Err(XfsError::InvalidAgGeometry);
        }

        if sb.is_v5() {
            if !xfs_verify_cksum(&buf[..sect_len], XFS_AGI_CRC_OFFSET) {
                return Err(XfsError::ChecksumMismatch);
            }
            if buf[0x128..0x138] != sb.effective_meta_uuid() {
                return Err(XfsError::UuidMismatch);
            }
        }

        let count = read_be_u32(buf, 0x10)?;
        let root = read_be_u32(buf, 0x14)?;
        let level = read_be_u32(buf, 0x18)?;
        let free_count = read_be_u32(buf, 0x1C)?;

        if root >= length || level == 0 || level > XFS_BTREE_MAXLEVELS {
            return Err(XfsError::InvalidBtree);
        }
        if free_count > count {
            return Err(XfsError::InvalidCounters);
        }

        let (free_root, free_level) =
            if sb.is_v5() && (sb.features_ro_compat & XFS_SB_FEAT_RO_COMPAT_FINOBT) != 0 {
                let fr = read_be_u32(buf, 0x148)?;
                let fl = read_be_u32(buf, 0x14C)?;
                if fr >= length || fl == 0 || fl > XFS_BTREE_MAXLEVELS {
                    return Err(XfsError::InvalidBtree);
                }
                (fr, fl)
            } else {
                (0, 0)
            };

        Ok(Self {
            seqno,
            length,
            count,
            root,
            level,
            free_count,
            free_root,
            free_level,
        })
    }
}

/// Validated read-only view of an XFS Allocation Group Free List (`AGFL`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfsAgflHeader {
    /// Allocation group sequence number (equals `expected_ag` on v4 and v5).
    pub seqno: u32,
    /// Number of valid `u32` block slots in this AGFL sector.
    pub max_entries: usize,
    /// Number of active entries verified against `agf`.
    pub active_count: u32,
}

impl XfsAgflHeader {
    /// Parses and validates an `AGFL` sector and checks every active freelist
    /// block pointer against `agf.length`.
    pub fn parse_and_verify(
        buf: &[u8],
        sb: &XfsSuperblock,
        agf: &XfsAgfHeader,
    ) -> Result<Self, XfsError> {
        let sect_len = usize::from(sb.sector_size);
        if buf.len() < sect_len {
            return Err(XfsError::BufferTooShort);
        }

        let data_off = if sb.is_v5() {
            if sect_len < XFS_AGFL_V5_HDR_LEN {
                return Err(XfsError::BufferTooShort);
            }
            if read_be_u32(buf, 0x00)? != XFS_AGFL_MAGIC {
                return Err(XfsError::InvalidMagic);
            }
            let seqno = read_be_u32(buf, 0x04)?;
            if seqno != agf.seqno {
                return Err(XfsError::InvalidAgGeometry);
            }
            if buf[0x08..0x18] != sb.effective_meta_uuid() {
                return Err(XfsError::UuidMismatch);
            }
            if !xfs_verify_cksum(&buf[..sect_len], XFS_AGFL_CRC_OFFSET) {
                return Err(XfsError::ChecksumMismatch);
            }
            XFS_AGFL_V5_HDR_LEN
        } else {
            0
        };

        let max_entries = sb.agfl_max_entries();
        if max_entries == 0 || agf.flcount as usize > max_entries {
            return Err(XfsError::InvalidAgfl);
        }

        // Validate every active circular-ring entry points within the AG.
        let mut idx = agf.flfirst as usize;
        for step in 0..agf.flcount {
            if idx >= max_entries {
                return Err(XfsError::InvalidAgfl);
            }
            let off = data_off + idx * 4;
            let agbno = read_be_u32(buf, off)?;
            if agbno == 0 || agbno >= agf.length {
                return Err(XfsError::InvalidAgfl);
            }
            if step + 1 == agf.flcount && idx != agf.fllast as usize {
                return Err(XfsError::InvalidAgfl);
            }
            idx = (idx + 1) % max_entries;
        }

        Ok(Self {
            seqno: agf.seqno,
            max_entries,
            active_count: agf.flcount,
        })
    }
}

/// Validates a full AG header group (`AGF`, `AGI`, and `AGFL`) together
/// against the parsed superblock.
pub fn validate_ag_group(
    sb: &XfsSuperblock,
    expected_ag: u32,
    agf_buf: &[u8],
    agi_buf: &[u8],
    agfl_buf: &[u8],
) -> Result<(XfsAgfHeader, XfsAgiHeader, XfsAgflHeader), XfsError> {
    let agf = XfsAgfHeader::parse_and_verify(agf_buf, sb, expected_ag)?;
    let agi = XfsAgiHeader::parse_and_verify(agi_buf, sb, expected_ag)?;
    let agfl = XfsAgflHeader::parse_and_verify(agfl_buf, sb, &agf)?;
    Ok((agf, agi, agfl))
}

// ---------------------------------------------------------------------------
// Read-only XFS inode, extent (BMBT), and shortform directory parsers
// ---------------------------------------------------------------------------

/// XFS on-disk inode magic (`b"IN"`).
pub const XFS_DINODE_MAGIC: u16 = 0x494E;

/// XFS v3 inode CRC32C field offset.
pub const XFS_DINODE_CRC_OFFSET: usize = 0x64;

/// Data fork literal area offset for v2 inodes (100 bytes).
pub const XFS_DINODE_V2_LIT_OFFSET: usize = 0x64;

/// Data fork literal area offset for v3 inodes (176 bytes).
pub const XFS_DINODE_V3_LIT_OFFSET: usize = 0xB0;

/// Packed `xfs_bmbt_rec_t` extent record size (16 bytes).
pub const XFS_BMAP_EXTENT_BYTES: usize = 16;

/// Incompatible feature flag indicating directory entries store `ftype`.
pub const XFS_SB_FEAT_INCOMPAT_FTYPE: u32 = 1 << 0;

/// File-mode type mask.
pub const XFS_S_IFMT: u16 = 0o170000;
/// Directory mode bit pattern.
pub const XFS_S_IFDIR: u16 = 0o040000;
/// Regular file mode bit pattern.
pub const XFS_S_IFREG: u16 = 0o100000;
/// Symbolic link mode bit pattern.
pub const XFS_S_IFLNK: u16 = 0o120000;

/// XFS inode data-fork storage format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XfsInoFormat {
    /// Inline data stored inside the inode literal area (shortform dir/symlink).
    Local,
    /// Flat array of packed 16-byte `xfs_bmbt_rec_t` extent records.
    Extents,
    /// B-tree rooted inside the inode literal area.
    Btree,
}

/// Validated read-only view of an XFS v2/v3 on-disk inode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfsInode {
    /// Inode number.
    pub ino: u64,
    /// Inode format version (`2` on v4 FS, `3` on v5 FS).
    pub version: u8,
    /// POSIX mode word (`di_mode`).
    pub mode: u16,
    /// Data fork format (`di_format`).
    pub format: XfsInoFormat,
    /// Owner UID (`di_uid`).
    pub uid: u32,
    /// Owner GID (`di_gid`).
    pub gid: u32,
    /// Hard link count (`di_nlink`).
    pub nlink: u32,
    /// Access time (seconds since epoch).
    pub atime_sec: i32,
    /// Modification time (seconds since epoch).
    pub mtime_sec: i32,
    /// Status-change time (seconds since epoch).
    pub ctime_sec: i32,
    /// File size in bytes (`di_size`).
    pub size: u64,
    /// Allocated data + attr blocks (`di_nblocks`).
    pub nblocks: u64,
    /// Number of data-fork extents (`di_nextents`).
    pub nextents: u32,
    /// Byte offset from start of inode to the data fork literal area.
    pub data_fork_offset: usize,
    /// Length of the data fork literal area in bytes.
    pub data_fork_len: usize,
}

impl XfsInode {
    /// Parses and validates an XFS v2/v3 inode from `buf` (`sb.inode_size`
    /// bytes).
    ///
    /// On v3 (XFS v5), verifies `di_crc`, `di_ino == expected_ino`, and
    /// `di_uuid == sb.effective_meta_uuid()`.
    pub fn parse_and_verify(
        buf: &[u8],
        sb: &XfsSuperblock,
        expected_ino: u64,
    ) -> Result<Self, XfsError> {
        let ino_len = usize::from(sb.inode_size);
        if buf.len() < ino_len || ino_len < 256 {
            return Err(XfsError::BufferTooShort);
        }
        if read_be_u16(buf, 0x00)? != XFS_DINODE_MAGIC {
            return Err(XfsError::InvalidMagic);
        }
        let mode = read_be_u16(buf, 0x02)?;
        let version = buf[0x04];
        if version != 2 && version != 3 {
            return Err(XfsError::UnsupportedVersion);
        }
        if sb.is_v5() && version != 3 {
            return Err(XfsError::UnsupportedVersion);
        }
        let format = match buf[0x05] {
            1 => XfsInoFormat::Local,
            2 => XfsInoFormat::Extents,
            3 => XfsInoFormat::Btree,
            _ => return Err(XfsError::InvalidGeometry),
        };

        let lit_off = if version == 3 {
            if !xfs_verify_cksum(&buf[..ino_len], XFS_DINODE_CRC_OFFSET) {
                return Err(XfsError::ChecksumMismatch);
            }
            let di_ino = read_be_u64(buf, 0x90)?;
            if di_ino != expected_ino {
                return Err(XfsError::InvalidGeometry);
            }
            if buf[0x98..0xA8] != sb.effective_meta_uuid() {
                return Err(XfsError::UuidMismatch);
            }
            XFS_DINODE_V3_LIT_OFFSET
        } else {
            XFS_DINODE_V2_LIT_OFFSET
        };

        let uid = read_be_u32(buf, 0x08)?;
        let gid = read_be_u32(buf, 0x0C)?;
        let nlink = read_be_u32(buf, 0x10)?;
        let atime_sec = read_be_u32(buf, 0x20)? as i32;
        let mtime_sec = read_be_u32(buf, 0x28)? as i32;
        let ctime_sec = read_be_u32(buf, 0x30)? as i32;
        let size = read_be_u64(buf, 0x38)?;
        let nblocks = read_be_u64(buf, 0x40)?;
        let nextents = read_be_u32(buf, 0x4C)?;
        let forkoff = buf[0x52];

        let max_lit = ino_len
            .checked_sub(lit_off)
            .ok_or(XfsError::BoundsOverflow)?;
        let data_fork_len = if forkoff == 0 {
            max_lit
        } else {
            let off_bytes = usize::from(forkoff)
                .checked_mul(8)
                .ok_or(XfsError::BoundsOverflow)?;
            if off_bytes > max_lit {
                return Err(XfsError::InvalidGeometry);
            }
            off_bytes
        };

        Ok(Self {
            ino: expected_ino,
            version,
            mode,
            format,
            uid,
            gid,
            nlink,
            atime_sec,
            mtime_sec,
            ctime_sec,
            size,
            nblocks,
            nextents,
            data_fork_offset: lit_off,
            data_fork_len,
        })
    }

    /// Returns the bounded data-fork slice inside the raw inode buffer.
    #[must_use]
    pub fn data_fork_slice<'a>(&self, raw_inode: &'a [u8]) -> Option<&'a [u8]> {
        let end = self.data_fork_offset.checked_add(self.data_fork_len)?;
        raw_inode.get(self.data_fork_offset..end)
    }

    /// Returns `true` if this inode is a directory.
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        (self.mode & XFS_S_IFMT) == XFS_S_IFDIR
    }

    /// Returns `true` if this inode is a regular file.
    #[must_use]
    pub const fn is_file(&self) -> bool {
        (self.mode & XFS_S_IFMT) == XFS_S_IFREG
    }

    /// Returns `true` if this inode is a symbolic link.
    #[must_use]
    pub const fn is_symlink(&self) -> bool {
        (self.mode & XFS_S_IFMT) == XFS_S_IFLNK
    }

    /// Returns inline symlink target bytes for a `Local` symlink inode.
    pub fn read_inline_symlink<'a>(&self, raw_inode: &'a [u8]) -> Result<&'a [u8], XfsError> {
        if !self.is_symlink() || self.format != XfsInoFormat::Local {
            return Err(XfsError::InvalidGeometry);
        }
        let fork = self
            .data_fork_slice(raw_inode)
            .ok_or(XfsError::BufferTooShort)?;
        let len = usize::try_from(self.size).map_err(|_| XfsError::BoundsOverflow)?;
        if len > fork.len() {
            return Err(XfsError::BufferTooShort);
        }
        Ok(&fork[..len])
    }
}

/// Decoded packed 16-byte XFS B-map extent record (`xfs_bmbt_rec_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XfsExtent {
    /// Starting logical file block offset (54-bit).
    pub start_off: u64,
    /// Starting physical filesystem block number (52-bit).
    pub start_block: u64,
    /// Length in filesystem blocks (`1..=2^21-1`).
    pub block_count: u32,
    /// Whether this extent is preallocated/unwritten (reads as zeros).
    pub unwritten: bool,
}

/// Decodes a 16-byte big-endian `xfs_bmbt_rec_t` extent record and validates
/// bounds against `max_fsblocks` without overflowing.
pub fn decode_bmx_extent(
    raw: &[u8; XFS_BMAP_EXTENT_BYTES],
    max_fsblocks: u64,
) -> Result<XfsExtent, XfsError> {
    let l0 = u64::from_be_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let l1 = u64::from_be_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);

    let unwritten = (l0 >> 63) != 0;
    let start_off = (l0 >> 9) & ((1u64 << 54) - 1);
    let start_block = ((l0 & 0x1FF) << 43) | (l1 >> 21);
    let block_count = (l1 & ((1u64 << 21) - 1)) as u32;

    if block_count == 0 {
        return Err(XfsError::InvalidBtree);
    }
    let _off_end = start_off
        .checked_add(u64::from(block_count))
        .ok_or(XfsError::BoundsOverflow)?;
    let blk_end = start_block
        .checked_add(u64::from(block_count))
        .ok_or(XfsError::BoundsOverflow)?;
    if blk_end > max_fsblocks {
        return Err(XfsError::InvalidBtree);
    }

    Ok(XfsExtent {
        start_off,
        start_block,
        block_count,
        unwritten,
    })
}

/// Encodes an [`XfsExtent`] into its packed 16-byte big-endian
/// `xfs_bmbt_rec_t` representation (inverse of [`decode_bmx_extent`]).
#[must_use]
pub fn encode_bmx_extent(ext: &XfsExtent) -> [u8; XFS_BMAP_EXTENT_BYTES] {
    let flag = if ext.unwritten { 1u64 << 63 } else { 0 };
    let l0 = flag | ((ext.start_off & ((1u64 << 54) - 1)) << 9) | ((ext.start_block >> 43) & 0x1FF);
    let l1 = (ext.start_block << 21) | (u64::from(ext.block_count) & ((1u64 << 21) - 1));
    let mut out = [0u8; XFS_BMAP_EXTENT_BYTES];
    out[..8].copy_from_slice(&l0.to_be_bytes());
    out[8..].copy_from_slice(&l1.to_be_bytes());
    out
}

/// Looks up `logical_block` in a flat `Extents`-format data fork.
///
/// Returns `Ok(Some((physical_fsblock, unwritten)))` if mapped, `Ok(None)` if
/// the block lies in a sparse hole, or `Err` on a corrupt extent record.
pub fn lookup_extent_in_fork(
    fork: &[u8],
    nextents: u32,
    max_fsblocks: u64,
    logical_block: u64,
) -> Result<Option<(u64, bool)>, XfsError> {
    let count = usize::try_from(nextents).map_err(|_| XfsError::BoundsOverflow)?;
    let needed = count
        .checked_mul(XFS_BMAP_EXTENT_BYTES)
        .ok_or(XfsError::BoundsOverflow)?;
    if needed > fork.len() {
        return Err(XfsError::BufferTooShort);
    }

    let mut i = 0;
    while i < count {
        let off = i * XFS_BMAP_EXTENT_BYTES;
        let mut rec = [0u8; XFS_BMAP_EXTENT_BYTES];
        rec.copy_from_slice(&fork[off..off + XFS_BMAP_EXTENT_BYTES]);
        let ext = decode_bmx_extent(&rec, max_fsblocks)?;
        let end_off = ext
            .start_off
            .checked_add(u64::from(ext.block_count))
            .ok_or(XfsError::BoundsOverflow)?;
        if logical_block >= ext.start_off && logical_block < end_off {
            let delta = logical_block - ext.start_off;
            let phys = ext
                .start_block
                .checked_add(delta)
                .ok_or(XfsError::BoundsOverflow)?;
            return Ok(Some((phys, ext.unwritten)));
        }
        i += 1;
    }
    Ok(None)
}

/// Converts a physical XFS `fsblock` number into `(ag_seqno, ag_block)` with
/// overflow/bounds checks.
pub fn fsblock_to_ag_and_agbno(sb: &XfsSuperblock, fsbno: u64) -> Option<(u32, u32)> {
    let agblklog = ag_block_log(sb.ag_blocks)?;
    let agno = fsbno >> agblklog;
    let agbno = fsbno & ((1u64 << agblklog) - 1);
    let agno_u32 = u32::try_from(agno).ok()?;
    let agbno_u32 = u32::try_from(agbno).ok()?;
    let ag_len = sb.expected_ag_length(agno_u32)?;
    if agbno_u32 >= ag_len {
        return None;
    }
    Some((agno_u32, agbno_u32))
}

/// Converts a physical XFS `fsblock` number into its byte offset on the backing
/// block device (checked).
pub fn fsblock_to_byte_offset(sb: &XfsSuperblock, fsbno: u64) -> Option<u64> {
    let (agno, agbno) = fsblock_to_ag_and_agbno(sb, fsbno)?;
    let lin_blk = u64::from(agno)
        .checked_mul(u64::from(sb.ag_blocks))?
        .checked_add(u64::from(agbno))?;
    lin_blk.checked_mul(u64::from(sb.block_size))
}

/// Converts an XFS inode number into its byte offset on the backing block
/// device (checked).
pub fn inode_to_byte_offset(sb: &XfsSuperblock, ino: u64) -> Option<u64> {
    if sb.inopblock == 0 || sb.inode_size == 0 {
        return None;
    }
    let agblklog = ag_block_log(sb.ag_blocks)?;
    let inopblog = u32::from(sb.inopblock).trailing_zeros();
    if u32::from(sb.inopblock) != (1u32 << inopblog) {
        return None;
    }
    let rel_ino_bits = agblklog.checked_add(inopblog)?;
    if rel_ino_bits >= 64 {
        return None;
    }
    let agno = u32::try_from(ino >> rel_ino_bits).ok()?;
    let rel = ino & ((1u64 << rel_ino_bits) - 1);
    let agbno = u32::try_from(rel >> inopblog).ok()?;
    let idx_in_blk = rel & ((1u64 << inopblog) - 1);
    let ag_len = sb.expected_ag_length(agno)?;
    if agbno >= ag_len {
        return None;
    }
    let lin_blk = u64::from(agno)
        .checked_mul(u64::from(sb.ag_blocks))?
        .checked_add(u64::from(agbno))?;
    let blk_byte = lin_blk.checked_mul(u64::from(sb.block_size))?;
    let ino_off = idx_in_blk.checked_mul(u64::from(sb.inode_size))?;
    blk_byte.checked_add(ino_off)
}

fn ag_block_log(ag_blocks: u32) -> Option<u32> {
    if ag_blocks < 5 {
        return None;
    }
    let log = 32 - (ag_blocks - 1).leading_zeros();
    if log == 0 || log > 32 {
        return None;
    }
    Some(log)
}

/// One decoded shortform directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XfsDirEntry<'a> {
    /// Target inode number.
    pub ino: u64,
    /// XFS directory entry file type (`0` if `FTYPE` feature is absent).
    pub ftype: u8,
    /// Entry name bytes (non-empty, contains neither `/` nor `\0`).
    pub name: &'a [u8],
}

/// Zero-alloc iterator over an XFS shortform (`Local`) directory data fork.
pub struct SfDirIter<'a> {
    bytes: &'a [u8],
    pos: usize,
    remaining: u8,
    parent_ino: u64,
    use_64bit_ino: bool,
    has_ftype: bool,
    failed: bool,
}

impl<'a> SfDirIter<'a> {
    /// Creates a new iterator over `fork`.
    pub fn new(fork: &'a [u8], has_ftype: bool) -> Result<Self, XfsError> {
        if fork.len() < 2 {
            return Err(XfsError::BufferTooShort);
        }
        let count = fork[0];
        let i8count = fork[1];
        let use_64bit_ino = i8count > 0;
        let (parent_ino, hdr_len) = if use_64bit_ino {
            if fork.len() < 10 {
                return Err(XfsError::BufferTooShort);
            }
            (read_be_u64(fork, 2)?, 10)
        } else {
            if fork.len() < 6 {
                return Err(XfsError::BufferTooShort);
            }
            (u64::from(read_be_u32(fork, 2)?), 6)
        };
        Ok(Self {
            bytes: fork,
            pos: hdr_len,
            remaining: count,
            parent_ino,
            use_64bit_ino,
            has_ftype,
            failed: false,
        })
    }

    /// Returns the parent directory inode number stored in the shortform header.
    #[must_use]
    pub const fn parent_ino(&self) -> u64 {
        self.parent_ino
    }
}

impl<'a> Iterator for SfDirIter<'a> {
    type Item = Result<XfsDirEntry<'a>, XfsError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.remaining == 0 {
            return None;
        }
        let namelen = match self.bytes.get(self.pos) {
            Some(&n) if n > 0 => usize::from(n),
            _ => {
                self.failed = true;
                return Some(Err(XfsError::InvalidGeometry));
            }
        };
        let ftype_len = usize::from(self.has_ftype);
        let ino_len = if self.use_64bit_ino { 8 } else { 4 };
        let name_start = match self.pos.checked_add(3) {
            Some(v) => v,
            None => {
                self.failed = true;
                return Some(Err(XfsError::BoundsOverflow));
            }
        };
        let name_end = match name_start.checked_add(namelen) {
            Some(v) => v,
            None => {
                self.failed = true;
                return Some(Err(XfsError::BoundsOverflow));
            }
        };
        let entry_end = match name_end
            .checked_add(ftype_len)
            .and_then(|v| v.checked_add(ino_len))
        {
            Some(v) if v <= self.bytes.len() => v,
            _ => {
                self.failed = true;
                return Some(Err(XfsError::BufferTooShort));
            }
        };
        let name = &self.bytes[name_start..name_end];
        let mut i = 0;
        while i < name.len() {
            if name[i] == 0 || name[i] == b'/' {
                self.failed = true;
                return Some(Err(XfsError::InvalidGeometry));
            }
            i += 1;
        }
        let ftype = if self.has_ftype {
            self.bytes[name_end]
        } else {
            0
        };
        let ino_off = name_end + ftype_len;
        let ino = if self.use_64bit_ino {
            match read_be_u64(self.bytes, ino_off) {
                Ok(v) => v,
                Err(e) => {
                    self.failed = true;
                    return Some(Err(e));
                }
            }
        } else {
            match read_be_u32(self.bytes, ino_off) {
                Ok(v) => u64::from(v),
                Err(e) => {
                    self.failed = true;
                    return Some(Err(e));
                }
            }
        };

        self.pos = entry_end;
        self.remaining -= 1;
        Some(Ok(XfsDirEntry { ino, ftype, name }))
    }
}

// ---------------------------------------------------------------------------
// Read-only XFS BMBT B-tree (data fork) and block-format directory parsers
// ---------------------------------------------------------------------------

/// XFS v4 long-format BMAP B-tree node/leaf magic (`b"BMAP"`).
pub const XFS_BMAP_MAGIC: u32 = 0x424D_4150;

/// XFS v5 CRC-protected long-format BMAP B-tree node/leaf magic (`b"BMA3"`).
pub const XFS_BMAP_CRC_MAGIC: u32 = 0x424D_4133;

/// Size of an inode-embedded `xfs_bmdr_block_t` root header (bytes).
pub const XFS_BMDR_HDR_LEN: usize = 4;

/// Size of a v4 long-format `xfs_btree_lblock` header (bytes).
pub const XFS_BMBT_LBLOCK_LEN: usize = 24;

/// Size of a v5 CRC-protected long-format `xfs_btree_lblock` header (bytes).
pub const XFS_BMBT_LBLOCK_CRC_LEN: usize = 72;

/// Offset of `bb_crc` inside a v5 long-format BMBT block header.
pub const XFS_BMBT_CRC_OFFSET: usize = 0x40;

/// XFS v4 single-block directory magic (`b"XD2B"`).
pub const XFS_DIR2_BLOCK_MAGIC: u32 = 0x5844_3242;

/// XFS v5 CRC-protected single-block directory magic (`b"XD3B"`).
pub const XFS_DIR3_BLOCK_MAGIC: u32 = 0x5844_3342;

/// Size of a v4 `xfs_dir2_data_hdr_t` header (bytes).
pub const XFS_DIR2_DATA_HDR_LEN: usize = 16;

/// Size of a v5 `xfs_dir3_data_hdr_t` header (bytes).
pub const XFS_DIR3_DATA_HDR_LEN: usize = 64;

/// Offset of `crc` inside a v5 `xfs_dir3_data_hdr_t` header.
pub const XFS_DIR3_DATA_CRC_OFFSET: usize = 0x04;

/// Sentinel tag identifying an unused `xfs_dir2_data_unused_t` slot.
pub const XFS_DIR2_DATA_UNUSED_TAG: u16 = 0xFFFF;

/// Size of `xfs_dir2_block_tail_t` at the end of a block-format directory.
pub const XFS_DIR2_BLOCK_TAIL_LEN: usize = 8;

/// Size of one `xfs_dir2_leaf_entry_t` record before the block directory tail.
pub const XFS_DIR2_LEAF_ENTRY_LEN: usize = 8;

/// Validated `xfs_bmdr_block_t` root header inside an `XfsInoFormat::Btree`
/// inode data fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XfsBmdrRoot {
    /// B-tree root height (`1..=XFS_BTREE_MAXLEVELS`).
    pub level: u16,
    /// Number of active `(key, ptr)` records in the root (`1..=maxrecs`).
    pub numrecs: u16,
    /// Maximum number of `(key, ptr)` records fitting in the data fork.
    pub maxrecs: usize,
}

impl XfsBmdrRoot {
    /// Parses and validates the inode-embedded BMBT root header and checks that
    /// its keys are strictly ascending.
    pub fn parse_and_verify(fork: &[u8]) -> Result<Self, XfsError> {
        if fork.len() < XFS_BMDR_HDR_LEN {
            return Err(XfsError::BufferTooShort);
        }
        let level = read_be_u16(fork, 0)?;
        let numrecs = read_be_u16(fork, 2)?;
        let maxrecs = (fork.len() - XFS_BMDR_HDR_LEN) / 16;
        if level == 0 || u32::from(level) > XFS_BTREE_MAXLEVELS {
            return Err(XfsError::InvalidBtree);
        }
        if numrecs == 0 || usize::from(numrecs) > maxrecs {
            return Err(XfsError::InvalidBtree);
        }
        verify_strictly_ascending_keys(fork, XFS_BMDR_HDR_LEN, usize::from(numrecs))?;
        Ok(Self {
            level,
            numrecs,
            maxrecs,
        })
    }

    /// Selects the child `fsblock` pointer covering `logical_block`.
    ///
    /// Returns `Ok(None)` if `logical_block` lies in a sparse hole before the
    /// first mapped key in the root.
    pub fn select_child(
        &self,
        fork: &[u8],
        logical_block: u64,
        max_fsblocks: u64,
    ) -> Result<Option<u64>, XfsError> {
        select_bmbt_child_ptr(
            fork,
            XFS_BMDR_HDR_LEN,
            usize::from(self.numrecs),
            self.maxrecs,
            logical_block,
            max_fsblocks,
        )
    }
}

/// Validated view of an on-disk long-format XFS BMBT node or leaf block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XfsBmbtBlock {
    /// Whether this block uses the v5 CRC-protected format (`BMA3`).
    pub is_v5: bool,
    /// Height of this block (`0` for leaf extent blocks, `> 0` for internal nodes).
    pub level: u16,
    /// Number of active records (`0..=maxrecs`, `>= 1` for internal nodes).
    pub numrecs: u16,
    /// Maximum number of records fitting in one filesystem block.
    pub maxrecs: usize,
    /// Byte offset where keys/extents begin (`24` on v4, `72` on v5).
    pub hdr_len: usize,
}

impl XfsBmbtBlock {
    /// Parses and validates an on-disk BMBT block (`sb.block_size` bytes) for
    /// `expected_owner_ino` at `expected_fsbno` with exact height
    /// `expected_level`.
    pub fn parse_and_verify(
        buf: &[u8],
        sb: &XfsSuperblock,
        expected_fsbno: u64,
        expected_owner_ino: u64,
        expected_level: u16,
    ) -> Result<Self, XfsError> {
        let expected_daddr = fsblock_to_daddr(sb, expected_fsbno).ok_or(XfsError::InvalidBtree)?;
        Self::parse_and_verify_inner(
            buf,
            sb,
            expected_daddr,
            expected_owner_ino,
            expected_level,
            true,
        )
    }

    pub(crate) fn parse_and_verify_inner(
        buf: &[u8],
        sb: &XfsSuperblock,
        expected_daddr: u64,
        expected_owner_ino: u64,
        expected_level: u16,
        verify_crc: bool,
    ) -> Result<Self, XfsError> {
        let blk_len = usize::try_from(sb.block_size).map_err(|_| XfsError::BoundsOverflow)?;
        if buf.len() < blk_len {
            return Err(XfsError::BufferTooShort);
        }
        let block = &buf[..blk_len];
        let hdr_len = if sb.is_v5() {
            XFS_BMBT_LBLOCK_CRC_LEN
        } else {
            XFS_BMBT_LBLOCK_LEN
        };
        if blk_len < hdr_len {
            return Err(XfsError::BufferTooShort);
        }
        let magic = read_be_u32(block, 0x00)?;
        let expected_magic = if sb.is_v5() {
            XFS_BMAP_CRC_MAGIC
        } else {
            XFS_BMAP_MAGIC
        };
        if magic != expected_magic {
            return Err(XfsError::InvalidMagic);
        }

        if sb.is_v5() {
            if verify_crc && !xfs_verify_cksum(block, XFS_BMBT_CRC_OFFSET) {
                return Err(XfsError::ChecksumMismatch);
            }
            let bb_blkno = read_be_u64(block, 0x18)?;
            if bb_blkno != expected_daddr {
                return Err(XfsError::InvalidBtree);
            }
            if block[0x28..0x38] != sb.effective_meta_uuid() {
                return Err(XfsError::UuidMismatch);
            }
            let bb_owner = read_be_u64(block, 0x38)?;
            if bb_owner != expected_owner_ino {
                return Err(XfsError::InvalidBtree);
            }
        }

        let level = read_be_u16(block, 0x04)?;
        let numrecs = read_be_u16(block, 0x06)?;
        if level != expected_level || u32::from(level) >= XFS_BTREE_MAXLEVELS {
            return Err(XfsError::InvalidBtree);
        }
        let maxrecs = (blk_len - hdr_len) / XFS_BMAP_EXTENT_BYTES;
        if usize::from(numrecs) > maxrecs {
            return Err(XfsError::InvalidBtree);
        }
        if level > 0 {
            if numrecs == 0 {
                return Err(XfsError::InvalidBtree);
            }
            verify_strictly_ascending_keys(block, hdr_len, usize::from(numrecs))?;
        }

        Ok(Self {
            is_v5: sb.is_v5(),
            level,
            numrecs,
            maxrecs,
            hdr_len,
        })
    }

    /// Selects the child `fsblock` pointer covering `logical_block` from an
    /// internal BMBT node (`self.level > 0`).
    pub fn select_child(
        &self,
        block: &[u8],
        logical_block: u64,
        max_fsblocks: u64,
    ) -> Result<Option<u64>, XfsError> {
        if self.level == 0 {
            return Err(XfsError::InvalidBtree);
        }
        select_bmbt_child_ptr(
            block,
            self.hdr_len,
            usize::from(self.numrecs),
            self.maxrecs,
            logical_block,
            max_fsblocks,
        )
    }

    /// Looks up `logical_block` inside a leaf BMBT block (`self.level == 0`).
    pub fn lookup_extent(
        &self,
        block: &[u8],
        max_fsblocks: u64,
        logical_block: u64,
    ) -> Result<Option<(u64, bool)>, XfsError> {
        if self.level != 0 {
            return Err(XfsError::InvalidBtree);
        }
        let rec_bytes = usize::from(self.numrecs)
            .checked_mul(XFS_BMAP_EXTENT_BYTES)
            .ok_or(XfsError::BoundsOverflow)?;
        let end = self
            .hdr_len
            .checked_add(rec_bytes)
            .ok_or(XfsError::BoundsOverflow)?;
        if end > block.len() {
            return Err(XfsError::BufferTooShort);
        }
        lookup_extent_in_fork(
            &block[self.hdr_len..end],
            u32::from(self.numrecs),
            max_fsblocks,
            logical_block,
        )
    }
}

fn verify_strictly_ascending_keys(
    buf: &[u8],
    keys_off: usize,
    numrecs: usize,
) -> Result<(), XfsError> {
    let key_bytes = numrecs.checked_mul(8).ok_or(XfsError::BoundsOverflow)?;
    let keys_end = keys_off
        .checked_add(key_bytes)
        .ok_or(XfsError::BoundsOverflow)?;
    if keys_end > buf.len() {
        return Err(XfsError::BufferTooShort);
    }
    let mut prev = 0u64;
    let mut i = 0usize;
    while i < numrecs {
        let key = read_be_u64(buf, keys_off + i * 8)?;
        if i > 0 && key <= prev {
            return Err(XfsError::InvalidBtree);
        }
        prev = key;
        i += 1;
    }
    Ok(())
}

fn select_bmbt_child_ptr(
    buf: &[u8],
    keys_off: usize,
    numrecs: usize,
    maxrecs: usize,
    logical_block: u64,
    max_fsblocks: u64,
) -> Result<Option<u64>, XfsError> {
    if numrecs == 0 || numrecs > maxrecs {
        return Err(XfsError::InvalidBtree);
    }
    let ptrs_off = maxrecs
        .checked_mul(8)
        .and_then(|v| keys_off.checked_add(v))
        .ok_or(XfsError::BoundsOverflow)?;
    let ptrs_end = numrecs
        .checked_mul(8)
        .and_then(|v| ptrs_off.checked_add(v))
        .ok_or(XfsError::BoundsOverflow)?;
    if ptrs_end > buf.len() {
        return Err(XfsError::BufferTooShort);
    }

    let first_key = read_be_u64(buf, keys_off)?;
    if logical_block < first_key {
        return Ok(None);
    }
    let mut chosen = 0usize;
    let mut i = 1usize;
    while i < numrecs {
        let key = read_be_u64(buf, keys_off + i * 8)?;
        if key <= logical_block {
            chosen = i;
        } else {
            break;
        }
        i += 1;
    }
    let child_fsbno = read_be_u64(buf, ptrs_off + chosen * 8)?;
    if child_fsbno == 0 || child_fsbno >= max_fsblocks {
        return Err(XfsError::InvalidBtree);
    }
    Ok(Some(child_fsbno))
}

/// Converts a physical XFS `fsblock` number into its 512-byte sector disk
/// address (`daddr`) stored in v5 `bb_blkno` / `blkno` fields.
pub fn fsblock_to_daddr(sb: &XfsSuperblock, fsbno: u64) -> Option<u64> {
    let byte_off = fsblock_to_byte_offset(sb, fsbno)?;
    Some(byte_off / 512)
}

/// Zero-alloc iterator over an XFS block-format directory (`XD2B` / `XD3B`).
///
/// Skips `0xFFFF`-tagged unused slots, checks entry record alignment and
/// trailing block-offset tags, and rejects empty names or names containing `/`
/// or `\0`.
pub struct BlockDirIter<'a> {
    bytes: &'a [u8],
    pos: usize,
    data_end: usize,
    leaf_count: u32,
    leaf_stale: u32,
    has_ftype: bool,
    failed: bool,
}

impl<'a> BlockDirIter<'a> {
    /// Validates the block-format directory header, optional v5 CRC32C/UUID/
    /// owner/blkno fields, and trailing leaf count/stale footer.
    pub fn new(
        buf: &'a [u8],
        sb: &XfsSuperblock,
        expected_fsbno: u64,
        expected_owner_ino: u64,
        has_ftype: bool,
    ) -> Result<Self, XfsError> {
        let expected_daddr = fsblock_to_daddr(sb, expected_fsbno).ok_or(XfsError::InvalidBtree)?;
        Self::new_inner(buf, sb, expected_daddr, expected_owner_ino, has_ftype, true)
    }

    pub(crate) fn new_inner(
        buf: &'a [u8],
        sb: &XfsSuperblock,
        expected_daddr: u64,
        expected_owner_ino: u64,
        has_ftype: bool,
        verify_crc: bool,
    ) -> Result<Self, XfsError> {
        let blk_len = usize::try_from(sb.block_size).map_err(|_| XfsError::BoundsOverflow)?;
        if buf.len() < blk_len {
            return Err(XfsError::BufferTooShort);
        }
        let block = &buf[..blk_len];
        let hdr_len = if sb.is_v5() {
            XFS_DIR3_DATA_HDR_LEN
        } else {
            XFS_DIR2_DATA_HDR_LEN
        };
        if blk_len < hdr_len + XFS_DIR2_BLOCK_TAIL_LEN {
            return Err(XfsError::BufferTooShort);
        }
        let magic = read_be_u32(block, 0x00)?;
        let expected_magic = if sb.is_v5() {
            XFS_DIR3_BLOCK_MAGIC
        } else {
            XFS_DIR2_BLOCK_MAGIC
        };
        if magic != expected_magic {
            return Err(XfsError::InvalidMagic);
        }
        if sb.is_v5() {
            if verify_crc && !xfs_verify_cksum(block, XFS_DIR3_DATA_CRC_OFFSET) {
                return Err(XfsError::ChecksumMismatch);
            }
            let blkno = read_be_u64(block, 0x08)?;
            if blkno != expected_daddr {
                return Err(XfsError::InvalidGeometry);
            }
            if block[0x18..0x28] != sb.effective_meta_uuid() {
                return Err(XfsError::UuidMismatch);
            }
            let owner = read_be_u64(block, 0x28)?;
            if owner != expected_owner_ino {
                return Err(XfsError::InvalidGeometry);
            }
        }

        let tail_off = blk_len - XFS_DIR2_BLOCK_TAIL_LEN;
        let leaf_count = read_be_u32(block, tail_off)?;
        let leaf_stale = read_be_u32(block, tail_off + 4)?;
        if leaf_stale > leaf_count {
            return Err(XfsError::InvalidGeometry);
        }
        let leaf_bytes = usize::try_from(leaf_count)
            .ok()
            .and_then(|c| c.checked_mul(XFS_DIR2_LEAF_ENTRY_LEN))
            .ok_or(XfsError::BoundsOverflow)?;
        let data_end = tail_off
            .checked_sub(leaf_bytes)
            .ok_or(XfsError::InvalidGeometry)?;
        if data_end < hdr_len {
            return Err(XfsError::InvalidGeometry);
        }

        Ok(Self {
            bytes: block,
            pos: hdr_len,
            data_end,
            leaf_count,
            leaf_stale,
            has_ftype,
            failed: false,
        })
    }

    /// Number of hash leaf entries recorded in the block tail.
    #[must_use]
    pub const fn leaf_count(&self) -> u32 {
        self.leaf_count
    }

    /// Number of stale leaf entries recorded in the block tail.
    #[must_use]
    pub const fn leaf_stale(&self) -> u32 {
        self.leaf_stale
    }
}

impl<'a> BlockDirIter<'a> {
    /// Decodes a single slot at `self.pos` without looping over consecutive
    /// unused slots. Returns `Ok(Some(entry))` for an active entry, `Ok(None)`
    /// after skipping an unused slot or reaching `data_end`, or `Err` on
    /// malformed data (setting `self.failed`).
    pub(crate) fn step_once(&mut self) -> Result<Option<XfsDirEntry<'a>>, XfsError> {
        if self.failed || self.pos >= self.data_end {
            return Ok(None);
        }
        let tag_or_hi = match read_be_u16(self.bytes, self.pos) {
            Ok(v) => v,
            Err(e) => {
                self.failed = true;
                return Err(e);
            }
        };
        if tag_or_hi == XFS_DIR2_DATA_UNUSED_TAG {
            let len = match read_be_u16(self.bytes, self.pos + 2) {
                Ok(v) => usize::from(v),
                Err(e) => {
                    self.failed = true;
                    return Err(e);
                }
            };
            if len < 8 || !len.is_multiple_of(8) {
                self.failed = true;
                return Err(XfsError::InvalidGeometry);
            }
            let next_pos = match self.pos.checked_add(len) {
                Some(v) if v <= self.data_end => v,
                _ => {
                    self.failed = true;
                    return Err(XfsError::InvalidGeometry);
                }
            };
            self.pos = next_pos;
            return Ok(None);
        }

        let ino = match read_be_u64(self.bytes, self.pos) {
            Ok(v) => v,
            Err(e) => {
                self.failed = true;
                return Err(e);
            }
        };
        let namelen = match self.bytes.get(self.pos + 8) {
            Some(&n) if n > 0 => usize::from(n),
            _ => {
                self.failed = true;
                return Err(XfsError::InvalidGeometry);
            }
        };
        let ftype_len = usize::from(self.has_ftype);
        let unpadded = 8 + 1 + namelen + ftype_len + 2;
        let rec_len = (unpadded + 7) & !7;
        let next_pos = match self.pos.checked_add(rec_len) {
            Some(v) if v <= self.data_end => v,
            _ => {
                self.failed = true;
                return Err(XfsError::BufferTooShort);
            }
        };
        let name_start = self.pos + 9;
        let name_end = name_start + namelen;
        let name = &self.bytes[name_start..name_end];
        let mut i = 0usize;
        while i < name.len() {
            if name[i] == 0 || name[i] == b'/' {
                self.failed = true;
                return Err(XfsError::InvalidGeometry);
            }
            i += 1;
        }
        let ftype = if self.has_ftype {
            self.bytes[name_end]
        } else {
            0
        };
        let trailer_tag = match read_be_u16(self.bytes, next_pos - 2) {
            Ok(v) => v,
            Err(e) => {
                self.failed = true;
                return Err(e);
            }
        };
        if u64::from(trailer_tag) != self.pos as u64 {
            self.failed = true;
            return Err(XfsError::InvalidGeometry);
        }
        self.pos = next_pos;
        Ok(Some(XfsDirEntry { ino, ftype, name }))
    }
}

impl<'a> Iterator for BlockDirIter<'a> {
    type Item = Result<XfsDirEntry<'a>, XfsError>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.failed && self.pos < self.data_end {
            match self.step_once() {
                Ok(Some(entry)) => return Some(Ok(entry)),
                Ok(None) => continue,
                Err(e) => return Some(Err(e)),
            }
        }
        None
    }
}

fn read_be_u16(buf: &[u8], off: usize) -> Result<u16, XfsError> {
    let end = off.checked_add(2).ok_or(XfsError::BoundsOverflow)?;
    if end > buf.len() {
        return Err(XfsError::BufferTooShort);
    }
    Ok(u16::from_be_bytes([buf[off], buf[off + 1]]))
}

fn read_be_u32(buf: &[u8], off: usize) -> Result<u32, XfsError> {
    let end = off.checked_add(4).ok_or(XfsError::BoundsOverflow)?;
    if end > buf.len() {
        return Err(XfsError::BufferTooShort);
    }
    Ok(u32::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn read_be_u64(buf: &[u8], off: usize) -> Result<u64, XfsError> {
    let end = off.checked_add(8).ok_or(XfsError::BoundsOverflow)?;
    if end > buf.len() {
        return Err(XfsError::BufferTooShort);
    }
    Ok(u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_UUID: [u8; 16] = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0,
        0x01,
    ];

    fn make_v5_sb() -> [u8; 512] {
        let mut sb = [0u8; 512];
        sb[0x00..0x04].copy_from_slice(&XFS_SB_MAGIC.to_be_bytes());
        sb[0x04..0x08].copy_from_slice(&4096u32.to_be_bytes());
        sb[0x08..0x10].copy_from_slice(&1000u64.to_be_bytes()); // dblocks = 4 MiB
        sb[0x20..0x30].copy_from_slice(&TEST_UUID);
        sb[0x38..0x40].copy_from_slice(&128u64.to_be_bytes());
        sb[0x54..0x58].copy_from_slice(&256u32.to_be_bytes()); // agblocks
        sb[0x58..0x5C].copy_from_slice(&4u32.to_be_bytes()); // agcount = ceil(1000/256)
        sb[0x64..0x66].copy_from_slice(&0x0005u16.to_be_bytes()); // v5
        sb[0x66..0x68].copy_from_slice(&512u16.to_be_bytes()); // sectsize
        sb[0x68..0x6A].copy_from_slice(&512u16.to_be_bytes()); // inodesize
        sb[0x6A..0x6C].copy_from_slice(&8u16.to_be_bytes()); // inopblock
        sb[0x78] = 12; // blocklog
        sb[0x79] = 9; // sectlog
        sb[0x7A] = 9; // inodelog
        sb[0x7B] = 3; // inopblog
        sb[0x7C] = 8; // agblklog (2^8 = 256)
        sb[0x7F] = 25; // imax_pct
        sb[0x80..0x88].copy_from_slice(&64u64.to_be_bytes());
        sb[0x88..0x90].copy_from_slice(&32u64.to_be_bytes());
        sb[0x90..0x98].copy_from_slice(&900u64.to_be_bytes());
        sb[0xD4..0xD8].copy_from_slice(&XFS_SB_FEAT_RO_COMPAT_FINOBT.to_be_bytes());
        let crc = xfs_compute_cksum(&sb, XFS_SB_CRC_OFFSET).unwrap();
        sb[XFS_SB_CRC_OFFSET..XFS_SB_CRC_OFFSET + 4].copy_from_slice(&crc.to_be_bytes());
        sb
    }

    fn make_v5_agf(seqno: u32, length: u32) -> [u8; 512] {
        let mut agf = [0u8; 512];
        agf[0x00..0x04].copy_from_slice(&XFS_AGF_MAGIC.to_be_bytes());
        agf[0x04..0x08].copy_from_slice(&1u32.to_be_bytes());
        agf[0x08..0x0C].copy_from_slice(&seqno.to_be_bytes());
        agf[0x0C..0x10].copy_from_slice(&length.to_be_bytes());
        agf[0x10..0x14].copy_from_slice(&1u32.to_be_bytes()); // bno root
        agf[0x14..0x18].copy_from_slice(&2u32.to_be_bytes()); // cnt root
        agf[0x20..0x24].copy_from_slice(&1u32.to_be_bytes()); // bno level
        agf[0x24..0x28].copy_from_slice(&1u32.to_be_bytes()); // cnt level
        agf[0x30..0x34].copy_from_slice(&0u32.to_be_bytes()); // flfirst
        agf[0x34..0x38].copy_from_slice(&1u32.to_be_bytes()); // fllast
        agf[0x38..0x3C].copy_from_slice(&2u32.to_be_bytes()); // flcount
        agf[0x3C..0x40].copy_from_slice(&100u32.to_be_bytes()); // freeblks
        agf[0x40..0x44].copy_from_slice(&50u32.to_be_bytes()); // longest
        agf[0x48..0x58].copy_from_slice(&TEST_UUID);
        let crc = xfs_compute_cksum(&agf, XFS_AGF_CRC_OFFSET).unwrap();
        agf[XFS_AGF_CRC_OFFSET..XFS_AGF_CRC_OFFSET + 4].copy_from_slice(&crc.to_be_bytes());
        agf
    }

    fn make_v5_agi(seqno: u32, length: u32) -> [u8; 512] {
        let mut agi = [0u8; 512];
        agi[0x00..0x04].copy_from_slice(&XFS_AGI_MAGIC.to_be_bytes());
        agi[0x04..0x08].copy_from_slice(&1u32.to_be_bytes());
        agi[0x08..0x0C].copy_from_slice(&seqno.to_be_bytes());
        agi[0x0C..0x10].copy_from_slice(&length.to_be_bytes());
        agi[0x10..0x14].copy_from_slice(&64u32.to_be_bytes()); // count
        agi[0x14..0x18].copy_from_slice(&3u32.to_be_bytes()); // root
        agi[0x18..0x1C].copy_from_slice(&1u32.to_be_bytes()); // level
        agi[0x1C..0x20].copy_from_slice(&32u32.to_be_bytes()); // freecount
        agi[0x128..0x138].copy_from_slice(&TEST_UUID);
        agi[0x148..0x14C].copy_from_slice(&4u32.to_be_bytes()); // free_root
        agi[0x14C..0x150].copy_from_slice(&1u32.to_be_bytes()); // free_level
        let crc = xfs_compute_cksum(&agi, XFS_AGI_CRC_OFFSET).unwrap();
        agi[XFS_AGI_CRC_OFFSET..XFS_AGI_CRC_OFFSET + 4].copy_from_slice(&crc.to_be_bytes());
        agi
    }

    fn make_v5_agfl(seqno: u32) -> [u8; 512] {
        let mut agfl = [0u8; 512];
        agfl[0x00..0x04].copy_from_slice(&XFS_AGFL_MAGIC.to_be_bytes());
        agfl[0x04..0x08].copy_from_slice(&seqno.to_be_bytes());
        agfl[0x08..0x18].copy_from_slice(&TEST_UUID);
        agfl[XFS_AGFL_V5_HDR_LEN..XFS_AGFL_V5_HDR_LEN + 4].copy_from_slice(&10u32.to_be_bytes());
        agfl[XFS_AGFL_V5_HDR_LEN + 4..XFS_AGFL_V5_HDR_LEN + 8]
            .copy_from_slice(&11u32.to_be_bytes());
        let crc = xfs_compute_cksum(&agfl, XFS_AGFL_CRC_OFFSET).unwrap();
        agfl[XFS_AGFL_CRC_OFFSET..XFS_AGFL_CRC_OFFSET + 4].copy_from_slice(&crc.to_be_bytes());
        agfl
    }

    #[test]
    fn crc32c_castagnoli_known_answer() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    }

    #[test]
    fn validates_xfs_v5_superblock_and_ag_headers() {
        let sb_buf = make_v5_sb();
        let sb = XfsSuperblock::parse_and_verify(&sb_buf).unwrap();
        assert!(sb.is_v5());
        assert_eq!(sb.total_data_bytes(), Some(1000 * 4096));
        assert_eq!(sb.expected_ag_length(3), Some(232));

        let agf_buf = make_v5_agf(0, 256);
        let agi_buf = make_v5_agi(0, 256);
        let agfl_buf = make_v5_agfl(0);
        let (agf, agi, agfl) = validate_ag_group(&sb, 0, &agf_buf, &agi_buf, &agfl_buf).unwrap();
        assert_eq!(agf.free_blocks, 100);
        assert_eq!(agi.free_count, 32);
        assert_eq!(agfl.active_count, 2);

        // Corrupt CRC is rejected.
        let mut bad_sb = sb_buf;
        bad_sb[0x90] ^= 0x01;
        assert_eq!(
            XfsSuperblock::parse_and_verify(&bad_sb).unwrap_err(),
            XfsError::ChecksumMismatch
        );

        // Wrong AG sequence number is rejected.
        assert_eq!(
            XfsAgfHeader::parse_and_verify(&agf_buf, &sb, 1).unwrap_err(),
            XfsError::InvalidAgGeometry
        );

        // Out-of-bounds AGFL entry is rejected.
        let mut bad_agfl = agfl_buf;
        bad_agfl[XFS_AGFL_V5_HDR_LEN..XFS_AGFL_V5_HDR_LEN + 4]
            .copy_from_slice(&999u32.to_be_bytes());
        let crc = xfs_compute_cksum(&bad_agfl, XFS_AGFL_CRC_OFFSET).unwrap();
        bad_agfl[XFS_AGFL_CRC_OFFSET..XFS_AGFL_CRC_OFFSET + 4].copy_from_slice(&crc.to_be_bytes());
        assert_eq!(
            XfsAgflHeader::parse_and_verify(&bad_agfl, &sb, &agf).unwrap_err(),
            XfsError::InvalidAgfl
        );
    }

    #[test]
    fn rejects_malformed_superblocks_and_uuid_mismatch() {
        assert_eq!(
            XfsSuperblock::parse_and_verify(&[0u8; 64]).unwrap_err(),
            XfsError::BufferTooShort
        );
        assert_eq!(
            XfsSuperblock::parse_and_verify(&[0u8; 512]).unwrap_err(),
            XfsError::InvalidMagic
        );

        let sb = XfsSuperblock::parse_and_verify(&make_v5_sb()).unwrap();
        let mut bad_agi = make_v5_agi(0, 256);
        bad_agi[0x128] ^= 0xFF;
        let crc = xfs_compute_cksum(&bad_agi, XFS_AGI_CRC_OFFSET).unwrap();
        bad_agi[XFS_AGI_CRC_OFFSET..XFS_AGI_CRC_OFFSET + 4].copy_from_slice(&crc.to_be_bytes());
        assert_eq!(
            XfsAgiHeader::parse_and_verify(&bad_agi, &sb, 0).unwrap_err(),
            XfsError::UuidMismatch
        );
    }

    #[test]
    fn parses_v3_inode_extents_offsets_and_shortform_dir() {
        let sb = XfsSuperblock::parse_and_verify(&make_v5_sb()).unwrap();
        assert_eq!(inode_to_byte_offset(&sb, 128), Some(16 * 4096));
        assert_eq!(fsblock_to_byte_offset(&sb, 256 + 10), Some(266 * 4096));
        assert_eq!(fsblock_to_byte_offset(&sb, 2000), None);

        let ext = XfsExtent {
            start_off: 4,
            start_block: 100,
            block_count: 8,
            unwritten: true,
        };
        let raw = encode_bmx_extent(&ext);
        assert_eq!(decode_bmx_extent(&raw, 1000).unwrap(), ext);
        assert_eq!(
            lookup_extent_in_fork(&raw, 1, 1000, 6).unwrap(),
            Some((102, true))
        );
        assert_eq!(lookup_extent_in_fork(&raw, 1, 1000, 0).unwrap(), None);

        // Zero-length extent must be rejected.
        let bad_ext = encode_bmx_extent(&XfsExtent {
            start_off: 0,
            start_block: 10,
            block_count: 0,
            unwritten: false,
        });
        assert_eq!(
            decode_bmx_extent(&bad_ext, 1000).unwrap_err(),
            XfsError::InvalidBtree
        );

        // Build a valid v3 shortform directory inode with 1 entry ("hello" -> ino 131).
        let mut ino_buf = [0u8; 512];
        ino_buf[0x00..0x02].copy_from_slice(&XFS_DINODE_MAGIC.to_be_bytes());
        ino_buf[0x02..0x04].copy_from_slice(&(XFS_S_IFDIR | 0o755).to_be_bytes());
        ino_buf[0x04] = 3; // v3
        ino_buf[0x05] = 1; // local
        ino_buf[0x10..0x14].copy_from_slice(&2u32.to_be_bytes());
        ino_buf[0x38..0x40].copy_from_slice(&20u64.to_be_bytes());
        ino_buf[0x90..0x98].copy_from_slice(&128u64.to_be_bytes());
        ino_buf[0x98..0xA8].copy_from_slice(&TEST_UUID);

        let f = XFS_DINODE_V3_LIT_OFFSET;
        ino_buf[f] = 1; // count
        ino_buf[f + 1] = 0; // i8count (32-bit inos)
        ino_buf[f + 2..f + 6].copy_from_slice(&128u32.to_be_bytes()); // parent
        ino_buf[f + 6] = 5; // namelen
        ino_buf[f + 9..f + 14].copy_from_slice(b"hello");
        ino_buf[f + 14] = 1; // ftype = reg
        ino_buf[f + 15..f + 19].copy_from_slice(&131u32.to_be_bytes());
        let crc = xfs_compute_cksum(&ino_buf, XFS_DINODE_CRC_OFFSET).unwrap();
        ino_buf[XFS_DINODE_CRC_OFFSET..XFS_DINODE_CRC_OFFSET + 4]
            .copy_from_slice(&crc.to_be_bytes());

        let inode = XfsInode::parse_and_verify(&ino_buf, &sb, 128).unwrap();
        assert!(inode.is_dir());
        let fork = inode.data_fork_slice(&ino_buf).unwrap();
        let mut iter = SfDirIter::new(fork, true).unwrap();
        assert_eq!(iter.parent_ino(), 128);
        let entry = iter.next().unwrap().unwrap();
        assert_eq!(entry.name, b"hello");
        assert_eq!(entry.ino, 131);
        assert_eq!(entry.ftype, 1);
        assert!(iter.next().is_none());
    }

    #[test]
    fn parses_v5_bmbt_btree_root_node_and_leaf_and_rejects_corruption() {
        let sb = XfsSuperblock::parse_and_verify(&make_v5_sb()).unwrap();
        let owner_ino = 131u64;

        // Build inode-embedded BMDR root: level=2, numrecs=2, maxrecs=2 (36-byte fork).
        let mut fork = [0u8; XFS_BMDR_HDR_LEN + 2 * 16];
        fork[0..2].copy_from_slice(&2u16.to_be_bytes());
        fork[2..4].copy_from_slice(&2u16.to_be_bytes());
        // keys: [0, 10]
        fork[4..12].copy_from_slice(&0u64.to_be_bytes());
        fork[12..20].copy_from_slice(&10u64.to_be_bytes());
        // ptrs: [20, 21]
        fork[20..28].copy_from_slice(&20u64.to_be_bytes());
        fork[28..36].copy_from_slice(&21u64.to_be_bytes());

        let root = XfsBmdrRoot::parse_and_verify(&fork).unwrap();
        assert_eq!(root.level, 2);
        assert_eq!(root.numrecs, 2);
        assert_eq!(root.maxrecs, 2);
        assert_eq!(root.select_child(&fork, 5, sb.dblocks).unwrap(), Some(20));
        assert_eq!(root.select_child(&fork, 12, sb.dblocks).unwrap(), Some(21));

        // Non-ascending keys must be rejected.
        let mut bad_fork = fork;
        bad_fork[12..20].copy_from_slice(&0u64.to_be_bytes());
        assert_eq!(
            XfsBmdrRoot::parse_and_verify(&bad_fork).unwrap_err(),
            XfsError::InvalidBtree
        );

        // Internal node at fsbno 20 (level=1, numrecs=1 -> leaf at fsbno 22).
        let mut node_buf = [0u8; 4096];
        let maxrecs = (4096 - XFS_BMBT_LBLOCK_CRC_LEN) / 16;
        node_buf[0x00..0x04].copy_from_slice(&XFS_BMAP_CRC_MAGIC.to_be_bytes());
        node_buf[0x04..0x06].copy_from_slice(&1u16.to_be_bytes()); // level 1
        node_buf[0x06..0x08].copy_from_slice(&1u16.to_be_bytes()); // numrecs 1
        node_buf[0x18..0x20].copy_from_slice(&fsblock_to_daddr(&sb, 20).unwrap().to_be_bytes());
        node_buf[0x28..0x38].copy_from_slice(&TEST_UUID);
        node_buf[0x38..0x40].copy_from_slice(&owner_ino.to_be_bytes());
        node_buf[XFS_BMBT_LBLOCK_CRC_LEN..XFS_BMBT_LBLOCK_CRC_LEN + 8]
            .copy_from_slice(&0u64.to_be_bytes());
        let ptr_off = XFS_BMBT_LBLOCK_CRC_LEN + maxrecs * 8;
        node_buf[ptr_off..ptr_off + 8].copy_from_slice(&22u64.to_be_bytes());
        let crc = xfs_compute_cksum(&node_buf, XFS_BMBT_CRC_OFFSET).unwrap();
        node_buf[XFS_BMBT_CRC_OFFSET..XFS_BMBT_CRC_OFFSET + 4].copy_from_slice(&crc.to_be_bytes());

        let node = XfsBmbtBlock::parse_and_verify(&node_buf, &sb, 20, owner_ino, 1).unwrap();
        assert_eq!(
            node.select_child(&node_buf, 3, sb.dblocks).unwrap(),
            Some(22)
        );

        // Leaf block at fsbno 22 (level=0, numrecs=2).
        let mut leaf_buf = [0u8; 4096];
        leaf_buf[0x00..0x04].copy_from_slice(&XFS_BMAP_CRC_MAGIC.to_be_bytes());
        leaf_buf[0x04..0x06].copy_from_slice(&0u16.to_be_bytes());
        leaf_buf[0x06..0x08].copy_from_slice(&2u16.to_be_bytes());
        leaf_buf[0x18..0x20].copy_from_slice(&fsblock_to_daddr(&sb, 22).unwrap().to_be_bytes());
        leaf_buf[0x28..0x38].copy_from_slice(&TEST_UUID);
        leaf_buf[0x38..0x40].copy_from_slice(&owner_ino.to_be_bytes());
        let e0 = encode_bmx_extent(&XfsExtent {
            start_off: 0,
            start_block: 50,
            block_count: 2,
            unwritten: false,
        });
        let e1 = encode_bmx_extent(&XfsExtent {
            start_off: 4,
            start_block: 60,
            block_count: 3,
            unwritten: true,
        });
        leaf_buf[XFS_BMBT_LBLOCK_CRC_LEN..XFS_BMBT_LBLOCK_CRC_LEN + 16].copy_from_slice(&e0);
        leaf_buf[XFS_BMBT_LBLOCK_CRC_LEN + 16..XFS_BMBT_LBLOCK_CRC_LEN + 32].copy_from_slice(&e1);
        let lcrc = xfs_compute_cksum(&leaf_buf, XFS_BMBT_CRC_OFFSET).unwrap();
        leaf_buf[XFS_BMBT_CRC_OFFSET..XFS_BMBT_CRC_OFFSET + 4].copy_from_slice(&lcrc.to_be_bytes());

        let leaf = XfsBmbtBlock::parse_and_verify(&leaf_buf, &sb, 22, owner_ino, 0).unwrap();
        assert_eq!(
            leaf.lookup_extent(&leaf_buf, sb.dblocks, 1).unwrap(),
            Some((51, false))
        );
        assert_eq!(leaf.lookup_extent(&leaf_buf, sb.dblocks, 2).unwrap(), None);
        assert_eq!(
            leaf.lookup_extent(&leaf_buf, sb.dblocks, 5).unwrap(),
            Some((61, true))
        );

        // Wrong owner inode must fail closed.
        assert_eq!(
            XfsBmbtBlock::parse_and_verify(&leaf_buf, &sb, 22, 999, 0).unwrap_err(),
            XfsError::InvalidBtree
        );
        // Corrupt CRC must fail closed.
        let mut bad_leaf = leaf_buf;
        bad_leaf[XFS_BMBT_LBLOCK_CRC_LEN + 15] ^= 0x01;
        assert_eq!(
            XfsBmbtBlock::parse_and_verify(&bad_leaf, &sb, 22, owner_ino, 0).unwrap_err(),
            XfsError::ChecksumMismatch
        );
        // Mismatched level must fail closed.
        assert_eq!(
            XfsBmbtBlock::parse_and_verify(&leaf_buf, &sb, 22, owner_ino, 1).unwrap_err(),
            XfsError::InvalidBtree
        );
    }

    #[test]
    fn parses_v5_block_format_directory_and_skips_unused_slots() {
        let sb = XfsSuperblock::parse_and_verify(&make_v5_sb()).unwrap();
        let dir_ino = 128u64;
        let dir_fsbno = 30u64;
        let mut blk = [0u8; 4096];

        blk[0x00..0x04].copy_from_slice(&XFS_DIR3_BLOCK_MAGIC.to_be_bytes());
        blk[0x08..0x10].copy_from_slice(&fsblock_to_daddr(&sb, dir_fsbno).unwrap().to_be_bytes());
        blk[0x18..0x28].copy_from_slice(&TEST_UUID);
        blk[0x28..0x30].copy_from_slice(&dir_ino.to_be_bytes());

        let write_entry = |b: &mut [u8], pos: usize, ino: u64, name: &[u8], ftype: u8| -> usize {
            let rec_len = (8 + 1 + name.len() + 1 + 2 + 7) & !7;
            b[pos..pos + 8].copy_from_slice(&ino.to_be_bytes());
            b[pos + 8] = name.len() as u8;
            b[pos + 9..pos + 9 + name.len()].copy_from_slice(name);
            b[pos + 9 + name.len()] = ftype;
            b[pos + rec_len - 2..pos + rec_len].copy_from_slice(&(pos as u16).to_be_bytes());
            pos + rec_len
        };

        let mut pos = XFS_DIR3_DATA_HDR_LEN;
        pos = write_entry(&mut blk, pos, dir_ino, b".", 2);
        pos = write_entry(&mut blk, pos, dir_ino, b"..", 2);
        // Unused 16-byte slot.
        blk[pos..pos + 2].copy_from_slice(&XFS_DIR2_DATA_UNUSED_TAG.to_be_bytes());
        blk[pos + 2..pos + 4].copy_from_slice(&16u16.to_be_bytes());
        pos += 16;
        pos = write_entry(&mut blk, pos, 140, b"readme.txt", 1);

        let tail_off = 4096 - XFS_DIR2_BLOCK_TAIL_LEN;
        let leaf_count = 3u32;
        let data_end = tail_off - (leaf_count as usize) * XFS_DIR2_LEAF_ENTRY_LEN;
        let rem = data_end - pos;
        blk[pos..pos + 2].copy_from_slice(&XFS_DIR2_DATA_UNUSED_TAG.to_be_bytes());
        blk[pos + 2..pos + 4].copy_from_slice(&(rem as u16).to_be_bytes());
        blk[tail_off..tail_off + 4].copy_from_slice(&leaf_count.to_be_bytes());
        blk[tail_off + 4..tail_off + 8].copy_from_slice(&0u32.to_be_bytes());

        let crc = xfs_compute_cksum(&blk, XFS_DIR3_DATA_CRC_OFFSET).unwrap();
        blk[XFS_DIR3_DATA_CRC_OFFSET..XFS_DIR3_DATA_CRC_OFFSET + 4]
            .copy_from_slice(&crc.to_be_bytes());

        let iter = BlockDirIter::new(&blk, &sb, dir_fsbno, dir_ino, true).unwrap();
        assert_eq!(iter.leaf_count(), 3);
        let mut entries = [("", 0u64, 0u8); 3];
        let mut count = 0usize;
        for item in iter {
            let e = item.unwrap();
            entries[count] = (core::str::from_utf8(e.name).unwrap(), e.ino, e.ftype);
            count += 1;
        }
        assert_eq!(count, 3);
        assert_eq!(entries[0], (".", dir_ino, 2));
        assert_eq!(entries[1], ("..", dir_ino, 2));
        assert_eq!(entries[2], ("readme.txt", 140, 1));

        // Corrupt trailing tag must fail closed.
        let mut bad_tag = blk;
        bad_tag[XFS_DIR3_DATA_HDR_LEN + 14..XFS_DIR3_DATA_HDR_LEN + 16]
            .copy_from_slice(&0u16.to_be_bytes());
        let bcrc = xfs_compute_cksum(&bad_tag, XFS_DIR3_DATA_CRC_OFFSET).unwrap();
        bad_tag[XFS_DIR3_DATA_CRC_OFFSET..XFS_DIR3_DATA_CRC_OFFSET + 4]
            .copy_from_slice(&bcrc.to_be_bytes());
        let mut it = BlockDirIter::new(&bad_tag, &sb, dir_fsbno, dir_ino, true).unwrap();
        assert_eq!(it.next().unwrap().unwrap_err(), XfsError::InvalidGeometry);
    }
}
