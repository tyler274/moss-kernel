//! Pure-safe `/dev/zram0` control uAPI, fixed-layout little-endian request/reply
//! codecs, and [`ZramController`] combining [`ZramDevice`], [`CodecDispatch`]
//! (`RleSame`, `Lz4`, `Zstd`-light), [`MglruReclaimer`], [`ZswapShrinker`], and
//! [`WatermarkCoordinator`].
//!
//! All wire structs are serialized explicitly as little-endian byte arrays with
//! zero raw pointer casts and zero padding bytes.

#![forbid(unsafe_code)]

use alloc::collections::BTreeMap;

use crate::cgroup::{
    CgroupId, CgroupZswapConfig, CgroupZswapController, CgroupZswapError, CgroupZswapStats,
    parse_zswap_max, parse_zswap_writeback,
};
use crate::codecs::{CodecCapabilities, CodecDispatch, CodecKind, PoolCodecAdapter};
use crate::mglru::{MglruReclaimer, ReclaimConfig, ReclaimPolicy, ReclaimPolicyStats};
use crate::shrinker::{ShrinkerConfig, ZswapShrinker};
use crate::watermark::{MemoryTelemetry, PressureLevel, WatermarkConfig, WatermarkCoordinator};
use crate::zram::{
    BackingDeviceKind, InMemoryBackingStore, KeyedTestCipher, PageSensitivity, SECTOR_SIZE,
    SECTORS_PER_PAGE, ZramConfig, ZramDevice, ZramError,
};
use crate::{PAGE_SIZE, ZswapError};

/// Flag bit in [`ZramPageHeader::flags`] indicating an `mlock(2)`-locked page
/// that must never be compressed or swapped.
pub const ZRAM_PAGE_FLAG_MLOCKED: u8 = 0x01;

/// Canonical VMA name for `memfd_secret(2)` mappings in Moss.
pub const MEMFD_SECRET_VMA_NAME: &str = "[anon:secret]";

/// Classification metadata for an anonymous page entering swap-out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AnonSwapMeta {
    /// Optional VMA label (e.g. `Some("[anon:secret]")`).
    pub vma_name: Option<&'static str>,
    /// Explicit sensitivity class.
    pub sensitivity: Option<PageSensitivity>,
    /// Whether the page belongs to an `mlock(2)`-locked range.
    pub mlocked: bool,
    /// Whether the owning task runs in a hard real-time partition.
    pub is_hard_rt: bool,
    /// Whether the page is currently pinned for active DMA.
    pub is_dma_pinned: bool,
    /// Whether the page belongs to a hypervisor-isolated VTL1 domain.
    pub is_vtl1_private: bool,
}

const fn const_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut i = 0;
    while i < ab.len() {
        if ab[i] != bb[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Derives the strictest applicable [`PageSensitivity`] for an anonymous page.
#[must_use]
pub const fn classify_anon_page(meta: AnonSwapMeta) -> PageSensitivity {
    if let Some(s) = meta.sensitivity
        && !s.is_swappable()
    {
        return s;
    }
    if let Some(name) = meta.vma_name
        && const_str_eq(name, MEMFD_SECRET_VMA_NAME)
    {
        return PageSensitivity::MemfdSecret;
    }
    if meta.is_vtl1_private {
        return PageSensitivity::Vtl1Private;
    }
    if meta.is_dma_pinned {
        return PageSensitivity::DmaPinned;
    }
    if meta.is_hard_rt {
        return PageSensitivity::HardRtPartition;
    }
    PageSensitivity::Normal
}

/// Evaluates whether an anonymous page may be swapped out into `zswap`/zram.
#[inline]
pub const fn anon_page_swappable(meta: AnonSwapMeta) -> Result<(), ZramError> {
    check_swap_eligible(classify_anon_page(meta), meta.mlocked)
}

/// Evaluates combined sensitivity and `mlock(2)` eligibility, returning
/// [`ZramError::NonSwappable`] for any protected or locked page.
#[inline]
pub const fn check_swap_eligible(
    sensitivity: PageSensitivity,
    mlocked: bool,
) -> Result<(), ZramError> {
    if mlocked {
        return Err(ZramError::NonSwappable);
    }
    sensitivity.check_swappable()
}

/// Bounds a watermark writeback directive by the shrinker's per-pass page cap.
#[inline]
#[must_use]
pub const fn bounded_writeback_budget(directive_wb_pages: u64, shrinker_max_pages: usize) -> usize {
    let cap = shrinker_max_pages as u64;
    if directive_wb_pages < cap {
        directive_wb_pages as usize
    } else {
        shrinker_max_pages
    }
}

/// Combined outcome of one cooperative `Moss-ZFS` ARC + MGLRU + cgroup zswap
/// pressure-coordination pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PressureCoordinationReport {
    /// Watermark evaluation result for this tick.
    pub watermark: ZramWatermarkResult,
    /// Number of entries promoted during the MGLRU aging walk.
    pub mglru_aged_entries: usize,
    /// Oldest active MGLRU generation sequence after aging.
    pub mglru_min_seq: u64,
    /// Youngest active MGLRU generation sequence after aging.
    pub mglru_max_seq: u64,
    /// Number of pages written back to backing storage and uncharged from cgroups.
    pub writeback_pages_completed: usize,
    /// Number of cold candidates kept in RAM because cgroup `memory.zswap.writeback=0`.
    pub writeback_denied_by_cgroup: usize,
    /// Live root cgroup `memory.zswap.current` after coordination.
    pub root_cgroup_current_bytes: u64,
    /// `true` when pool hysteresis allows new compressed stores.
    pub pool_accepting: bool,
}

/// Linux-style ioctl magic byte (`'Z'`) reserved for `/dev/zram0` control ops.
pub const ZRAM_IOCTL_MAGIC: u8 = b'Z';

const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;
const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;
const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> usize {
    ((dir << IOC_DIRSHIFT)
        | ((ty as u32) << IOC_TYPESHIFT)
        | ((nr as u32) << IOC_NRSHIFT)
        | (((size as u32) & ((1 << IOC_SIZEBITS) - 1)) << IOC_SIZESHIFT)) as usize
}

/// Wire size of [`ZramDisksizeReq`].
pub const ZRAM_DISKSIZE_REQ_SIZE: usize = 8;
/// Wire size of [`ZramCodecReq`].
pub const ZRAM_CODEC_REQ_SIZE: usize = 8;
/// Wire size of [`ZramStatsSnapshot`].
pub const ZRAM_STATS_SNAPSHOT_SIZE: usize = 192;
/// Wire size of [`ZramPageReq`] (`page_idx(8) + sensitivity(1) + flags(1) + reserved(6) + now_ms(8) + data(4096)`).
pub const ZRAM_PAGE_REQ_HEADER_SIZE: usize = 24;
/// Total wire size of [`ZramPageReq`].
pub const ZRAM_PAGE_REQ_SIZE: usize = ZRAM_PAGE_REQ_HEADER_SIZE + PAGE_SIZE;
/// Wire size of [`ZramDiscardReq`].
pub const ZRAM_DISCARD_REQ_SIZE: usize = 16;
/// Wire size of [`ZramShrinkReq`].
pub const ZRAM_SHRINK_REQ_SIZE: usize = 16;
/// Wire size of [`ZramShrinkResult`].
pub const ZRAM_SHRINK_RESULT_SIZE: usize = 48;
/// Wire size of [`ZramWatermarkReq`].
pub const ZRAM_WATERMARK_REQ_SIZE: usize = 64;
/// Wire size of [`ZramWatermarkResult`].
pub const ZRAM_WATERMARK_RESULT_SIZE: usize = 40;
/// Wire size of [`ZramMemLimitReq`].
pub const ZRAM_MEM_LIMIT_REQ_SIZE: usize = 16;
/// Wire size of [`ZramBackingCheckReq`].
pub const ZRAM_BACKING_CHECK_REQ_SIZE: usize = 4;

/// Set logical disksize in bytes (must be non-zero, `PAGE_SIZE`-aligned, device empty).
pub const ZRAM_IOC_SET_DISKSIZE: usize =
    ioc(IOC_WRITE, ZRAM_IOCTL_MAGIC, 0x01, ZRAM_DISKSIZE_REQ_SIZE);
/// Select compression codec (`RleSame`, `Lz4`, `Zstd`-light) while device is empty.
pub const ZRAM_IOC_SET_CODEC: usize = ioc(IOC_WRITE, ZRAM_IOCTL_MAGIC, 0x02, ZRAM_CODEC_REQ_SIZE);
/// Query a [`ZramStatsSnapshot`].
pub const ZRAM_IOC_GET_STATS: usize =
    ioc(IOC_READ, ZRAM_IOCTL_MAGIC, 0x03, ZRAM_STATS_SNAPSHOT_SIZE);
/// Discard and zeroize all mapped pages and reset MGLRU/shrinker tracking.
pub const ZRAM_IOC_RESET: usize = ioc(IOC_NONE, ZRAM_IOCTL_MAGIC, 0x04, 0);
/// Write a single page with explicit [`PageSensitivity`] enforcement.
pub const ZRAM_IOC_WRITE_PAGE: usize = ioc(IOC_WRITE, ZRAM_IOCTL_MAGIC, 0x05, ZRAM_PAGE_REQ_SIZE);
/// Read a single decompressed page and record an MGLRU access.
pub const ZRAM_IOC_READ_PAGE: usize = ioc(
    IOC_READ | IOC_WRITE,
    ZRAM_IOCTL_MAGIC,
    0x06,
    ZRAM_PAGE_REQ_SIZE,
);
/// Discard (`BLKDISCARD`) a sector range and prune MGLRU entries.
pub const ZRAM_IOC_DISCARD: usize = ioc(IOC_WRITE, ZRAM_IOCTL_MAGIC, 0x07, ZRAM_DISCARD_REQ_SIZE);
/// Execute a bounded proactive [`ZswapShrinker`] + [`MglruReclaimer`] pass.
pub const ZRAM_IOC_SHRINK: usize = ioc(
    IOC_READ | IOC_WRITE,
    ZRAM_IOCTL_MAGIC,
    0x08,
    ZRAM_SHRINK_RESULT_SIZE,
);
/// Evaluate cooperative ARC + `zswap` memory-pressure watermarks.
pub const ZRAM_IOC_EVAL_WATERMARK: usize = ioc(
    IOC_READ | IOC_WRITE,
    ZRAM_IOCTL_MAGIC,
    0x09,
    ZRAM_WATERMARK_REQ_SIZE,
);
/// Update runtime slab memory limits (`max_pages`, `max_bytes`).
pub const ZRAM_IOC_SET_MEM_LIMIT: usize =
    ioc(IOC_WRITE, ZRAM_IOCTL_MAGIC, 0x0A, ZRAM_MEM_LIMIT_REQ_SIZE);
/// Validate a backing device kind against the anti-double-compression guard.
pub const ZRAM_IOC_CHECK_BACKING: usize = ioc(
    IOC_WRITE,
    ZRAM_IOCTL_MAGIC,
    0x0B,
    ZRAM_BACKING_CHECK_REQ_SIZE,
);

/// Default logical `/dev/zram0` capacity on boot (16 MiB = 4096 pages).
pub const DEFAULT_ZRAM_DISKSIZE_PAGES: u64 = 4096;
/// Default slab memory limit for `/dev/zram0` (4 MiB = 1024 pages).
pub const DEFAULT_ZRAM_MEM_LIMIT_PAGES: usize = 1024;
/// Default compression codec for `/dev/zram0`.
pub const DEFAULT_ZRAM_CODEC: CodecKind = CodecKind::Lz4;

/// Decodes a wire codec identifier into [`CodecKind`].
pub const fn decode_codec_kind(raw: u8) -> Result<CodecKind, ZramError> {
    match raw {
        0 => Ok(CodecKind::RleSame),
        1 => Ok(CodecKind::Lz4),
        2 => Ok(CodecKind::Zstd),
        _ => Err(ZramError::InvalidConfig),
    }
}

/// Encodes a [`CodecKind`] into its wire identifier.
#[must_use]
pub const fn encode_codec_kind(kind: CodecKind) -> u8 {
    match kind {
        CodecKind::RleSame => 0,
        CodecKind::Lz4 => 1,
        CodecKind::Zstd => 2,
    }
}

/// Decodes a wire sensitivity identifier into [`PageSensitivity`].
pub const fn decode_sensitivity(raw: u8) -> Result<PageSensitivity, ZramError> {
    match raw {
        0 => Ok(PageSensitivity::Normal),
        1 => Ok(PageSensitivity::MemfdSecret),
        2 => Ok(PageSensitivity::Vtl1Private),
        3 => Ok(PageSensitivity::DmaPinned),
        4 => Ok(PageSensitivity::HardRtPartition),
        _ => Err(ZramError::InvalidConfig),
    }
}

/// Encodes a [`PageSensitivity`] into its wire identifier.
#[must_use]
pub const fn encode_sensitivity(sensitivity: PageSensitivity) -> u8 {
    match sensitivity {
        PageSensitivity::Normal => 0,
        PageSensitivity::MemfdSecret => 1,
        PageSensitivity::Vtl1Private => 2,
        PageSensitivity::DmaPinned => 3,
        PageSensitivity::HardRtPartition => 4,
    }
}

/// Decodes a wire backing device kind into [`BackingDeviceKind`].
pub const fn decode_backing_kind(raw: u32) -> Result<BackingDeviceKind, ZramError> {
    match raw {
        0 => Ok(BackingDeviceKind::RawBlock),
        1 => Ok(BackingDeviceKind::Nvme),
        2 => Ok(BackingDeviceKind::Zram),
        _ => Err(ZramError::InvalidConfig),
    }
}

/// Encodes a [`PressureLevel`] into its wire byte representation.
#[must_use]
pub const fn encode_pressure_level(level: PressureLevel) -> u8 {
    match level {
        PressureLevel::Nominal => 0,
        PressureLevel::Elevated => 1,
        PressureLevel::High => 2,
        PressureLevel::Critical => 3,
    }
}

fn read_u16_le(src: &[u8], off: usize) -> Result<u16, ZramError> {
    let bytes: [u8; 2] = src
        .get(off..off + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or(ZramError::InvalidConfig)?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(src: &[u8], off: usize) -> Result<u32, ZramError> {
    let bytes: [u8; 4] = src
        .get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or(ZramError::InvalidConfig)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(src: &[u8], off: usize) -> Result<u64, ZramError> {
    let bytes: [u8; 8] = src
        .get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or(ZramError::InvalidConfig)?;
    Ok(u64::from_le_bytes(bytes))
}

fn write_u64_le(dst: &mut [u8], off: usize, val: u64) {
    dst[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

/// Request payload for [`ZRAM_IOC_SET_DISKSIZE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramDisksizeReq {
    /// Desired logical disksize in bytes (must be non-zero and `PAGE_SIZE`-aligned).
    pub disksize_bytes: u64,
}

impl ZramDisksizeReq {
    /// Decodes a [`ZramDisksizeReq`] from little-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ZramError> {
        if bytes.len() < ZRAM_DISKSIZE_REQ_SIZE {
            return Err(ZramError::InvalidConfig);
        }
        let disksize_bytes = read_u64_le(bytes, 0)?;
        if disksize_bytes == 0 || !disksize_bytes.is_multiple_of(PAGE_SIZE as u64) {
            return Err(ZramError::InvalidConfig);
        }
        Ok(Self { disksize_bytes })
    }

    /// Encodes this request into little-endian wire bytes.
    #[must_use]
    pub const fn encode(self) -> [u8; ZRAM_DISKSIZE_REQ_SIZE] {
        self.disksize_bytes.to_le_bytes()
    }
}

/// Request payload for [`ZRAM_IOC_SET_CODEC`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramCodecReq {
    /// Compression codec selection.
    pub codec: CodecKind,
    /// `ZstdLightCodec` compression level (`1..=3`; ignored for non-Zstd codecs if `0`).
    pub zstd_level: u8,
    /// Early incompressibility short-circuit ratio cutoff in permille (`0..=1000`).
    pub max_ratio_permille: u16,
}

impl ZramCodecReq {
    /// Decodes a [`ZramCodecReq`] from little-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ZramError> {
        if bytes.len() < ZRAM_CODEC_REQ_SIZE {
            return Err(ZramError::InvalidConfig);
        }
        let codec = decode_codec_kind(bytes[0])?;
        let raw_level = bytes[1];
        let zstd_level = match codec {
            CodecKind::Zstd if raw_level == 0 => 1,
            CodecKind::Zstd if (1..=3).contains(&raw_level) => raw_level,
            CodecKind::Zstd => return Err(ZramError::InvalidConfig),
            CodecKind::RleSame | CodecKind::Lz4 => {
                if raw_level == 0 {
                    1
                } else if (1..=3).contains(&raw_level) {
                    raw_level
                } else {
                    return Err(ZramError::InvalidConfig);
                }
            }
        };
        let max_ratio_permille = read_u16_le(bytes, 2)?;
        if max_ratio_permille > crate::codecs::MAX_RATIO_PERMILLE {
            return Err(ZramError::InvalidConfig);
        }
        let reserved = read_u32_le(bytes, 4)?;
        if reserved != 0 {
            return Err(ZramError::InvalidConfig);
        }
        Ok(Self {
            codec,
            zstd_level,
            max_ratio_permille,
        })
    }

    /// Encodes this request into little-endian wire bytes.
    #[must_use]
    pub const fn encode(self) -> [u8; ZRAM_CODEC_REQ_SIZE] {
        let ratio = self.max_ratio_permille.to_le_bytes();
        [
            encode_codec_kind(self.codec),
            self.zstd_level,
            ratio[0],
            ratio[1],
            0,
            0,
            0,
            0,
        ]
    }
}

/// Request header for [`ZRAM_IOC_WRITE_PAGE`] and [`ZRAM_IOC_READ_PAGE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramPageHeader {
    /// Target logical page index (`0..disksize_pages`).
    pub page_idx: u64,
    /// Page sensitivity classification (checked on write).
    pub sensitivity: PageSensitivity,
    /// Page flags (`0` or [`ZRAM_PAGE_FLAG_MLOCKED`]).
    pub flags: u8,
    /// Monotonic timestamp in milliseconds for MGLRU aging/access tracking.
    pub now_ms: u64,
}

impl ZramPageHeader {
    /// Decodes a [`ZramPageHeader`] from little-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ZramError> {
        if bytes.len() < ZRAM_PAGE_REQ_HEADER_SIZE {
            return Err(ZramError::InvalidConfig);
        }
        let page_idx = read_u64_le(bytes, 0)?;
        let sensitivity = decode_sensitivity(bytes[8])?;
        let flags = bytes[9];
        if (flags & !ZRAM_PAGE_FLAG_MLOCKED) != 0 || bytes[10..16].iter().any(|&b| b != 0) {
            return Err(ZramError::InvalidConfig);
        }
        let now_ms = read_u64_le(bytes, 16)?;
        Ok(Self {
            page_idx,
            sensitivity,
            flags,
            now_ms,
        })
    }

    /// Encodes this header into little-endian wire bytes.
    #[must_use]
    pub fn encode(self) -> [u8; ZRAM_PAGE_REQ_HEADER_SIZE] {
        let mut out = [0u8; ZRAM_PAGE_REQ_HEADER_SIZE];
        write_u64_le(&mut out, 0, self.page_idx);
        out[8] = encode_sensitivity(self.sensitivity);
        out[9] = self.flags;
        write_u64_le(&mut out, 16, self.now_ms);
        out
    }
}

/// Request payload for [`ZRAM_IOC_DISCARD`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramDiscardReq {
    /// Starting 512-byte sector index.
    pub start_sector: u64,
    /// Number of 512-byte sectors to discard.
    pub sector_count: u64,
}

impl ZramDiscardReq {
    /// Decodes a [`ZramDiscardReq`] from little-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ZramError> {
        if bytes.len() < ZRAM_DISCARD_REQ_SIZE {
            return Err(ZramError::InvalidConfig);
        }
        Ok(Self {
            start_sector: read_u64_le(bytes, 0)?,
            sector_count: read_u64_le(bytes, 8)?,
        })
    }

    /// Encodes this request into little-endian wire bytes.
    #[must_use]
    pub fn encode(self) -> [u8; ZRAM_DISCARD_REQ_SIZE] {
        let mut out = [0u8; ZRAM_DISCARD_REQ_SIZE];
        write_u64_le(&mut out, 0, self.start_sector);
        write_u64_le(&mut out, 8, self.sector_count);
        out
    }
}

/// Request payload for [`ZRAM_IOC_SHRINK`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramShrinkReq {
    /// Monotonic timestamp in milliseconds for MGLRU TTL evaluation.
    pub now_ms: u64,
    /// When `true`, bypasses MGLRU `min_ttl_ms` protection.
    pub emergency: bool,
}

impl ZramShrinkReq {
    /// Decodes a [`ZramShrinkReq`] from little-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ZramError> {
        if bytes.len() < ZRAM_SHRINK_REQ_SIZE {
            return Err(ZramError::InvalidConfig);
        }
        let now_ms = read_u64_le(bytes, 0)?;
        let emergency = match bytes[8] {
            0 => false,
            1 => true,
            _ => return Err(ZramError::InvalidConfig),
        };
        if bytes[9..16].iter().any(|&b| b != 0) {
            return Err(ZramError::InvalidConfig);
        }
        Ok(Self { now_ms, emergency })
    }

    /// Encodes this request into little-endian wire bytes.
    #[must_use]
    pub fn encode(self) -> [u8; ZRAM_SHRINK_REQ_SIZE] {
        let mut out = [0u8; ZRAM_SHRINK_REQ_SIZE];
        write_u64_le(&mut out, 0, self.now_ms);
        out[8] = u8::from(self.emergency);
        out
    }
}

/// Reply payload for [`ZRAM_IOC_SHRINK`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramShrinkResult {
    /// Pages selected and written back during this pass (`0` without backing store).
    pub pages_written: u64,
    /// Coalesced BIO descriptors issued during this pass.
    pub bios_issued: u64,
    /// Individual page writebacks eliminated by contiguous merging.
    pub bios_merged: u64,
    /// Compressed slab bytes reclaimed during this pass.
    pub compressed_bytes_reclaimed: u64,
    /// Entries promoted by the MGLRU aging walk.
    pub aged_entries: u64,
    /// `true` when the pool hysteresis allows new compressed stores.
    pub pool_accepting: bool,
}

impl ZramShrinkResult {
    /// Encodes this result into little-endian wire bytes.
    #[must_use]
    pub fn encode(self) -> [u8; ZRAM_SHRINK_RESULT_SIZE] {
        let mut out = [0u8; ZRAM_SHRINK_RESULT_SIZE];
        write_u64_le(&mut out, 0, self.pages_written);
        write_u64_le(&mut out, 8, self.bios_issued);
        write_u64_le(&mut out, 16, self.bios_merged);
        write_u64_le(&mut out, 24, self.compressed_bytes_reclaimed);
        write_u64_le(&mut out, 32, self.aged_entries);
        out[40] = u8::from(self.pool_accepting);
        out
    }

    /// Decodes a [`ZramShrinkResult`] from little-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ZramError> {
        if bytes.len() < ZRAM_SHRINK_RESULT_SIZE {
            return Err(ZramError::InvalidConfig);
        }
        let pool_accepting = match bytes[40] {
            0 => false,
            1 => true,
            _ => return Err(ZramError::InvalidConfig),
        };
        Ok(Self {
            pages_written: read_u64_le(bytes, 0)?,
            bios_issued: read_u64_le(bytes, 8)?,
            bios_merged: read_u64_le(bytes, 16)?,
            compressed_bytes_reclaimed: read_u64_le(bytes, 24)?,
            aged_entries: read_u64_le(bytes, 32)?,
            pool_accepting,
        })
    }
}

/// Request payload for [`ZRAM_IOC_EVAL_WATERMARK`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramWatermarkReq {
    /// Telemetry snapshot forwarded to [`WatermarkCoordinator::evaluate`].
    pub telemetry: MemoryTelemetry,
}

impl ZramWatermarkReq {
    /// Decodes a [`ZramWatermarkReq`] from little-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ZramError> {
        if bytes.len() < ZRAM_WATERMARK_REQ_SIZE {
            return Err(ZramError::InvalidConfig);
        }
        Ok(Self {
            telemetry: MemoryTelemetry {
                total_pages: read_u64_le(bytes, 0)?,
                free_pages: read_u64_le(bytes, 8)?,
                arc_pages: read_u64_le(bytes, 16)?,
                arc_clean_pages: read_u64_le(bytes, 24)?,
                anon_cold_pages: read_u64_le(bytes, 32)?,
                zswap_pages: read_u64_le(bytes, 40)?,
                zswap_max_pages: read_u64_le(bytes, 48)?,
                swap_backing_free_pages: read_u64_le(bytes, 56)?,
            },
        })
    }

    /// Encodes this request into little-endian wire bytes.
    #[must_use]
    pub fn encode(self) -> [u8; ZRAM_WATERMARK_REQ_SIZE] {
        let t = self.telemetry;
        let mut out = [0u8; ZRAM_WATERMARK_REQ_SIZE];
        write_u64_le(&mut out, 0, t.total_pages);
        write_u64_le(&mut out, 8, t.free_pages);
        write_u64_le(&mut out, 16, t.arc_pages);
        write_u64_le(&mut out, 24, t.arc_clean_pages);
        write_u64_le(&mut out, 32, t.anon_cold_pages);
        write_u64_le(&mut out, 40, t.zswap_pages);
        write_u64_le(&mut out, 48, t.zswap_max_pages);
        write_u64_le(&mut out, 56, t.swap_backing_free_pages);
        out
    }
}

/// Reply payload for [`ZRAM_IOC_EVAL_WATERMARK`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramWatermarkResult {
    /// Active pressure level after hysteresis evaluation.
    pub level: PressureLevel,
    /// Remaining damping cooldown ticks.
    pub cooldown_remaining: u32,
    /// Clean `Moss-ZFS` ARC pages requested to evict.
    pub arc_shrink_pages: u64,
    /// Cold anonymous pages requested to compress into `zswap`.
    pub zswap_compress_pages: u64,
    /// Cold `zswap` pages requested to write back to backing swap.
    pub zswap_writeback_pages: u64,
    /// Cumulative pressure-level transitions observed.
    pub total_transitions: u64,
}

impl ZramWatermarkResult {
    /// Encodes this result into little-endian wire bytes.
    #[must_use]
    pub fn encode(self) -> [u8; ZRAM_WATERMARK_RESULT_SIZE] {
        let mut out = [0u8; ZRAM_WATERMARK_RESULT_SIZE];
        out[0] = encode_pressure_level(self.level);
        out[4..8].copy_from_slice(&self.cooldown_remaining.to_le_bytes());
        write_u64_le(&mut out, 8, self.arc_shrink_pages);
        write_u64_le(&mut out, 16, self.zswap_compress_pages);
        write_u64_le(&mut out, 24, self.zswap_writeback_pages);
        write_u64_le(&mut out, 32, self.total_transitions);
        out
    }

    /// Decodes a [`ZramWatermarkResult`] from little-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ZramError> {
        if bytes.len() < ZRAM_WATERMARK_RESULT_SIZE {
            return Err(ZramError::InvalidConfig);
        }
        let level = match bytes[0] {
            0 => PressureLevel::Nominal,
            1 => PressureLevel::Elevated,
            2 => PressureLevel::High,
            3 => PressureLevel::Critical,
            _ => return Err(ZramError::InvalidConfig),
        };
        Ok(Self {
            level,
            cooldown_remaining: read_u32_le(bytes, 4)?,
            arc_shrink_pages: read_u64_le(bytes, 8)?,
            zswap_compress_pages: read_u64_le(bytes, 16)?,
            zswap_writeback_pages: read_u64_le(bytes, 24)?,
            total_transitions: read_u64_le(bytes, 32)?,
        })
    }
}

/// Request payload for [`ZRAM_IOC_SET_MEM_LIMIT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramMemLimitReq {
    /// Maximum slab pages allocated in RAM.
    pub max_pages: u64,
    /// Maximum slab bytes allocated in RAM.
    pub max_bytes: u64,
}

impl ZramMemLimitReq {
    /// Decodes a [`ZramMemLimitReq`] from little-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ZramError> {
        if bytes.len() < ZRAM_MEM_LIMIT_REQ_SIZE {
            return Err(ZramError::InvalidConfig);
        }
        Ok(Self {
            max_pages: read_u64_le(bytes, 0)?,
            max_bytes: read_u64_le(bytes, 8)?,
        })
    }

    /// Encodes this request into little-endian wire bytes.
    #[must_use]
    pub fn encode(self) -> [u8; ZRAM_MEM_LIMIT_REQ_SIZE] {
        let mut out = [0u8; ZRAM_MEM_LIMIT_REQ_SIZE];
        write_u64_le(&mut out, 0, self.max_pages);
        write_u64_le(&mut out, 8, self.max_bytes);
        out
    }
}

/// Fixed-size little-endian snapshot returned by [`ZRAM_IOC_GET_STATS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramStatsSnapshot {
    /// Logical disksize in bytes.
    pub disksize_bytes: u64,
    /// Configured slab byte limit.
    pub mem_limit_bytes: u64,
    /// Active compression codec wire identifier.
    pub codec_id: u8,
    /// Active `ZstdLightCodec` level (`1..=3`).
    pub zstd_level: u8,
    /// Active `PressureLevel` wire identifier.
    pub watermark_level: u8,
    /// `true` when pool hysteresis allows new stores.
    pub pool_accepting: bool,
    /// Configured compression stream count.
    pub streams: u32,
    /// Currently mapped logical pages.
    pub mapped_pages: u64,
    /// Currently mapped `same_filled` pages.
    pub same_filled_pages: u64,
    /// Currently mapped incompressible (`raw`) pages.
    pub incompressible_pages: u64,
    /// Currently written-back pages.
    pub written_back_pages: u64,
    /// Currently allocated slab pages.
    pub slab_allocated_pages: u64,
    /// Currently allocated slab bytes.
    pub slab_allocated_bytes: u64,
    /// Peak slab pages allocated.
    pub slab_peak_pages: u64,
    /// Slab OOM rejections.
    pub slab_oom_rejections: u64,
    /// Rejected protected (`MemfdSecret`, `Vtl1Private`, `DmaPinned`, `HardRtPartition`) pages.
    pub non_swappable_rejections: u64,
    /// Rejected double-compression backing attachments.
    pub double_compression_rejections: u64,
    /// Rejected unencrypted stores under [`crate::EncryptionPolicy::Required`].
    pub encryption_required_rejections: u64,
    /// Cipher authentication failures.
    pub auth_failures: u64,
    /// Total discarded pages.
    pub discarded_pages: u64,
    /// Total written-back pages.
    pub writeback_pages_total: u64,
    /// Total proactive shrinker passes executed.
    pub shrinker_passes: u64,
    /// Total pages reclaimed by the shrinker.
    pub shrinker_pages_reclaimed: u64,
    /// Total coalesced BIOs issued by the shrinker.
    pub shrinker_bios_issued: u64,
    /// Total watermark pressure-level transitions.
    pub watermark_transitions: u64,
    /// Cumulative ARC shrink pages requested.
    pub total_arc_shrink_requested: u64,
    /// Cumulative `zswap` compress pages requested.
    pub total_zswap_compress_requested: u64,
    /// Cumulative `zswap` writeback pages requested.
    pub total_zswap_writeback_requested: u64,
}

impl ZramStatsSnapshot {
    /// Encodes this snapshot into [`ZRAM_STATS_SNAPSHOT_SIZE`] little-endian bytes.
    #[must_use]
    pub fn encode(self) -> [u8; ZRAM_STATS_SNAPSHOT_SIZE] {
        let mut out = [0u8; ZRAM_STATS_SNAPSHOT_SIZE];
        write_u64_le(&mut out, 0, self.disksize_bytes);
        write_u64_le(&mut out, 8, self.mem_limit_bytes);
        out[16] = self.codec_id;
        out[17] = self.zstd_level;
        out[18] = self.watermark_level;
        out[19] = u8::from(self.pool_accepting);
        out[20..24].copy_from_slice(&self.streams.to_le_bytes());
        write_u64_le(&mut out, 24, self.mapped_pages);
        write_u64_le(&mut out, 32, self.same_filled_pages);
        write_u64_le(&mut out, 40, self.incompressible_pages);
        write_u64_le(&mut out, 48, self.written_back_pages);
        write_u64_le(&mut out, 56, self.slab_allocated_pages);
        write_u64_le(&mut out, 64, self.slab_allocated_bytes);
        write_u64_le(&mut out, 72, self.slab_peak_pages);
        write_u64_le(&mut out, 80, self.slab_oom_rejections);
        write_u64_le(&mut out, 88, self.non_swappable_rejections);
        write_u64_le(&mut out, 96, self.double_compression_rejections);
        write_u64_le(&mut out, 104, self.encryption_required_rejections);
        write_u64_le(&mut out, 112, self.auth_failures);
        write_u64_le(&mut out, 120, self.discarded_pages);
        write_u64_le(&mut out, 128, self.writeback_pages_total);
        write_u64_le(&mut out, 136, self.shrinker_passes);
        write_u64_le(&mut out, 144, self.shrinker_pages_reclaimed);
        write_u64_le(&mut out, 152, self.shrinker_bios_issued);
        write_u64_le(&mut out, 160, self.watermark_transitions);
        write_u64_le(&mut out, 168, self.total_arc_shrink_requested);
        write_u64_le(&mut out, 176, self.total_zswap_compress_requested);
        write_u64_le(&mut out, 184, self.total_zswap_writeback_requested);
        out
    }

    /// Decodes a [`ZramStatsSnapshot`] from little-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ZramError> {
        if bytes.len() < ZRAM_STATS_SNAPSHOT_SIZE {
            return Err(ZramError::InvalidConfig);
        }
        let pool_accepting = match bytes[19] {
            0 => false,
            1 => true,
            _ => return Err(ZramError::InvalidConfig),
        };
        Ok(Self {
            disksize_bytes: read_u64_le(bytes, 0)?,
            mem_limit_bytes: read_u64_le(bytes, 8)?,
            codec_id: bytes[16],
            zstd_level: bytes[17],
            watermark_level: bytes[18],
            pool_accepting,
            streams: read_u32_le(bytes, 20)?,
            mapped_pages: read_u64_le(bytes, 24)?,
            same_filled_pages: read_u64_le(bytes, 32)?,
            incompressible_pages: read_u64_le(bytes, 40)?,
            written_back_pages: read_u64_le(bytes, 48)?,
            slab_allocated_pages: read_u64_le(bytes, 56)?,
            slab_allocated_bytes: read_u64_le(bytes, 64)?,
            slab_peak_pages: read_u64_le(bytes, 72)?,
            slab_oom_rejections: read_u64_le(bytes, 80)?,
            non_swappable_rejections: read_u64_le(bytes, 88)?,
            double_compression_rejections: read_u64_le(bytes, 96)?,
            encryption_required_rejections: read_u64_le(bytes, 104)?,
            auth_failures: read_u64_le(bytes, 112)?,
            discarded_pages: read_u64_le(bytes, 120)?,
            writeback_pages_total: read_u64_le(bytes, 128)?,
            shrinker_passes: read_u64_le(bytes, 136)?,
            shrinker_pages_reclaimed: read_u64_le(bytes, 144)?,
            shrinker_bios_issued: read_u64_le(bytes, 152)?,
            watermark_transitions: read_u64_le(bytes, 160)?,
            total_arc_shrink_requested: read_u64_le(bytes, 168)?,
            total_zswap_compress_requested: read_u64_le(bytes, 176)?,
            total_zswap_writeback_requested: read_u64_le(bytes, 184)?,
        })
    }
}

/// Integrated pure-safe `/dev/zram0` controller uniting [`ZramDevice`],
/// [`CodecDispatch`], [`MglruReclaimer`], [`ZswapShrinker`],
/// [`CgroupZswapController`], and [`WatermarkCoordinator`].
pub struct ZramController {
    dev: ZramDevice<PoolCodecAdapter<CodecDispatch>, InMemoryBackingStore, KeyedTestCipher>,
    codec_kind: CodecKind,
    zstd_level: u8,
    max_ratio_permille: u16,
    reclaimer: MglruReclaimer,
    reclaim_config: ReclaimConfig,
    shrinker: ZswapShrinker,
    shrinker_config: ShrinkerConfig,
    cgroups: CgroupZswapController,
    page_owners: BTreeMap<u64, (CgroupId, u64)>,
    watermark: WatermarkCoordinator,
    watermark_config: WatermarkConfig,
}

impl ZramController {
    /// Creates a new controller with default `/dev/zram0` geometry, [`CodecKind::Lz4`],
    /// MGLRU shrinker, and cooperative ARC watermark coordinator.
    pub fn with_defaults() -> Result<Self, ZramError> {
        let cfg = ZramConfig {
            device_id: 0,
            boot_epoch: 1,
            disksize_pages: DEFAULT_ZRAM_DISKSIZE_PAGES,
            mem_limit_pages: DEFAULT_ZRAM_MEM_LIMIT_PAGES,
            mem_limit_bytes: DEFAULT_ZRAM_MEM_LIMIT_PAGES * PAGE_SIZE,
            ..ZramConfig::default()
        };
        Self::new(
            cfg,
            DEFAULT_ZRAM_CODEC,
            1,
            crate::codecs::DEFAULT_MAX_RATIO_PERMILLE,
            ReclaimConfig::default(),
            ShrinkerConfig {
                pool_capacity_bytes: cfg.mem_limit_bytes as u64,
                ..ShrinkerConfig::default()
            },
            WatermarkConfig::default(),
        )
    }

    /// Creates a new controller with explicit device, codec, MGLRU, shrinker,
    /// and watermark configurations.
    pub fn new(
        zram_config: ZramConfig,
        codec_kind: CodecKind,
        zstd_level: u8,
        max_ratio_permille: u16,
        reclaim_config: ReclaimConfig,
        mut shrinker_config: ShrinkerConfig,
        watermark_config: WatermarkConfig,
    ) -> Result<Self, ZramError> {
        let dispatch = CodecDispatch::new(codec_kind, CodecCapabilities::default())
            .with_zstd_level(zstd_level)
            .map_err(|_| ZramError::InvalidConfig)?
            .with_max_ratio_permille(max_ratio_permille);
        let adapter = PoolCodecAdapter::new(dispatch, dispatch.max_ratio_permille());
        let dev = ZramDevice::new(zram_config, adapter, None)?;
        let reclaimer = MglruReclaimer::new(reclaim_config)?;
        if shrinker_config.pool_capacity_bytes == 0 {
            shrinker_config.pool_capacity_bytes = zram_config.mem_limit_bytes as u64;
        }
        let shrinker = ZswapShrinker::new(shrinker_config)?;
        let cgroups = CgroupZswapController::new(CgroupZswapConfig::default());
        let watermark = WatermarkCoordinator::new(watermark_config)?;
        Ok(Self {
            dev,
            codec_kind,
            zstd_level,
            max_ratio_permille: dispatch.max_ratio_permille(),
            reclaimer,
            reclaim_config,
            shrinker,
            shrinker_config,
            cgroups,
            page_owners: BTreeMap::new(),
            watermark,
            watermark_config,
        })
    }

    /// Logical capacity of the device in bytes.
    #[must_use]
    pub const fn disksize_bytes(&self) -> u64 {
        match self.dev.config().disksize_bytes() {
            Some(n) => n,
            None => 0,
        }
    }

    /// Configures logical disksize (bytes must be non-zero and `PAGE_SIZE`-aligned).
    pub fn set_disksize_bytes(&mut self, disksize_bytes: u64) -> Result<(), ZramError> {
        if disksize_bytes == 0 || !disksize_bytes.is_multiple_of(PAGE_SIZE as u64) {
            return Err(ZramError::InvalidConfig);
        }
        self.dev
            .set_disksize_pages(disksize_bytes / PAGE_SIZE as u64)
    }

    /// Switches the active compression codec (`RleSame`, `Lz4`, `Zstd`-light)
    /// while the device has no mapped pages.
    pub fn set_codec(&mut self, req: ZramCodecReq) -> Result<(), ZramError> {
        let dispatch = CodecDispatch::new(req.codec, CodecCapabilities::default())
            .with_zstd_level(req.zstd_level)
            .map_err(|_| ZramError::InvalidConfig)?
            .with_max_ratio_permille(req.max_ratio_permille);
        let adapter = PoolCodecAdapter::new(dispatch, dispatch.max_ratio_permille());
        self.dev.set_compressor(adapter)?;
        self.codec_kind = req.codec;
        self.zstd_level = req.zstd_level;
        self.max_ratio_permille = dispatch.max_ratio_permille();
        Ok(())
    }

    /// Updates runtime slab memory limits and shrinker pool capacity atomically.
    pub fn set_mem_limit(&mut self, req: ZramMemLimitReq) -> Result<(), ZramError> {
        let max_pages = usize::try_from(req.max_pages).map_err(|_| ZramError::InvalidConfig)?;
        let max_bytes = usize::try_from(req.max_bytes).map_err(|_| ZramError::InvalidConfig)?;
        let mut next_cfg = self.shrinker_config;
        next_cfg.pool_capacity_bytes = req.max_bytes;
        let mut next = ZswapShrinker::new(next_cfg)?;
        next.set_pool_bytes(self.dev.stats().slab.allocated_bytes as u64);
        self.dev.set_mem_limit(max_pages, max_bytes);
        self.shrinker_config = next_cfg;
        self.shrinker = next;
        Ok(())
    }

    /// Attaches a backing store after enforcing the anti-double-compression guard.
    pub fn attach_backing(
        &mut self,
        kind: BackingDeviceKind,
        store: InMemoryBackingStore,
    ) -> Result<(), ZramError> {
        self.dev.attach_backing(kind, store)
    }

    /// Validates a backing device kind against the anti-double-compression guard.
    pub fn check_backing_kind(&mut self, raw_kind: u32) -> Result<(), ZramError> {
        let kind = decode_backing_kind(raw_kind)?;
        self.dev.check_backing_allowed(kind)
    }

    /// Discards all mapped pages and resets MGLRU, shrinker, cgroup charges,
    /// and watermark state while preserving cgroup hierarchy limits/policies.
    pub fn reset(&mut self) -> Result<usize, ZramError> {
        let cleared = self.dev.reset_pages();
        let owners: alloc::vec::Vec<(CgroupId, u64)> = self.page_owners.values().copied().collect();
        self.page_owners.clear();
        for (owner, bytes) in owners {
            if bytes > 0 {
                let _ = self.cgroups.uncharge(owner, bytes);
            }
        }
        self.reclaimer = MglruReclaimer::new(self.reclaim_config)?;
        let mut next_shrinker = ZswapShrinker::new(self.shrinker_config)?;
        next_shrinker.set_pool_bytes(0);
        self.shrinker = next_shrinker;
        self.watermark = WatermarkCoordinator::new(self.watermark_config)?;
        Ok(cleared)
    }

    /// Writes a single `PAGE_SIZE` page charged to [`CgroupId::ROOT`], refusing
    /// protected sensitivity classes with [`ZramError::NonSwappable`].
    pub fn write_page(
        &mut self,
        page_idx: u64,
        page: &[u8],
        sensitivity: PageSensitivity,
        now_ms: u64,
    ) -> Result<(), ZramError> {
        self.write_page_for_cgroup(CgroupId::ROOT, page_idx, page, sensitivity, false, now_ms)
    }

    /// Writes a single `PAGE_SIZE` page with explicit `mlock(2)` and sensitivity
    /// refusal (`ZramError::NonSwappable`) charged to `cgroup`.
    ///
    /// On cgroup quota rejection, the previous page bytes and ownership charge
    /// are preserved atomically so `root.current_bytes == in_ram_compr_bytes()`.
    pub fn write_page_for_cgroup(
        &mut self,
        cgroup: CgroupId,
        page_idx: u64,
        page: &[u8],
        sensitivity: PageSensitivity,
        mlocked: bool,
        now_ms: u64,
    ) -> Result<(), ZramError> {
        if let Err(err) = check_swap_eligible(sensitivity, mlocked) {
            self.dev.record_non_swappable_rejection();
            return Err(err);
        }
        // Validate cgroup exists before touching device state.
        self.cgroups
            .stats(cgroup)
            .map_err(|_| ZramError::InvalidConfig)?;

        // Snapshot previous in-RAM page for atomic rollback if quota denies overwrite.
        let prev_owner = self.page_owners.get(&page_idx).copied();
        let prev_page = if prev_owner.is_some() {
            let mut buf = alloc::vec![0u8; PAGE_SIZE];
            self.dev.read_page(page_idx, &mut buf).ok().map(|_| buf)
        } else {
            None
        };

        self.dev.write_page(page_idx, page, sensitivity)?;
        let new_bytes = self.dev.stored_len_of(page_idx).unwrap_or(0) as u64;

        if let Some((old_cg, old_bytes)) = prev_owner {
            if old_bytes > 0 {
                let _ = self.cgroups.uncharge(old_cg, old_bytes);
            }
            self.page_owners.remove(&page_idx);
        }

        if new_bytes > 0
            && let Err(err) = self.cgroups.try_charge(cgroup, new_bytes)
        {
            // Roll back device state so neither data nor byte accounting drifts.
            if let Some(old_buf) = prev_page
                && let Some((old_cg, old_bytes)) = prev_owner
            {
                let _ = self
                    .dev
                    .write_page(page_idx, &old_buf, PageSensitivity::Normal);
                if old_bytes > 0 {
                    let _ = self.cgroups.try_charge(old_cg, old_bytes);
                }
                self.page_owners.insert(page_idx, (old_cg, old_bytes));
            } else {
                let _ = self.dev.discard_page(page_idx);
            }
            return Err(match err {
                CgroupZswapError::LimitExceeded { .. }
                | CgroupZswapError::ArenaQuotaExceeded { .. } => {
                    ZramError::Zswap(ZswapError::OutOfMemory)
                }
                _ => ZramError::InvalidConfig,
            });
        }

        self.page_owners.insert(page_idx, (cgroup, new_bytes));
        self.sync_reclaimer_page(page_idx, now_ms);
        self.shrinker
            .set_pool_bytes(self.dev.stats().slab.allocated_bytes as u64);
        Ok(())
    }

    /// Reads a single `PAGE_SIZE` page and records an MGLRU access on mapped entries.
    pub fn read_page(
        &mut self,
        page_idx: u64,
        out: &mut [u8],
        now_ms: u64,
    ) -> Result<usize, ZramError> {
        let n = self.dev.read_page(page_idx, out)?;
        if self.dev.is_mapped(page_idx) {
            let _ = self.reclaimer.record_access(page_idx, now_ms);
        }
        Ok(n)
    }

    /// Swaps out an anonymous page after enforcing `memfd_secret`, `mlock`,
    /// `Vtl1Private`, `DmaPinned`, and `HardRtPartition` refusal.
    pub fn swap_out_anon_page(
        &mut self,
        cgroup: CgroupId,
        page_idx: u64,
        page: &[u8],
        meta: AnonSwapMeta,
        now_ms: u64,
    ) -> Result<(), ZramError> {
        let sensitivity = classify_anon_page(meta);
        self.write_page_for_cgroup(cgroup, page_idx, page, sensitivity, meta.mlocked, now_ms)
    }

    /// Swaps in an anonymous page, keeping the compressed swap slot cached.
    pub fn swap_in_anon_page(
        &mut self,
        page_idx: u64,
        out: &mut [u8],
        now_ms: u64,
    ) -> Result<usize, ZramError> {
        self.read_page(page_idx, out, now_ms)
    }

    /// Swaps in an anonymous page and immediately zeroes/releases the swap slot,
    /// pruning MGLRU tracking and uncharging the owning cgroup.
    pub fn swap_in_anon_page_release(
        &mut self,
        page_idx: u64,
        out: &mut [u8],
        now_ms: u64,
    ) -> Result<usize, ZramError> {
        let n = self.read_page(page_idx, out, now_ms)?;
        let _ = self.discard_sectors(page_idx * SECTORS_PER_PAGE, SECTORS_PER_PAGE, now_ms)?;
        Ok(n)
    }

    /// Writes a sector-aligned byte range starting at `start_sector`.
    pub fn write_sectors(
        &mut self,
        start_sector: u64,
        data: &[u8],
        sensitivity: PageSensitivity,
        now_ms: u64,
    ) -> Result<(), ZramError> {
        self.dev.write_sectors(start_sector, data, sensitivity)?;
        if !data.is_empty() {
            let sector_count = (data.len() / SECTOR_SIZE) as u64;
            let start_page = start_sector / SECTORS_PER_PAGE;
            let end_page_excl = start_sector
                .saturating_add(sector_count)
                .div_ceil(SECTORS_PER_PAGE);
            for page_idx in start_page..end_page_excl {
                let owner = self
                    .page_owners
                    .get(&page_idx)
                    .map_or(CgroupId::ROOT, |&(cg, _)| cg);
                self.sync_owner_bytes(page_idx, owner);
                self.sync_reclaimer_page(page_idx, now_ms);
            }
        }
        self.shrinker
            .set_pool_bytes(self.dev.stats().slab.allocated_bytes as u64);
        Ok(())
    }

    /// Reads a sector-aligned byte range starting at `start_sector`.
    pub fn read_sectors(
        &mut self,
        start_sector: u64,
        out: &mut [u8],
        now_ms: u64,
    ) -> Result<usize, ZramError> {
        let n = self.dev.read_sectors(start_sector, out)?;
        if n > 0 {
            let sector_count = (n / SECTOR_SIZE) as u64;
            let start_page = start_sector / SECTORS_PER_PAGE;
            let end_page_excl = start_sector
                .saturating_add(sector_count)
                .div_ceil(SECTORS_PER_PAGE);
            for page_idx in self
                .dev
                .mapped_page_keys_in_range(start_page, end_page_excl)
            {
                let _ = self.reclaimer.record_access(page_idx, now_ms);
            }
        }
        Ok(n)
    }

    /// Discards a sector range and prunes discarded pages from MGLRU tracking.
    pub fn discard_sectors(
        &mut self,
        start_sector: u64,
        sector_count: u64,
        now_ms: u64,
    ) -> Result<usize, ZramError> {
        let end_sector = start_sector
            .checked_add(sector_count)
            .ok_or(ZramError::InvalidSector)?;
        let start_page = start_sector / SECTORS_PER_PAGE;
        let end_page_excl = end_sector.div_ceil(SECTORS_PER_PAGE);
        let touched = self
            .dev
            .mapped_page_keys_in_range(start_page, end_page_excl);

        let discarded = self.dev.discard_sectors(start_sector, sector_count)?;
        for page_idx in touched {
            if self.dev.is_mapped(page_idx) {
                let owner = self
                    .page_owners
                    .get(&page_idx)
                    .map_or(CgroupId::ROOT, |&(cg, _)| cg);
                self.sync_owner_bytes(page_idx, owner);
                self.sync_reclaimer_page(page_idx, now_ms);
            } else {
                self.uncharge_page_owner(page_idx);
                let _ = self.reclaimer.remove(page_idx);
            }
        }
        self.shrinker
            .set_pool_bytes(self.dev.stats().slab.allocated_bytes as u64);
        Ok(discarded)
    }

    /// Executes a bounded proactive shrinker + MGLRU pass.
    ///
    /// When no backing store is attached, this ages MGLRU generations and
    /// updates pool hysteresis without dropping live page data.
    pub fn shrink(&mut self, req: ZramShrinkReq) -> Result<ZramShrinkResult, ZramError> {
        let pool_bytes = self.dev.stats().slab.allocated_bytes as u64;
        self.shrinker.set_pool_bytes(pool_bytes);

        if self.dev.backing_store().is_none() {
            let aged_entries = self.reclaimer.age_generations(req.now_ms);
            let pool_accepting = self.shrinker.can_accept();
            return Ok(ZramShrinkResult {
                pages_written: 0,
                bios_issued: 0,
                bios_merged: 0,
                compressed_bytes_reclaimed: 0,
                aged_entries: aged_entries as u64,
                pool_accepting,
            });
        }

        let report = self
            .shrinker
            .run_pass(&mut self.reclaimer, req.now_ms, req.emergency)?;
        let mut pages_written = 0u64;
        for page_idx in &report.evicted_offsets {
            let owner = self
                .page_owners
                .get(page_idx)
                .map_or(CgroupId::ROOT, |&(cg, _)| cg);
            if self.cgroups.authorize_writeback(owner).is_err() {
                if let Some(len) = self.dev.stored_len_of(*page_idx) {
                    let _ = self.reclaimer.insert(*page_idx, *page_idx, len, req.now_ms);
                }
                continue;
            }
            match self.dev.writeback_page(*page_idx) {
                Ok(()) => {
                    self.uncharge_page_owner(*page_idx);
                    pages_written = pages_written.saturating_add(1);
                }
                Err(ZramError::BackingStoreFull | ZramError::Zswap(ZswapError::SlotNotFound)) => {
                    // Preserve un-written entries in MGLRU tracking.
                    if let Some(len) = self.dev.stored_len_of(*page_idx) {
                        let _ = self.reclaimer.insert(*page_idx, *page_idx, len, req.now_ms);
                    }
                }
                Err(err) => return Err(err),
            }
        }
        let pool_accepting = self
            .shrinker
            .set_pool_bytes(self.dev.stats().slab.allocated_bytes as u64);
        Ok(ZramShrinkResult {
            pages_written,
            bios_issued: report.bios_issued as u64,
            bios_merged: report.bios_merged as u64,
            compressed_bytes_reclaimed: report.compressed_bytes_reclaimed,
            aged_entries: report.aged_entries as u64,
            pool_accepting,
        })
    }

    /// Evaluates the cooperative ARC + `zswap` watermark coordinator.
    ///
    /// When `req.telemetry.zswap_max_pages == 0`, live device slab occupancy
    /// and configured limit are filled in automatically.
    pub fn eval_watermark(&mut self, mut req: ZramWatermarkReq) -> ZramWatermarkResult {
        if req.telemetry.zswap_max_pages == 0 {
            req.telemetry.zswap_pages = self.dev.stats().slab.allocated_pages as u64;
            req.telemetry.zswap_max_pages = self.dev.config().mem_limit_pages as u64;
        }
        let directive = self.watermark.evaluate(req.telemetry);
        ZramWatermarkResult {
            level: directive.level,
            cooldown_remaining: self.watermark.cooldown_remaining(),
            arc_shrink_pages: directive.arc_shrink_pages,
            zswap_compress_pages: directive.zswap_compress_pages,
            zswap_writeback_pages: directive.zswap_writeback_pages,
            total_transitions: self.watermark.level_transitions(),
        }
    }

    /// Returns a fixed-layout [`ZramStatsSnapshot`] for `/dev/zram0`.
    #[must_use]
    pub fn stats_snapshot(&self) -> ZramStatsSnapshot {
        let zstats = self.dev.stats();
        let sstats = self.shrinker.stats();
        ZramStatsSnapshot {
            disksize_bytes: self.disksize_bytes(),
            mem_limit_bytes: self.dev.config().mem_limit_bytes as u64,
            codec_id: encode_codec_kind(self.codec_kind),
            zstd_level: self.zstd_level,
            watermark_level: encode_pressure_level(self.watermark.level()),
            pool_accepting: self.shrinker.is_accepting(),
            streams: zstats.streams as u32,
            mapped_pages: zstats.mapped_pages as u64,
            same_filled_pages: zstats.same_filled_pages as u64,
            incompressible_pages: zstats.incompressible_pages as u64,
            written_back_pages: zstats.written_back_pages as u64,
            slab_allocated_pages: zstats.slab.allocated_pages as u64,
            slab_allocated_bytes: zstats.slab.allocated_bytes as u64,
            slab_peak_pages: zstats.slab.peak_pages as u64,
            slab_oom_rejections: zstats.slab.oom_rejections,
            non_swappable_rejections: zstats.non_swappable_rejections,
            double_compression_rejections: zstats.double_compression_rejections,
            encryption_required_rejections: zstats.encryption_required_rejections,
            auth_failures: zstats.auth_failures,
            discarded_pages: zstats.discarded_pages,
            writeback_pages_total: zstats.writeback_pages_total,
            shrinker_passes: sstats.passes,
            shrinker_pages_reclaimed: sstats.pages_written,
            shrinker_bios_issued: sstats.bios_issued,
            watermark_transitions: self.watermark.level_transitions(),
            total_arc_shrink_requested: self.watermark.total_arc_shrink_requested(),
            total_zswap_compress_requested: self.watermark.total_zswap_compress_requested(),
            total_zswap_writeback_requested: self.watermark.total_zswap_writeback_requested(),
        }
    }

    /// Returns the number of live entries currently tracked by MGLRU.
    #[must_use]
    pub fn mglru_len(&self) -> usize {
        self.reclaimer.len()
    }

    /// Returns the active compression algorithm name.
    #[must_use]
    pub fn algorithm_name(&self) -> &'static str {
        self.dev.algorithm_name()
    }

    /// Runs one cooperative `Moss-ZFS` ARC + MGLRU 4-generation + cgroup zswap
    /// pressure-coordination pass.
    pub fn coordinate_pressure(
        &mut self,
        telemetry: MemoryTelemetry,
        now_ms: u64,
    ) -> Result<PressureCoordinationReport, ZramError> {
        let watermark = self.eval_watermark(ZramWatermarkReq { telemetry });
        let mut mglru_aged_entries = 0usize;
        let mut writeback_pages_completed = 0usize;
        let mut writeback_denied_by_cgroup = 0usize;

        if watermark.level != PressureLevel::Nominal {
            mglru_aged_entries = self.reclaimer.age_generations(now_ms);
            let budget = bounded_writeback_budget(
                watermark.zswap_writeback_pages,
                self.shrinker_config.max_pages_per_pass,
            );
            if budget > 0 && self.dev.backing_store().is_some() {
                let emergency = watermark.level == PressureLevel::Critical;
                let evicted = self.reclaimer.evict_coldest(
                    budget,
                    self.shrinker_config.scan_budget_per_pass,
                    now_ms,
                    emergency,
                );
                for cand in evicted {
                    let page_idx = cand.offset;
                    let owner = self
                        .page_owners
                        .get(&page_idx)
                        .map_or(CgroupId::ROOT, |&(cg, _)| cg);
                    if self.cgroups.authorize_writeback(owner).is_err() {
                        writeback_denied_by_cgroup = writeback_denied_by_cgroup.saturating_add(1);
                        if let Some(len) = self.dev.stored_len_of(page_idx) {
                            let _ = self.reclaimer.insert(page_idx, page_idx, len, now_ms);
                        }
                        continue;
                    }
                    match self.dev.writeback_page(page_idx) {
                        Ok(()) => {
                            self.uncharge_page_owner(page_idx);
                            writeback_pages_completed = writeback_pages_completed.saturating_add(1);
                        }
                        Err(
                            ZramError::BackingStoreFull
                            | ZramError::Zswap(ZswapError::SlotNotFound),
                        ) => {
                            if let Some(len) = self.dev.stored_len_of(page_idx) {
                                let _ = self.reclaimer.insert(page_idx, page_idx, len, now_ms);
                            }
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
        }

        let pool_accepting = self
            .shrinker
            .set_pool_bytes(self.dev.stats().slab.allocated_bytes as u64);
        let mstats = self.reclaimer.stats();
        let root_cgroup_current_bytes = self
            .cgroups
            .stats(CgroupId::ROOT)
            .map_or(0, |s| s.current_bytes);
        Ok(PressureCoordinationReport {
            watermark,
            mglru_aged_entries,
            mglru_min_seq: mstats.min_seq,
            mglru_max_seq: mstats.max_seq,
            writeback_pages_completed,
            writeback_denied_by_cgroup,
            root_cgroup_current_bytes,
            pool_accepting,
        })
    }

    /// Runs one bounded MGLRU generation aging walk and returns promoted count.
    pub fn age_mglru(&mut self, now_ms: u64) -> usize {
        self.reclaimer.age_generations(now_ms)
    }

    /// Returns a snapshot of MGLRU policy counters and generation bounds.
    #[must_use]
    pub fn mglru_stats(&self) -> ReclaimPolicyStats {
        self.reclaimer.stats()
    }

    /// Returns the current MGLRU generation sequence of `page_idx`, if tracked.
    #[must_use]
    pub fn mglru_generation_of(&self, page_idx: u64) -> Option<u64> {
        self.reclaimer.generation_of(page_idx)
    }

    /// Creates a child cgroup under `parent` for `memory.zswap.*` accounting.
    pub fn create_cgroup(
        &mut self,
        parent: CgroupId,
        config: CgroupZswapConfig,
    ) -> Result<CgroupId, CgroupZswapError> {
        self.cgroups.create_cgroup(parent, config)
    }

    /// Removes an empty cgroup with zero live charges.
    pub fn remove_cgroup(&mut self, id: CgroupId) -> Result<(), CgroupZswapError> {
        self.cgroups.remove_cgroup(id)
    }

    /// Sets `memory.zswap.max` on `id` (`None` = unlimited).
    pub fn set_cgroup_zswap_max(
        &mut self,
        id: CgroupId,
        max_bytes: Option<u64>,
    ) -> Result<(), CgroupZswapError> {
        self.cgroups.set_max(id, max_bytes)
    }

    /// Sets `memory.zswap.writeback` on `id`.
    pub fn set_cgroup_zswap_writeback(
        &mut self,
        id: CgroupId,
        enabled: bool,
    ) -> Result<(), CgroupZswapError> {
        self.cgroups.set_writeback(id, enabled)
    }

    /// Returns `memory.zswap.*` statistics for `id`.
    pub fn cgroup_zswap_stats(&self, id: CgroupId) -> Result<CgroupZswapStats, CgroupZswapError> {
        self.cgroups.stats(id)
    }

    /// Parses and applies cgroup v2 `memory.zswap.max` text.
    pub fn sysfs_write_cgroup_zswap_max(
        &mut self,
        id: CgroupId,
        raw: &str,
    ) -> Result<(), CgroupZswapError> {
        let max_bytes = parse_zswap_max(raw)?;
        self.cgroups.set_max(id, max_bytes)
    }

    /// Parses and applies cgroup v2 `memory.zswap.writeback` text.
    pub fn sysfs_write_cgroup_zswap_writeback(
        &mut self,
        id: CgroupId,
        raw: &str,
    ) -> Result<(), CgroupZswapError> {
        let enabled = parse_zswap_writeback(raw)?;
        self.cgroups.set_writeback(id, enabled)
    }

    /// Returns in-RAM compressed payload bytes excluding written-back pages.
    #[must_use]
    pub fn in_ram_compr_bytes(&self) -> u64 {
        self.dev.in_ram_compr_bytes()
    }

    /// Verifies hierarchical cgroup invariants and exact conservation with RAM bytes.
    #[must_use]
    pub fn check_cgroup_invariants(&self) -> bool {
        self.cgroups.check_invariants()
            && self
                .cgroups
                .stats(CgroupId::ROOT)
                .is_ok_and(|s| s.current_bytes == self.dev.in_ram_compr_bytes())
    }

    /// Returns the configured early short-circuit cutoff in permille.
    #[must_use]
    pub const fn max_ratio_permille(&self) -> u16 {
        self.max_ratio_permille
    }

    /// Returns the active [`CodecKind`].
    #[must_use]
    pub const fn codec_kind(&self) -> CodecKind {
        self.codec_kind
    }

    /// Returns live compressed (or raw fallback) payload bytes stored in the device.
    #[must_use]
    pub fn compr_data_size_bytes(&self) -> u64 {
        self.dev.compr_data_size_bytes()
    }

    /// Returns a structured `/sys/block/zram0/mm_stat` snapshot.
    #[must_use]
    pub fn mm_stat(&self) -> crate::sysfs::ZramMmStat {
        let snap = self.stats_snapshot();
        crate::sysfs::ZramMmStat::from_snapshot(&snap, self.dev.compr_data_size_bytes())
    }

    /// Renders `/sys/block/zram0/disksize`.
    #[must_use]
    pub fn sysfs_read_disksize(&self) -> alloc::string::String {
        crate::sysfs::render_disksize_attr(self.disksize_bytes())
    }

    /// Parses and applies `/sys/block/zram0/disksize`.
    pub fn sysfs_write_disksize(&mut self, raw: &str) -> Result<(), ZramError> {
        let bytes = crate::sysfs::parse_disksize_attr(raw)?;
        self.set_disksize_bytes(bytes)
    }

    /// Renders `/sys/block/zram0/comp_algorithm`.
    #[must_use]
    pub fn sysfs_read_comp_algorithm(&self) -> alloc::string::String {
        crate::sysfs::render_comp_algorithm_attr(self.codec_kind)
    }

    /// Parses and applies `/sys/block/zram0/comp_algorithm` (preserving current
    /// `zstd_level` and `max_ratio_permille`).
    pub fn sysfs_write_comp_algorithm(&mut self, raw: &str) -> Result<(), ZramError> {
        let codec = crate::sysfs::parse_comp_algorithm_attr(raw)?;
        self.set_codec(ZramCodecReq {
            codec,
            zstd_level: self.zstd_level,
            max_ratio_permille: self.max_ratio_permille,
        })
    }

    /// Renders `/sys/block/zram0/mm_stat`.
    #[must_use]
    pub fn sysfs_read_mm_stat(&self) -> alloc::string::String {
        self.mm_stat().render()
    }

    /// Renders `/sys/block/zram0/mem_limit`.
    #[must_use]
    pub fn sysfs_read_mem_limit(&self) -> alloc::string::String {
        crate::sysfs::render_mem_limit_attr(self.dev.config().mem_limit_bytes as u64)
    }

    /// Parses and applies `/sys/block/zram0/mem_limit`.
    pub fn sysfs_write_mem_limit(&mut self, raw: &str) -> Result<(), ZramError> {
        let max_bytes = crate::sysfs::parse_mem_limit_attr(raw)?;
        let max_pages = max_bytes.div_ceil(PAGE_SIZE as u64);
        self.set_mem_limit(ZramMemLimitReq {
            max_pages,
            max_bytes,
        })
    }

    /// Parses and executes `/sys/block/zram0/reset`.
    pub fn sysfs_write_reset(&mut self, raw: &str) -> Result<usize, ZramError> {
        crate::sysfs::parse_reset_attr(raw)?;
        self.reset()
    }

    /// Renders `/sys/block/zram0/initstate`.
    #[must_use]
    pub fn sysfs_read_initstate(&self) -> &'static str {
        crate::sysfs::render_initstate_attr(self.disksize_bytes())
    }

    fn uncharge_page_owner(&mut self, page_idx: u64) {
        if let Some((owner, old_bytes)) = self.page_owners.remove(&page_idx)
            && old_bytes > 0
        {
            let _ = self.cgroups.uncharge(owner, old_bytes);
        }
    }

    fn sync_owner_bytes(&mut self, page_idx: u64, owner: CgroupId) {
        self.uncharge_page_owner(page_idx);
        if self.dev.is_mapped(page_idx) && !self.dev.is_written_back(page_idx) {
            let new_bytes = self.dev.stored_len_of(page_idx).unwrap_or(0) as u64;
            let charged = if new_bytes > 0 && self.cgroups.try_charge(owner, new_bytes).is_ok() {
                new_bytes
            } else {
                0
            };
            self.page_owners.insert(page_idx, (owner, charged));
        }
    }

    fn sync_reclaimer_page(&mut self, page_idx: u64, now_ms: u64) {
        let _ = self.reclaimer.remove(page_idx);
        if let Some(stored_len) = self.dev.stored_len_of(page_idx) {
            let _ = self
                .reclaimer
                .insert(page_idx, page_idx, stored_len, now_ms);
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn compressible_page(seed: u8) -> Vec<u8> {
        let mut page = vec![0u8; PAGE_SIZE];
        for (i, b) in page.iter_mut().enumerate() {
            *b = seed.wrapping_add(((i / 16) % 5) as u8);
        }
        page
    }

    #[test]
    fn wire_codecs_roundtrip_and_reject_invalid() {
        let ds = ZramDisksizeReq {
            disksize_bytes: 64 * PAGE_SIZE as u64,
        };
        assert_eq!(ZramDisksizeReq::decode(&ds.encode()), Ok(ds));
        assert_eq!(
            ZramDisksizeReq::decode(&0u64.to_le_bytes()),
            Err(ZramError::InvalidConfig)
        );
        assert_eq!(
            ZramDisksizeReq::decode(&512u64.to_le_bytes()),
            Err(ZramError::InvalidConfig)
        );

        let cc = ZramCodecReq {
            codec: CodecKind::Zstd,
            zstd_level: 2,
            max_ratio_permille: 850,
        };
        assert_eq!(ZramCodecReq::decode(&cc.encode()), Ok(cc));
        let mut bad_cc = cc.encode();
        bad_cc[0] = 99;
        assert_eq!(ZramCodecReq::decode(&bad_cc), Err(ZramError::InvalidConfig));
        let mut bad_lvl = cc.encode();
        bad_lvl[1] = 9;
        assert_eq!(
            ZramCodecReq::decode(&bad_lvl),
            Err(ZramError::InvalidConfig)
        );

        let hdr = ZramPageHeader {
            page_idx: 42,
            sensitivity: PageSensitivity::MemfdSecret,
            flags: 0,
            now_ms: 1234,
        };
        assert_eq!(ZramPageHeader::decode(&hdr.encode()), Ok(hdr));
        let mut bad_hdr = hdr.encode();
        bad_hdr[8] = 7;
        assert_eq!(
            ZramPageHeader::decode(&bad_hdr),
            Err(ZramError::InvalidConfig)
        );

        let dr = ZramDiscardReq {
            start_sector: 8,
            sector_count: 16,
        };
        assert_eq!(ZramDiscardReq::decode(&dr.encode()), Ok(dr));

        let sr = ZramShrinkReq {
            now_ms: 5000,
            emergency: true,
        };
        assert_eq!(ZramShrinkReq::decode(&sr.encode()), Ok(sr));

        let sres = ZramShrinkResult {
            pages_written: 3,
            bios_issued: 2,
            bios_merged: 1,
            compressed_bytes_reclaimed: 2048,
            aged_entries: 4,
            pool_accepting: true,
        };
        assert_eq!(ZramShrinkResult::decode(&sres.encode()), Ok(sres));

        let wr = ZramWatermarkReq {
            telemetry: MemoryTelemetry {
                total_pages: 1000,
                free_pages: 100,
                arc_pages: 400,
                arc_clean_pages: 200,
                anon_cold_pages: 150,
                zswap_pages: 10,
                zswap_max_pages: 64,
                swap_backing_free_pages: 200,
            },
        };
        assert_eq!(ZramWatermarkReq::decode(&wr.encode()), Ok(wr));

        let ml = ZramMemLimitReq {
            max_pages: 128,
            max_bytes: 128 * PAGE_SIZE as u64,
        };
        assert_eq!(ZramMemLimitReq::decode(&ml.encode()), Ok(ml));
    }

    #[test]
    fn controller_codecs_lz4_zstd_rle_roundtrip_and_busy_guard() {
        let mut ctrl = ZramController::with_defaults().expect("default controller");
        let page = compressible_page(0x33);
        let mut out = vec![0u8; PAGE_SIZE];

        for (codec, level, expected_name) in [
            (CodecKind::RleSame, 1, "rle-same"),
            (CodecKind::Lz4, 1, "lz4"),
            (CodecKind::Zstd, 2, "zstd-light"),
        ] {
            ctrl.set_codec(ZramCodecReq {
                codec,
                zstd_level: level,
                max_ratio_permille: 900,
            })
            .expect("switch codec while empty");
            assert_eq!(ctrl.algorithm_name(), expected_name);
            ctrl.set_disksize_bytes(32 * PAGE_SIZE as u64)
                .expect("resize while empty");
            ctrl.write_page(0, &page, PageSensitivity::Normal, 10)
                .expect("write page");
            assert_eq!(
                ctrl.set_codec(ZramCodecReq {
                    codec: CodecKind::Lz4,
                    zstd_level: 1,
                    max_ratio_permille: 900,
                }),
                Err(ZramError::DeviceBusy)
            );
            assert_eq!(
                ctrl.set_disksize_bytes(64 * PAGE_SIZE as u64),
                Err(ZramError::DeviceBusy)
            );
            assert_eq!(ctrl.read_page(0, &mut out, 20), Ok(PAGE_SIZE));
            assert_eq!(out, page);
            assert_eq!(ctrl.mglru_len(), 1);
            assert_eq!(ctrl.reset(), Ok(1));
            assert_eq!(ctrl.mglru_len(), 0);
        }
    }

    #[test]
    fn controller_refuses_all_protected_page_classes_and_double_compression() {
        let mut ctrl = ZramController::with_defaults().expect("default controller");
        let page = compressible_page(0x77);
        for class in [
            PageSensitivity::MemfdSecret,
            PageSensitivity::Vtl1Private,
            PageSensitivity::DmaPinned,
            PageSensitivity::HardRtPartition,
        ] {
            assert_eq!(
                ctrl.write_page(0, &page, class, 10),
                Err(ZramError::NonSwappable)
            );
            assert_eq!(
                ctrl.write_sectors(0, &page, class, 10),
                Err(ZramError::NonSwappable)
            );
        }
        assert_eq!(ctrl.stats_snapshot().non_swappable_rejections, 8);
        assert_eq!(ctrl.stats_snapshot().mapped_pages, 0);
        assert_eq!(ctrl.mglru_len(), 0);

        assert_eq!(ctrl.check_backing_kind(0), Ok(()));
        assert_eq!(ctrl.check_backing_kind(1), Ok(()));
        assert_eq!(
            ctrl.check_backing_kind(2),
            Err(ZramError::DoubleCompressionDisallowed)
        );
        assert_eq!(ctrl.stats_snapshot().double_compression_rejections, 1);
    }

    #[test]
    fn controller_shrink_without_and_with_backing_and_watermark_eval() {
        let mut ctrl = ZramController::with_defaults().expect("default controller");
        let p0 = compressible_page(0x11);
        let p1 = compressible_page(0x22);
        ctrl.write_page(0, &p0, PageSensitivity::Normal, 10)
            .expect("write p0");
        ctrl.write_page(1, &p1, PageSensitivity::Normal, 11)
            .expect("write p1");

        // Without backing store: ages MGLRU without dropping live data.
        let dry = ctrl
            .shrink(ZramShrinkReq {
                now_ms: 5000,
                emergency: true,
            })
            .expect("dry shrink");
        assert_eq!(dry.pages_written, 0);
        assert!(dry.pool_accepting);
        assert_eq!(ctrl.stats_snapshot().mapped_pages, 2);

        // Attach backing store and run emergency shrink -> pages written back.
        ctrl.attach_backing(BackingDeviceKind::Nvme, InMemoryBackingStore::new(16))
            .expect("attach nvme backing");
        let wb = ctrl
            .shrink(ZramShrinkReq {
                now_ms: 6000,
                emergency: true,
            })
            .expect("writeback shrink");
        assert_eq!(wb.pages_written, 2);
        assert!(wb.bios_issued >= 1);
        let snap = ctrl.stats_snapshot();
        assert_eq!(snap.written_back_pages, 2);
        assert_eq!(snap.shrinker_pages_reclaimed, 2);

        // Written-back pages still read back verbatim.
        let mut out = vec![0u8; PAGE_SIZE];
        assert_eq!(ctrl.read_page(0, &mut out, 6001), Ok(PAGE_SIZE));
        assert_eq!(out, p0);

        // Cooperative watermark evaluation fills live zswap fields when max == 0.
        let wm = ctrl.eval_watermark(ZramWatermarkReq {
            telemetry: MemoryTelemetry {
                total_pages: 1000,
                free_pages: 50,
                arc_pages: 400,
                arc_clean_pages: 200,
                anon_cold_pages: 120,
                zswap_pages: 0,
                zswap_max_pages: 0,
                swap_backing_free_pages: 200,
            },
        });
        assert_eq!(wm.level, PressureLevel::Critical);
        assert!(wm.arc_shrink_pages > 0);
        assert!(wm.zswap_compress_pages > 0);

        let snap2 = ctrl.stats_snapshot();
        let decoded = ZramStatsSnapshot::decode(&snap2.encode()).expect("decode stats");
        assert_eq!(decoded, snap2);
        assert_eq!(decoded.watermark_transitions, 1);
    }

    #[test]
    fn controller_discard_prunes_mglru_and_zeroes_reads() {
        let mut ctrl = ZramController::with_defaults().expect("default controller");
        let page = compressible_page(0x55);
        ctrl.write_sectors(0, &page, PageSensitivity::Normal, 100)
            .expect("write sectors");
        assert_eq!(ctrl.mglru_len(), 1);
        assert_eq!(ctrl.discard_sectors(0, SECTORS_PER_PAGE, 200), Ok(1));
        assert_eq!(ctrl.mglru_len(), 0);
        let mut out = vec![0xAAu8; PAGE_SIZE];
        assert_eq!(ctrl.read_sectors(0, &mut out, 201), Ok(PAGE_SIZE));
        assert!(out.iter().all(|&b| b == 0));
    }
}
