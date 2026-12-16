//! OpenZFS ZIO block-read pipeline: multi-DVA failover, gang blocks, embedded
//! block pointers, checksum verification, AES-256-GCM decryption, and decompression.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use crate::BlockDevice;
use crate::accel::{ScalarAccel, ZfsAccel};
use crate::blkptr::{
    BLKPTR_SIZE, Blkptr, CompressionAlgo, DMU_OT_DNODE, DMU_OT_OBJSET, Dva, EmbeddedType,
    SPA_MINBLOCKSIZE,
};
use crate::checksum::{
    ChecksumAlgorithm, Endianness, ZIO_ECK_SIZE, ZioCksum, compute_block_checksum_with_accel,
    verify_embedded_tail,
};
use crate::compress::{decompress, decompress_basic_into};
use crate::concurrent::{ArcStats, ZfsArc};
use crate::crypto::{ZioCryptKey, decode_bp_crypt_params, decode_bp_mac};
use crate::error::ZfsError;

/// Maximum allowed gang block nesting depth to prevent malicious infinite recursion.
pub const MAX_GANG_DEPTH: usize = 4;

/// Context passed into ZIO block reads (pool checksum salt for BLAKE3, optional
/// dataset encryption key for `aes-*-gcm` datasets).
#[derive(Clone, Copy, Default)]
pub struct ZioReadContext<'a> {
    /// 32-byte pool checksum salt (`org.illumos:checksum_salt`), required for BLAKE3 blocks.
    pub checksum_salt: Option<[u8; 32]>,
    /// Unwrapped dataset encryption key (`ZioCryptKey`), required for encrypted/authenticated blocks.
    pub crypt_key: Option<&'a ZioCryptKey>,
}

/// Result of a verified ZIO block read, including DVA failover diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZioReadResult {
    /// Decompressed, decrypted, checksum-verified logical block bytes (`bp.lsize()` bytes).
    pub data: Vec<u8>,
    /// DVA slot (`0..3`) that succeeded, or `None` for holes and embedded block pointers.
    pub dva_used: Option<usize>,
    /// Number of prior DVA copies that failed I/O or checksum verification before recovery.
    pub failover_count: usize,
    /// Number of gang block headers traversed to assemble this block.
    pub gang_headers_read: usize,
}

/// Read, verify, decrypt, and decompress the logical block described by `bp`.
///
/// Pipeline order matches OpenZFS (`zio_read`):
/// 1. Sparse hole (`BP_IS_HOLE`) -> zero-filled `lsize` bytes.
/// 2. Embedded BP (`BP_IS_EMBEDDED`) -> extract inline payload & decompress if compressed.
/// 3. Multi-DVA failover (`dva[0..max_dvas]`):
///    - Gang DVA (`dva.is_gang()`): verify `zio_eck_t` with `GangHeader` verifier & assemble children.
///    - Regular DVA: read `psize` bytes from `dva.physical_offset()`.
///    - Verify block checksum (including OpenZFS 128-bit truncated checksum for `BP_USES_CRYPT`).
/// 4. Cryptographic verification & decryption (fail-closed):
///    - `BP_IS_ENCRYPTED`: AES-GCM decrypt (`DMU_OT_DNODE` or normal block).
///    - `BP_IS_AUTHENTICATED`: verify HMAC-SHA512 MAC (`bp.cksum[2..4]`).
///    - `DMU_OT_OBJSET` with `BP_USES_CRYPT` and loaded key: verify `os_portable_mac` & `os_local_mac`.
/// 5. Decompress (`off`, `empty`, `lz4`, `zle`, `zstd`) into exact `bp.lsize()` bytes.
pub fn read_block<D: BlockDevice>(
    dev: &D,
    bp: &Blkptr,
    ctx: &ZioReadContext<'_>,
) -> Result<ZioReadResult, ZfsError> {
    read_block_with_accel(dev, bp, ctx, &ScalarAccel)
}

/// Read, verify, decrypt, and decompress the logical block described by `bp` using
/// a caller-supplied [`ZfsAccel`] backend.
pub fn read_block_with_accel<D: BlockDevice, A: ZfsAccel + ?Sized>(
    dev: &D,
    bp: &Blkptr,
    ctx: &ZioReadContext<'_>,
    accel: &A,
) -> Result<ZioReadResult, ZfsError> {
    read_block_inner(dev, bp, ctx, accel, 0)
}

fn read_block_inner<D: BlockDevice, A: ZfsAccel + ?Sized>(
    dev: &D,
    bp: &Blkptr,
    ctx: &ZioReadContext<'_>,
    accel: &A,
    gang_depth: usize,
) -> Result<ZioReadResult, ZfsError> {
    if bp.is_hole() {
        return Ok(ZioReadResult {
            data: vec![0u8; bp.lsize() as usize],
            dva_used: None,
            failover_count: 0,
            gang_headers_read: 0,
        });
    }

    if bp.is_embedded() {
        return read_embedded_bp(bp);
    }

    let psize = bp.psize() as usize;
    let lsize = bp.lsize() as usize;
    let cksum_algo = bp
        .checksum()
        .ok_or_else(|| ZfsError::UnsupportedChecksum(bp.checksum_raw()))?;
    let comp_algo = bp
        .compression()
        .ok_or_else(|| ZfsError::UnsupportedCompression(bp.compression_raw()))?;
    let is_enc_l0 = bp.is_encrypted();
    let max_dvas = if is_enc_l0 { 2 } else { 3 };

    let mut failover_count = 0usize;
    let mut last_err: Option<ZfsError> = None;
    let mut selected: Option<(Vec<u8>, usize, usize)> = None;

    for dva_idx in 0..max_dvas {
        let dva = bp.dva[dva_idx];
        if !dva.is_valid() {
            continue;
        }

        let mut validated_ok = false;
        let attempt = if dva.is_gang() {
            read_gang_dva(dev, bp, &dva, gang_depth)
        } else if let Some(res) = dev.read_dva_validated(&dva, psize, &mut |cand| {
            verify_bp_checksum_with_accel(bp, cksum_algo, cand, ctx.checksum_salt.as_ref(), accel)
                .is_ok()
        }) {
            validated_ok = true;
            res.map(|buf| (buf, 0usize))
        } else {
            read_direct_dva(dev, &dva, psize).map(|buf| (buf, 0usize))
        };

        let (raw_phys, gangs_read) = match attempt {
            Ok(pair) => pair,
            Err(e) => {
                failover_count += 1;
                last_err = Some(e);
                continue;
            }
        };

        if !validated_ok
            && let Err(e) = verify_bp_checksum_with_accel(
                bp,
                cksum_algo,
                &raw_phys,
                ctx.checksum_salt.as_ref(),
                accel,
            )
        {
            failover_count += 1;
            last_err = Some(e);
            continue;
        }

        selected = Some((raw_phys, dva_idx, gangs_read));
        break;
    }

    let (phys_bytes, dva_used, gang_headers_read) = match selected {
        Some(v) => v,
        None => return Err(last_err.unwrap_or(ZfsError::AllDvasFailed)),
    };

    // Cryptographic layer (decrypt before decompress — OpenZFS encrypts compressed payload!).
    let post_crypt = if is_enc_l0 {
        let key = ctx.crypt_key.ok_or(ZfsError::MissingEncryptionKey)?;
        let (salt, iv, mac) = decode_bp_crypt_params(bp);
        if bp.object_type() == DMU_OT_DNODE {
            // Note: dnode blocks in encrypted datasets are never compressed so core
            // dnode headers remain readable in plaintext for GCM AAD.
            key.decrypt_dnode_block_with_accel(
                &salt,
                &iv,
                &mac,
                bp.byte_order(),
                &phys_bytes,
                accel,
            )?
        } else {
            key.decrypt_normal_block_with_accel(&salt, &iv, &mac, &phys_bytes, accel)?
        }
    } else if bp.is_authenticated() && bp.object_type() != DMU_OT_OBJSET {
        let key = ctx.crypt_key.ok_or(ZfsError::MissingEncryptionKey)?;
        let mac = decode_bp_mac(bp);
        key.verify_authenticated_block(&phys_bytes, &mac)?;
        phys_bytes
    } else {
        phys_bytes
    };

    // Decompress into logical block size.
    let data = decompress(comp_algo, &post_crypt, lsize)?;

    // For encrypted indirect blocks (`BP_HAS_INDIRECT_MAC_CKSUM`) and objsets, verify MACs
    // if a key is provided.
    if bp.has_indirect_mac_cksum()
        && let Some(key) = ctx.crypt_key
    {
        let mac = decode_bp_mac(bp);
        key.verify_indirect_mac(&data, bp.byte_order(), &mac)?;
    }

    // For encrypted objset_phys_t blocks, verify portable & local HMAC-SHA512 if key is provided.
    if bp.object_type() == DMU_OT_OBJSET
        && bp.uses_crypt()
        && let Some(key) = ctx.crypt_key
    {
        key.verify_objset_hmacs(&data, bp.byte_order())?;
    }

    Ok(ZioReadResult {
        data,
        dva_used: Some(dva_used),
        failover_count,
        gang_headers_read,
    })
}

/// Zero-allocation helper to decode and decompress a non-ZSTD `BP_IS_EMBEDDED`
/// `DATA` block pointer into `out`, returning the exact decoded `lsize`.
pub(crate) fn read_embedded_bp_basic_into(bp: &Blkptr, out: &mut [u8]) -> Result<usize, ZfsError> {
    let etype = bp
        .embedded_type()
        .ok_or(ZfsError::DecompressionFailed("unknown embedded BP type"))?;
    if etype != EmbeddedType::Data {
        return Err(ZfsError::DecompressionFailed(
            "non-DATA embedded BP cannot be read as payload",
        ));
    }
    let (raw_buf, psize) = bp.embedded_payload().ok_or(ZfsError::DecompressionFailed(
        "invalid embedded BP payload size",
    ))?;
    let lsize =
        bp.embedded_lsize()
            .ok_or(ZfsError::DecompressionFailed("missing embedded BP lsize"))? as usize;
    if lsize > out.len() {
        return Err(ZfsError::InvalidBufferLength {
            expected: lsize,
            actual: out.len(),
        });
    }
    let comp = bp
        .compression()
        .ok_or_else(|| ZfsError::UnsupportedCompression(bp.compression_raw()))?;
    if comp == CompressionAlgo::Off && lsize != psize {
        return Err(ZfsError::DecompressionFailed(
            "uncompressed embedded BP lsize != psize",
        ));
    }
    decompress_basic_into(comp, &raw_buf[..psize], &mut out[..lsize])?;
    Ok(lsize)
}

/// Decode and decompress an embedded block pointer (`BP_IS_EMBEDDED`).
pub fn read_embedded_bp(bp: &Blkptr) -> Result<ZioReadResult, ZfsError> {
    let lsize =
        bp.embedded_lsize()
            .ok_or(ZfsError::DecompressionFailed("missing embedded BP lsize"))? as usize;
    let comp = bp
        .compression()
        .ok_or_else(|| ZfsError::UnsupportedCompression(bp.compression_raw()))?;

    let mut data = vec![0u8; lsize];
    if comp == CompressionAlgo::Zstd {
        let etype = bp
            .embedded_type()
            .ok_or(ZfsError::DecompressionFailed("unknown embedded BP type"))?;
        if etype != EmbeddedType::Data {
            return Err(ZfsError::DecompressionFailed(
                "non-DATA embedded BP cannot be read as payload",
            ));
        }
        let (raw_buf, psize) = bp.embedded_payload().ok_or(ZfsError::DecompressionFailed(
            "invalid embedded BP payload size",
        ))?;
        data = decompress(comp, &raw_buf[..psize], lsize)?;
    } else {
        read_embedded_bp_basic_into(bp, &mut data)?;
    }

    Ok(ZioReadResult {
        data,
        dva_used: None,
        failover_count: 0,
        gang_headers_read: 0,
    })
}

fn read_direct_dva<D: BlockDevice>(dev: &D, dva: &Dva, psize: usize) -> Result<Vec<u8>, ZfsError> {
    if let Some(res) = dev.read_dva_validated(dva, psize, &mut |_| true) {
        return res;
    }
    let phys = dva.physical_offset().ok_or(ZfsError::OutOfBounds {
        offset: dva.offset(),
        len: psize,
        device_size: dev.size(),
    })?;
    let mut buf = vec![0u8; psize];
    dev.read_at(phys, &mut buf)?;
    Ok(buf)
}

/// Read and assemble a gang block DVA (`zio_gang_assemble` / `zio_checksum_gang_verifier`).
fn read_gang_dva<D: BlockDevice>(
    dev: &D,
    parent_bp: &Blkptr,
    dva: &Dva,
    gang_depth: usize,
) -> Result<(Vec<u8>, usize), ZfsError> {
    if gang_depth >= MAX_GANG_DEPTH {
        return Err(ZfsError::GangDepthExceeded {
            max_depth: MAX_GANG_DEPTH,
        });
    }

    // OpenZFS legacy gang header is 512 bytes (3 child BPs + 88B pad + 40B zio_eck_t).
    let gbh_size = SPA_MINBLOCKSIZE as usize;
    // Exact OpenZFS `zio_checksum_gang_verifier`: [vdev, offset, physical_birth, 0].
    let verifier = ZioCksum::new([
        u64::from(dva.vdev()),
        dva.offset(),
        parent_bp.physical_birth(),
        0,
    ]);
    let gbh = if let Some(res) = dev.read_dva_validated(dva, gbh_size, &mut |cand| {
        verify_embedded_tail(cand, ChecksumAlgorithm::GangHeader, verifier).is_ok()
    }) {
        res?
    } else {
        let phys = dva.physical_offset().ok_or(ZfsError::OutOfBounds {
            offset: dva.offset(),
            len: gbh_size,
            device_size: dev.size(),
        })?;
        let mut buf = vec![0u8; gbh_size];
        dev.read_at(phys, &mut buf)?;
        buf
    };

    let (_eck, endian) = verify_embedded_tail(&gbh, ChecksumAlgorithm::GangHeader, verifier)?;

    let max_children = (gbh_size - ZIO_ECK_SIZE) / BLKPTR_SIZE;
    let target_psize = parent_bp.psize() as usize;
    let mut assembled = Vec::with_capacity(target_psize);
    let mut total_gangs = 1usize;

    for idx in 0..max_children {
        let off = idx * BLKPTR_SIZE;
        let mut raw_bp = [0u8; BLKPTR_SIZE];
        raw_bp.copy_from_slice(&gbh[off..off + BLKPTR_SIZE]);
        let child_bp = Blkptr::from_bytes(&raw_bp, endian);
        if child_bp.is_hole() {
            continue;
        }
        // Gang child BPs carry raw physical slices of the parent's compressed/encrypted payload.
        let child_psize = child_bp.psize() as usize;
        let child_dva = child_bp.dva[0];
        let (chunk, child_gangs) = if child_dva.is_gang() {
            read_gang_dva(dev, &child_bp, &child_dva, gang_depth + 1)?
        } else {
            (read_direct_dva(dev, &child_dva, child_psize)?, 0)
        };
        total_gangs += child_gangs;
        assembled.extend_from_slice(&chunk);
    }

    if assembled.len() != target_psize {
        return Err(ZfsError::InvalidBufferLength {
            expected: target_psize,
            actual: assembled.len(),
        });
    }

    Ok((assembled, total_gangs))
}

/// Verify `data` against `bp.cksum`, matching OpenZFS `zio_checksum_error_impl`
/// including 128-bit truncated checksums for `BP_USES_CRYPT` non-objset blocks.
pub fn verify_bp_checksum(
    bp: &Blkptr,
    algo: ChecksumAlgorithm,
    data: &[u8],
    salt: Option<&[u8; 32]>,
) -> Result<(), ZfsError> {
    verify_bp_checksum_with_accel(bp, algo, data, salt, &ScalarAccel)
}

/// Verify `data` against `bp.cksum` using a caller-supplied [`ZfsAccel`] backend.
pub fn verify_bp_checksum_with_accel<A: ZfsAccel + ?Sized>(
    bp: &Blkptr,
    algo: ChecksumAlgorithm,
    data: &[u8],
    salt: Option<&[u8; 32]>,
    accel: &A,
) -> Result<(), ZfsError> {
    let mut actual = compute_block_checksum_with_accel(algo, bp.byte_order(), data, salt, accel)?;
    let mut expected = bp.cksum;

    if bp.uses_crypt() && bp.object_type() != DMU_OT_OBJSET {
        // Non-dedup (weak) checksums fold words 2..4 into 0..2 before truncation.
        let is_dedup_strong = matches!(
            algo,
            ChecksumAlgorithm::Sha256
                | ChecksumAlgorithm::Sha512
                | ChecksumAlgorithm::Skein
                | ChecksumAlgorithm::Blake3
        );
        if !is_dedup_strong {
            actual.words[0] ^= actual.words[2];
            actual.words[1] ^= actual.words[3];
        }
        actual.words[2] = 0;
        actual.words[3] = 0;
        expected.words[2] = 0;
        expected.words[3] = 0;
    }

    if actual != expected {
        return Err(ZfsError::ChecksumMismatch {
            expected: expected.words,
            actual: actual.words,
        });
    }
    Ok(())
}

/// Helper to build a valid gang block header in memory (for tests and future M5 writes).
pub fn format_gang_header(
    children: &[Blkptr],
    vdev: u32,
    offset: u64,
    physical_birth: u64,
    endian: Endianness,
) -> Result<Vec<u8>, ZfsError> {
    let gbh_size = SPA_MINBLOCKSIZE as usize;
    let max_children = (gbh_size - ZIO_ECK_SIZE) / BLKPTR_SIZE;
    if children.len() > max_children {
        return Err(ZfsError::InvalidBufferLength {
            expected: max_children,
            actual: children.len(),
        });
    }
    let mut buf = vec![0u8; gbh_size];
    for (idx, child) in children.iter().enumerate() {
        let off = idx * BLKPTR_SIZE;
        buf[off..off + BLKPTR_SIZE].copy_from_slice(&child.to_bytes(endian));
    }
    let verifier = ZioCksum::new([u64::from(vdev), offset, physical_birth, 0]);
    crate::checksum::stamp_embedded_tail(
        &mut buf,
        ChecksumAlgorithm::GangHeader,
        verifier,
        endian,
    )?;
    Ok(buf)
}

/// Compute a stable cache key for a non-hole, non-embedded [`Blkptr`].
#[must_use]
pub const fn blkptr_cache_key(bp: &Blkptr) -> u64 {
    let mut x = bp.dva[0].words[0] ^ bp.dva[0].words[1].rotate_left(19);
    x ^= bp.prop.rotate_left(31);
    x ^= bp.birth_word[0].rotate_left(7) ^ bp.birth_word[1].rotate_left(43);
    x ^= bp.cksum.words[0];
    // SplitMix64 finalizer for ghost-ring hash distribution.
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Outcome of a cached ZIO block read through [`ZfsArcCache`] or [`ConcurrentZfsArcCache`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArcCachedRead {
    /// Decoded logical block data.
    pub data: Vec<u8>,
    /// `true` when served directly from resident ARC storage without device I/O.
    pub cache_hit: bool,
    /// `true` when an MRU hit promoted the entry into MFU.
    pub promoted_from_mru: bool,
}

/// `#![no_std]` + `alloc` [`ZfsArc`]-backed ZIO block cache (`&mut self`).
pub struct ZfsArcCache {
    arc: ZfsArc,
    payloads: Box<[Vec<u8>]>,
    tags: Box<[u64]>,
    next_tag: u64,
    telemetry: crate::sync_prim::Arc<crate::metrics::ZfsTelemetryCounters>,
}

impl ZfsArcCache {
    /// Construct a `ZfsArcCache` with `capacity >= 1` resident block slots.
    pub fn new(capacity: usize) -> Result<Self, ZfsError> {
        Self::with_telemetry(
            capacity,
            crate::sync_prim::Arc::new(crate::metrics::ZfsTelemetryCounters::new()),
        )
    }

    /// Construct a `ZfsArcCache` sharing caller-supplied [`crate::metrics::ZfsTelemetryCounters`].
    pub fn with_telemetry(
        capacity: usize,
        telemetry: crate::sync_prim::Arc<crate::metrics::ZfsTelemetryCounters>,
    ) -> Result<Self, ZfsError> {
        let arc = ZfsArc::new(capacity)?;
        let payloads = vec![Vec::new(); capacity].into_boxed_slice();
        let tags = vec![0u64; capacity].into_boxed_slice();
        Ok(Self {
            arc,
            payloads,
            tags,
            next_tag: 1,
            telemetry,
        })
    }

    /// Shared observability counters for ARC hits, misses, and evictions.
    #[must_use]
    pub const fn telemetry(&self) -> &crate::sync_prim::Arc<crate::metrics::ZfsTelemetryCounters> {
        &self.telemetry
    }

    /// Reference to the underlying [`ZfsArc`] metadata controller.
    #[must_use]
    pub const fn arc(&self) -> &ZfsArc {
        &self.arc
    }

    /// Snapshot of current ARC residency, hits, misses, and evictions.
    #[must_use]
    pub fn stats(&self) -> ArcStats {
        self.arc.stats()
    }

    /// Read `bp`, serving from ARC on hit or fetching via [`read_block_with_accel`] on miss.
    pub fn read_block_cached<D: BlockDevice>(
        &mut self,
        dev: &D,
        bp: &Blkptr,
        ctx: &ZioReadContext<'_>,
    ) -> Result<ArcCachedRead, ZfsError> {
        self.read_block_cached_with_accel(dev, bp, ctx, &ScalarAccel)
    }

    /// Read `bp` with a caller-supplied [`ZfsAccel`], caching verified logical blocks in [`ZfsArc`].
    pub fn read_block_cached_with_accel<D: BlockDevice, A: ZfsAccel + ?Sized>(
        &mut self,
        dev: &D,
        bp: &Blkptr,
        ctx: &ZioReadContext<'_>,
        accel: &A,
    ) -> Result<ArcCachedRead, ZfsError> {
        if bp.is_hole() || bp.is_embedded() {
            let res = read_block_with_accel(dev, bp, ctx, accel)?;
            return Ok(ArcCachedRead {
                data: res.data,
                cache_hit: false,
                promoted_from_mru: false,
            });
        }
        let key = blkptr_cache_key(bp);
        if let Some((lu, guard)) = self.arc.lookup_and_pin(key) {
            let slot_idx = guard.slot_idx();
            let valid = self.tags[slot_idx] == lu.tag;
            let data = if valid {
                Some(self.payloads[slot_idx].clone())
            } else {
                None
            };
            drop(guard);
            if let Some(data) = data {
                self.telemetry.record_arc_hit();
                return Ok(ArcCachedRead {
                    data,
                    cache_hit: true,
                    promoted_from_mru: lu.promoted_from_mru,
                });
            }
        }

        self.telemetry.record_arc_miss();
        let res = read_block_with_accel(dev, bp, ctx, accel)?;
        let tag = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1).max(1);
        let ev_before = self.arc.stats().evictions;
        if let Ok((outcome, guard)) = self.arc.insert_miss_and_pin(key, tag) {
            let slot_idx = guard.slot_idx();
            if outcome == crate::concurrent::ArcInsertOutcome::InsertedMru {
                self.payloads[slot_idx] = res.data.clone();
                self.tags[slot_idx] = tag;
            }
            drop(guard);
            let ev_after = self.arc.stats().evictions;
            self.telemetry
                .record_arc_evictions(ev_after.saturating_sub(ev_before));
        }
        Ok(ArcCachedRead {
            data: res.data,
            cache_hit: false,
            promoted_from_mru: false,
        })
    }
}

#[cfg(feature = "std")]
struct ConcurrentArcSlot {
    tag: u64,
    data: Vec<u8>,
}

/// Thread-safe concurrent [`ZfsArc`]-backed ZIO block cache (`std` feature, zero `unsafe`).
#[cfg(feature = "std")]
pub struct ConcurrentZfsArcCache {
    arc: ZfsArc,
    slots: Box<[std::sync::RwLock<ConcurrentArcSlot>]>,
    next_tag: core::sync::atomic::AtomicU64,
    telemetry: crate::sync_prim::Arc<crate::metrics::ZfsTelemetryCounters>,
}

#[cfg(feature = "std")]
impl ConcurrentZfsArcCache {
    /// Construct a concurrent `ConcurrentZfsArcCache` with `capacity >= 1` resident block slots.
    pub fn new(capacity: usize) -> Result<Self, ZfsError> {
        Self::with_telemetry(
            capacity,
            crate::sync_prim::Arc::new(crate::metrics::ZfsTelemetryCounters::new()),
        )
    }

    /// Construct a `ConcurrentZfsArcCache` sharing caller-supplied [`crate::metrics::ZfsTelemetryCounters`].
    pub fn with_telemetry(
        capacity: usize,
        telemetry: crate::sync_prim::Arc<crate::metrics::ZfsTelemetryCounters>,
    ) -> Result<Self, ZfsError> {
        let arc = ZfsArc::new(capacity)?;
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(std::sync::RwLock::new(ConcurrentArcSlot {
                tag: 0,
                data: Vec::new(),
            }));
        }
        Ok(Self {
            arc,
            slots: slots.into_boxed_slice(),
            next_tag: core::sync::atomic::AtomicU64::new(1),
            telemetry,
        })
    }

    /// Shared observability counters for ARC hits, misses, and evictions.
    #[must_use]
    pub const fn telemetry(&self) -> &crate::sync_prim::Arc<crate::metrics::ZfsTelemetryCounters> {
        &self.telemetry
    }

    /// Reference to the underlying [`ZfsArc`] metadata controller.
    #[must_use]
    pub const fn arc(&self) -> &ZfsArc {
        &self.arc
    }

    /// Snapshot of current ARC residency, hits, misses, and evictions.
    #[must_use]
    pub fn stats(&self) -> ArcStats {
        self.arc.stats()
    }

    /// Read `bp` concurrently (`&self`), serving from ARC when resident or fetching via `dev`.
    pub fn read_block_cached<D: BlockDevice>(
        &self,
        dev: &D,
        bp: &Blkptr,
        ctx: &ZioReadContext<'_>,
    ) -> Result<ArcCachedRead, ZfsError> {
        self.read_block_cached_with_accel(dev, bp, ctx, &ScalarAccel)
    }

    /// Read `bp` concurrently with a custom [`ZfsAccel`] backend.
    pub fn read_block_cached_with_accel<D: BlockDevice, A: ZfsAccel + ?Sized>(
        &self,
        dev: &D,
        bp: &Blkptr,
        ctx: &ZioReadContext<'_>,
        accel: &A,
    ) -> Result<ArcCachedRead, ZfsError> {
        use crate::concurrent::ArcInsertOutcome;
        use core::sync::atomic::Ordering;

        if bp.is_hole() || bp.is_embedded() {
            let res = read_block_with_accel(dev, bp, ctx, accel)?;
            return Ok(ArcCachedRead {
                data: res.data,
                cache_hit: false,
                promoted_from_mru: false,
            });
        }

        let key = blkptr_cache_key(bp);
        if let Some((lu, guard)) = self.arc.lookup_and_pin(key) {
            let slot_idx = guard.slot_idx();
            let hit_data = {
                let r = self.slots[slot_idx]
                    .read()
                    .map_err(|_| ZfsError::InvalidConcurrencyState("ARC slot lock poisoned"))?;
                if r.tag == lu.tag {
                    Some(r.data.clone())
                } else {
                    None
                }
            };
            drop(guard);
            if let Some(data) = hit_data {
                self.telemetry.record_arc_hit();
                return Ok(ArcCachedRead {
                    data,
                    cache_hit: true,
                    promoted_from_mru: lu.promoted_from_mru,
                });
            }
        }

        self.telemetry.record_arc_miss();
        let res = read_block_with_accel(dev, bp, ctx, accel)?;
        let tag = self.next_tag.fetch_add(1, Ordering::AcqRel);
        let ev_before = self.arc.stats().evictions;
        if let Ok((outcome, guard)) = self.arc.insert_miss_and_pin(key, tag) {
            let slot_idx = guard.slot_idx();
            if outcome == ArcInsertOutcome::InsertedMru {
                let mut w = self.slots[slot_idx]
                    .write()
                    .map_err(|_| ZfsError::InvalidConcurrencyState("ARC slot lock poisoned"))?;
                *w = ConcurrentArcSlot {
                    tag,
                    data: res.data.clone(),
                };
            }
            drop(guard);
            let ev_after = self.arc.stats().evictions;
            self.telemetry
                .record_arc_evictions(ev_after.saturating_sub(ev_before));
        }
        Ok(ArcCachedRead {
            data: res.data,
            cache_hit: false,
            promoted_from_mru: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::label::VDEV_LABEL_START_SIZE;
    use crate::{SliceDevice, ZfsError};

    struct CountingDevice<'a> {
        inner: SliceDevice<'a>,
        reads: AtomicUsize,
    }

    impl BlockDevice for CountingDevice<'_> {
        fn size(&self) -> u64 {
            self.inner.size()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.read_at(offset, buf)
        }
    }

    fn make_bp(disk: &mut [u8], slot_idx: usize, seed: u8) -> Blkptr {
        let base = VDEV_LABEL_START_SIZE as usize;
        let off = 0x1000 * (slot_idx + 1);
        let mut payload = [0u8; 512];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = seed.wrapping_add((i & 0xff) as u8);
        }
        disk[base + off..base + off + 512].copy_from_slice(&payload);
        let cksum = compute_block_checksum_with_accel(
            ChecksumAlgorithm::Fletcher4,
            Endianness::Little,
            &payload,
            None,
            &ScalarAccel,
        )
        .unwrap();
        let mut bp = Blkptr::zero();
        bp.dva[0] = Dva::from_fields(0, off as u64, 512, false);
        bp.prop = Blkptr::pack_prop(
            512,
            512,
            CompressionAlgo::Off,
            ChecksumAlgorithm::Fletcher4,
            19,
            0,
            false,
            false,
            Endianness::Little,
        );
        bp.birth_word = [0, (slot_idx as u64) + 1];
        bp.cksum = cksum;
        bp
    }

    #[test]
    fn zfs_arc_cache_hits_evictions_and_concurrent_reads() {
        let mut disk = vec![0u8; VDEV_LABEL_START_SIZE as usize + 0x1_0000];
        let bps: Vec<Blkptr> = (0..4)
            .map(|i| make_bp(&mut disk, i, (i as u8) * 17))
            .collect();
        let dev = CountingDevice {
            inner: SliceDevice::new(&disk),
            reads: AtomicUsize::new(0),
        };
        let ctx = ZioReadContext::default();

        // Single-threaded no_std ZfsArcCache: capacity 2, 4 blocks -> hits, MFU promotion, evictions.
        let mut cache = ZfsArcCache::new(2).unwrap();
        let r0 = cache.read_block_cached(&dev, &bps[0], &ctx).unwrap();
        assert!(!r0.cache_hit);
        assert_eq!(dev.reads.load(Ordering::Relaxed), 1);

        let r0_hit = cache.read_block_cached(&dev, &bps[0], &ctx).unwrap();
        assert!(r0_hit.cache_hit);
        assert!(r0_hit.promoted_from_mru);
        assert_eq!(r0_hit.data, r0.data);
        assert_eq!(dev.reads.load(Ordering::Relaxed), 1);

        let _ = cache.read_block_cached(&dev, &bps[1], &ctx).unwrap();
        let _ = cache.read_block_cached(&dev, &bps[2], &ctx).unwrap();
        let st = cache.stats();
        assert_eq!(st.evictions, 1);
        assert_eq!(st.pinned_slots, 0);

        // ConcurrentZfsArcCache across 4 threads.
        #[cfg(feature = "std")]
        {
            let conc = ConcurrentZfsArcCache::new(2).unwrap();
            std::thread::scope(|s| {
                for tid in 0..4usize {
                    let c = &conc;
                    let d = &dev;
                    let bps_ref = &bps;
                    s.spawn(move || {
                        for iter in 0..8usize {
                            let bp = &bps_ref[(tid + iter) % 2];
                            let got = c.read_block_cached(d, bp, &ctx).unwrap();
                            assert_eq!(got.data.len(), 512);
                        }
                    });
                }
            });
            let cst = conc.stats();
            assert_eq!(cst.pinned_slots, 0);
            assert!(cst.hits > 0);
            assert!(cst.unique_resident_keys <= 2);
        }
    }
}
