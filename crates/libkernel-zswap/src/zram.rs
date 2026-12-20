//! Pure-safe `/dev/zram*` compressed block device core, swap encryption hook,
//! anti-double-compression guard, explicit zeroization, and non-swappable page
//! sensitivity policy.
//!
//! Reuses [`ZswapPool`], [`ZsPool`], and [`Compressor`] directly with zero
//! duplicated slab or codec logic.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

use crate::pool::{Compressor, RleCompressor, ZswapConfig, ZswapPool};
use crate::swap_slot::{BackingSlot, SwapEntryKind, detect_same_filled, fill_same_filled};
use crate::zsmalloc::{DEFAULT_SIZE_CLASSES, ZsPool, ZsPoolStats};
use crate::{PAGE_SIZE, ZswapError};

/// Standard block-device sector size in bytes (512 B).
pub const SECTOR_SIZE: usize = 512;

/// Number of 512-byte sectors per 4 KiB [`PAGE_SIZE`] page.
pub const SECTORS_PER_PAGE: u64 = (PAGE_SIZE / SECTOR_SIZE) as u64;

/// Maximum supported authentication tag length in bytes for [`SwapCipher`].
pub const MAX_TAG_LEN: usize = 64;

/// Envelope tag bytes placed inside encrypted (and written-back) payloads.
const ENVELOPE_SAME_FILLED: u8 = 0;
const ENVELOPE_COMPRESSED: u8 = 1;
const ENVELOPE_RAW: u8 = 2;

/// Error returned by zram device, encryption, backing-store, and swap-policy
/// operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZramError {
    /// Underlying zswap slab, codec, or slot-table error.
    Zswap(ZswapError),
    /// Invalid device configuration (for example `streams == 0` or oversized tag).
    InvalidConfig,
    /// Sector or page index/range is out of bounds or unaligned to [`SECTOR_SIZE`].
    InvalidSector,
    /// Page belongs to a protected class that must never be compressed or swapped.
    NonSwappable,
    /// Refused to attach a compressed zram device as swap or zswap backing.
    DoubleCompressionDisallowed,
    /// Encryption policy requires a [`SwapCipher`], but none is configured.
    EncryptionRequired,
    /// Encryption or decryption failed due to invalid buffer size or parameters.
    CipherFailed,
    /// Authentication tag verification failed during decryption.
    AuthenticationFailed,
    /// Operation requires an attached backing block store.
    BackingStoreUnavailable,
    /// Attached backing store has no free slots left for writeback.
    BackingStoreFull,
    /// Backing store read, write, or discard failed.
    BackingStoreIo,
    /// Device already holds stored pages and cannot be reconfigured.
    DeviceBusy,
    /// Caller buffer is too small for the requested payload.
    BufferTooSmall,
}

impl From<ZswapError> for ZramError {
    fn from(err: ZswapError) -> Self {
        Self::Zswap(err)
    }
}

/// Sensitivity classification of a page candidate for compression or swapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PageSensitivity {
    /// Ordinary anonymous page eligible for zram compression or swap.
    Normal,
    /// Secret-memory page allocated via `memfd_secret` (`M7.9e`).
    MemfdSecret,
    /// Hypervisor-isolated VTL1 private page (`M8.6`).
    Vtl1Private,
    /// Page pinned for active DMA (`M6.6` / `M7.11`).
    DmaPinned,
    /// Page belonging to a hard real-time partition (`SCHED_DEADLINE` / INTEGRITY).
    HardRtPartition,
}

impl PageSensitivity {
    /// Returns `true` only for [`Self::Normal`]. All four protected classes
    /// (`MemfdSecret`, `Vtl1Private`, `DmaPinned`, `HardRtPartition`) are
    /// unconditionally non-swappable.
    #[inline]
    pub const fn is_swappable(self) -> bool {
        matches!(self, Self::Normal)
    }

    /// Rejects any protected page class with [`ZramError::NonSwappable`].
    #[inline]
    pub const fn check_swappable(self) -> Result<(), ZramError> {
        if self.is_swappable() {
            Ok(())
        } else {
            Err(ZramError::NonSwappable)
        }
    }
}

/// Policy wrapper evaluating whether a page may enter compressed swap storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SwapEligibility {
    /// Sensitivity classification of the candidate page.
    pub sensitivity: PageSensitivity,
}

impl SwapEligibility {
    /// Constructs a new eligibility check for `sensitivity`.
    #[inline]
    pub const fn new(sensitivity: PageSensitivity) -> Self {
        Self { sensitivity }
    }

    /// Returns `true` if the page is eligible to be compressed or swapped.
    #[inline]
    pub const fn is_swappable(self) -> bool {
        self.sensitivity.is_swappable()
    }

    /// Evaluates swap eligibility, returning [`ZramError::NonSwappable`] for
    /// all protected page classes.
    #[inline]
    pub const fn evaluate(self) -> Result<(), ZramError> {
        self.sensitivity.check_swappable()
    }
}

/// Classification of a swap or writeback backing block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackingDeviceKind {
    /// Raw block device (e.g. virtio-blk, AHCI, or raw partition).
    RawBlock,
    /// NVMe block device.
    Nvme,
    /// Compressed RAM block device (`/dev/zram*`). Disallowed as swap/zswap
    /// backing to prevent double compression.
    Zram,
}

impl BackingDeviceKind {
    /// Returns `true` when this device kind may back swap/zswap writeback.
    #[inline]
    pub const fn allows_swap_backing(self) -> bool {
        !matches!(self, Self::Zram)
    }
}

/// Anti-double-compression guard: rejects [`BackingDeviceKind::Zram`] when
/// attaching a swap, zswap, or zram writeback backing device.
#[inline]
pub const fn check_swap_backing_allowed(kind: BackingDeviceKind) -> Result<(), ZramError> {
    if kind.allows_swap_backing() {
        Ok(())
    } else {
        Err(ZramError::DoubleCompressionDisallowed)
    }
}

/// Explicitly scrubs `buf` to zero bytes without relying on raw pointers.
///
/// Uses [`core::hint::black_box`] and a compiler fence so the optimizer cannot
/// eliminate the zeroing loop as a dead store.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

/// Fast pure-safe subslice search avoiding per-byte `Windows` iterator overhead.
pub(crate) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    let Some(last_start) = haystack.len().checked_sub(needle.len()) else {
        return false;
    };
    let first = needle[0];
    let mut i = 0usize;
    while i <= last_start {
        if haystack[i] == first && haystack[i..i + needle.len()] == *needle {
            return true;
        }
        i += 1;
    }
    false
}

/// Policy controlling whether swap payloads must be encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncryptionPolicy {
    /// Plaintext storage is allowed when no [`SwapCipher`] is attached.
    #[default]
    Optional,
    /// Fail-closed: reject every store when no [`SwapCipher`] is configured.
    Required,
}

impl EncryptionPolicy {
    /// Checks whether a store is permitted given `has_cipher`.
    #[inline]
    pub const fn check_store_allowed(self, has_cipher: bool) -> Result<(), ZramError> {
        match self {
            Self::Optional => Ok(()),
            Self::Required if has_cipher => Ok(()),
            Self::Required => Err(ZramError::EncryptionRequired),
        }
    }
}

/// Deterministic 24-byte nonce/tweak derived from `(boot_epoch, device_id, slot)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SwapNonce {
    /// Monotonic boot epoch preventing cross-reboot nonce reuse.
    pub boot_epoch: u64,
    /// Logical zram device identifier (for example `0` for `/dev/zram0`).
    pub device_id: u32,
    /// Logical page or sector slot index within the device.
    pub slot: u64,
}

impl SwapNonce {
    /// Constructs a nonce for `(boot_epoch, device_id, slot)`.
    #[inline]
    pub const fn new(boot_epoch: u64, device_id: u32, slot: u64) -> Self {
        Self {
            boot_epoch,
            device_id,
            slot,
        }
    }

    /// Serializes the nonce into canonical little-endian bytes:
    /// `boot_epoch (8) || device_id (4) || reserved (4) || slot (8)`.
    #[inline]
    pub const fn to_bytes(self) -> [u8; 24] {
        let e = self.boot_epoch.to_le_bytes();
        let d = self.device_id.to_le_bytes();
        let s = self.slot.to_le_bytes();
        [
            e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7], d[0], d[1], d[2], d[3], 0, 0, 0, 0,
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]
    }
}

/// Pluggable authenticated-encryption hook for swap payloads stored in slabs or
/// written back to backing storage.
pub trait SwapCipher {
    /// Human-readable cipher name (for example `"test-keystream-mac"`).
    fn name(&self) -> &'static str;

    /// Fixed authentication tag size appended to every sealed ciphertext.
    fn tag_len(&self) -> usize;

    /// Encrypts and authenticates `plaintext` into `out` under `nonce`,
    /// returning the number of ciphertext+tag bytes written.
    fn seal(&self, nonce: SwapNonce, plaintext: &[u8], out: &mut [u8]) -> Result<usize, ZramError>;

    /// Verifies and decrypts `ciphertext_and_tag` into `out` under `nonce`,
    /// returning the number of plaintext bytes written.
    ///
    /// Implementations must zeroize `out` on authentication failure.
    fn open(
        &self,
        nonce: SwapNonce,
        ciphertext_and_tag: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ZramError>;
}

/// Deterministic keyed test cipher (SplitMix64 keystream + 16-byte keyed tag).
///
/// **Not a cryptographic cipher.** Provided strictly for host unit tests and
/// integration validation until the hardware Zen 5 `VAES` backend is wired.
#[derive(Clone)]
pub struct KeyedTestCipher {
    key: [u8; 32],
}

impl KeyedTestCipher {
    /// Authentication tag length in bytes.
    pub const TAG_LEN: usize = 16;

    /// Creates a new deterministic test cipher from a 256-bit key.
    pub const fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    #[inline]
    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn key_words(&self) -> [u64; 4] {
        [
            u64::from_le_bytes([
                self.key[0],
                self.key[1],
                self.key[2],
                self.key[3],
                self.key[4],
                self.key[5],
                self.key[6],
                self.key[7],
            ]),
            u64::from_le_bytes([
                self.key[8],
                self.key[9],
                self.key[10],
                self.key[11],
                self.key[12],
                self.key[13],
                self.key[14],
                self.key[15],
            ]),
            u64::from_le_bytes([
                self.key[16],
                self.key[17],
                self.key[18],
                self.key[19],
                self.key[20],
                self.key[21],
                self.key[22],
                self.key[23],
            ]),
            u64::from_le_bytes([
                self.key[24],
                self.key[25],
                self.key[26],
                self.key[27],
                self.key[28],
                self.key[29],
                self.key[30],
                self.key[31],
            ]),
        ]
    }

    fn derive_seed(&self, nonce: SwapNonce) -> u64 {
        let [k0, k1, k2, k3] = self.key_words();
        let mut s = k0 ^ nonce.boot_epoch.rotate_left(17);
        s ^= k1.wrapping_add(u64::from(nonce.device_id).rotate_left(29));
        s ^= k2.wrapping_add(nonce.slot.rotate_left(11));
        s ^= k3;
        Self::splitmix64(&mut s)
    }

    fn compute_tag(&self, nonce: SwapNonce, ciphertext: &[u8]) -> [u8; Self::TAG_LEN] {
        let [k0, k1, k2, k3] = self.key_words();
        let mut h0 = k0 ^ k2 ^ self.derive_seed(nonce) ^ 0xA5A5_5A5A_1234_5678;
        let mut h1 = k1 ^ k3 ^ (ciphertext.len() as u64).rotate_left(13) ^ 0x5A5A_A5A5_8765_4321;
        let (chunks, rem) = ciphertext.as_chunks::<8>();
        for (i, chunk) in chunks.iter().enumerate() {
            let word =
                u64::from_le_bytes(*chunk).wrapping_add((i as u64).wrapping_mul(0x9E37_79B9));
            h0 = (h0 ^ word)
                .rotate_left(7)
                .wrapping_mul(0xBF58_476D_1CE4_E5B9);
            h1 = (h1 ^ word.rotate_left(19))
                .rotate_right(11)
                .wrapping_mul(0x94D0_49BB_1331_11EB);
        }
        if !rem.is_empty() {
            let mut tail = [0u8; 8];
            tail[..rem.len()].copy_from_slice(rem);
            let word = u64::from_le_bytes(tail);
            h0 = (h0 ^ word)
                .rotate_left(7)
                .wrapping_mul(0xBF58_476D_1CE4_E5B9);
            h1 = (h1 ^ word.rotate_left(19))
                .rotate_right(11)
                .wrapping_mul(0x94D0_49BB_1331_11EB);
        }
        let t0 = Self::splitmix64(&mut h0).to_le_bytes();
        let t1 = Self::splitmix64(&mut h1).to_le_bytes();
        [
            t0[0], t0[1], t0[2], t0[3], t0[4], t0[5], t0[6], t0[7], t1[0], t1[1], t1[2], t1[3],
            t1[4], t1[5], t1[6], t1[7],
        ]
    }

    fn xor_keystream(&self, nonce: SwapNonce, src: &[u8], dst: &mut [u8]) {
        let mut state = self.derive_seed(nonce);
        let (src_chunks, src_rem) = src.as_chunks::<8>();
        let (dst_chunks, dst_rem) = dst.as_chunks_mut::<8>();
        for (s, d) in src_chunks.iter().zip(dst_chunks.iter_mut()) {
            let ks = Self::splitmix64(&mut state);
            let word = u64::from_le_bytes(*s) ^ ks;
            *d = word.to_le_bytes();
        }
        if !src_rem.is_empty() {
            let mut block = Self::splitmix64(&mut state).to_le_bytes();
            for (s, (d, k)) in src_rem.iter().zip(dst_rem.iter_mut().zip(block.iter())) {
                *d = *s ^ *k;
            }
            zeroize_bytes(&mut block);
        }
    }
}

impl Drop for KeyedTestCipher {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.key);
    }
}

impl SwapCipher for KeyedTestCipher {
    fn name(&self) -> &'static str {
        "test-keystream-mac"
    }

    fn tag_len(&self) -> usize {
        Self::TAG_LEN
    }

    fn seal(&self, nonce: SwapNonce, plaintext: &[u8], out: &mut [u8]) -> Result<usize, ZramError> {
        let total = plaintext
            .len()
            .checked_add(Self::TAG_LEN)
            .ok_or(ZramError::CipherFailed)?;
        if out.len() < total {
            return Err(ZramError::BufferTooSmall);
        }
        let (ct, rest) = out.split_at_mut(plaintext.len());
        self.xor_keystream(nonce, plaintext, ct);
        let tag = self.compute_tag(nonce, ct);
        rest[..Self::TAG_LEN].copy_from_slice(&tag);
        Ok(total)
    }

    fn open(
        &self,
        nonce: SwapNonce,
        ciphertext_and_tag: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ZramError> {
        if ciphertext_and_tag.len() < Self::TAG_LEN {
            return Err(ZramError::AuthenticationFailed);
        }
        let ct_len = ciphertext_and_tag.len() - Self::TAG_LEN;
        if out.len() < ct_len {
            return Err(ZramError::BufferTooSmall);
        }
        let (ct, received_tag) = ciphertext_and_tag.split_at(ct_len);
        let expected_tag = self.compute_tag(nonce, ct);
        let mut diff = 0u8;
        for i in 0..Self::TAG_LEN {
            diff |= expected_tag[i] ^ received_tag[i];
        }
        if diff != 0 {
            zeroize_bytes(&mut out[..ct_len]);
            return Err(ZramError::AuthenticationFailed);
        }
        self.xor_keystream(nonce, ct, &mut out[..ct_len]);
        Ok(ct_len)
    }
}

/// Block-oriented backing store used for zram idle and incompressible writeback.
pub trait BackingStore {
    /// Total capacity of the backing store in `PAGE_SIZE` slots.
    fn capacity_pages(&self) -> u64;

    /// Writes `data` to backing slot `slot`.
    fn write_slot(&mut self, slot: BackingSlot, data: &[u8]) -> Result<(), ZramError>;

    /// Reads the payload stored at backing slot `slot` into `out`.
    fn read_slot(&self, slot: BackingSlot, out: &mut [u8]) -> Result<usize, ZramError>;

    /// Discards and zeroizes backing slot `slot` so stale data cannot be read.
    fn discard_slot(&mut self, slot: BackingSlot) -> Result<(), ZramError>;
}

/// Pure-safe in-memory [`BackingStore`] that zeroizes overwritten and discarded
/// slots and exposes raw slot inspection for tests.
pub struct InMemoryBackingStore {
    slots: Vec<Option<Vec<u8>>>,
}

impl InMemoryBackingStore {
    /// Creates an empty in-memory backing store holding `capacity_pages` slots.
    pub fn new(capacity_pages: usize) -> Self {
        Self {
            slots: vec![None; capacity_pages],
        }
    }

    /// Returns the raw bytes stored in `slot`, if populated.
    pub fn inspect_slot_raw(&self, slot: BackingSlot) -> Option<&[u8]> {
        let idx = usize::try_from(slot).ok()?;
        self.slots.get(idx)?.as_deref()
    }

    /// Returns `true` if `needle` appears in any occupied backing slot.
    pub fn raw_bytes_contains(&self, needle: &[u8]) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|buf| contains_subslice(buf, needle))
    }
}

impl BackingStore for InMemoryBackingStore {
    fn capacity_pages(&self) -> u64 {
        self.slots.len() as u64
    }

    fn write_slot(&mut self, slot: BackingSlot, data: &[u8]) -> Result<(), ZramError> {
        let idx = usize::try_from(slot).map_err(|_| ZramError::BackingStoreFull)?;
        let entry = self.slots.get_mut(idx).ok_or(ZramError::BackingStoreFull)?;
        if let Some(mut old) = entry.take() {
            zeroize_bytes(&mut old);
        }
        *entry = Some(data.to_vec());
        Ok(())
    }

    fn read_slot(&self, slot: BackingSlot, out: &mut [u8]) -> Result<usize, ZramError> {
        let idx = usize::try_from(slot).map_err(|_| ZramError::BackingStoreIo)?;
        let entry = self
            .slots
            .get(idx)
            .and_then(|o| o.as_ref())
            .ok_or(ZramError::BackingStoreIo)?;
        if out.len() < entry.len() {
            return Err(ZramError::BufferTooSmall);
        }
        out[..entry.len()].copy_from_slice(entry);
        Ok(entry.len())
    }

    fn discard_slot(&mut self, slot: BackingSlot) -> Result<(), ZramError> {
        let idx = usize::try_from(slot).map_err(|_| ZramError::BackingStoreIo)?;
        let entry = self.slots.get_mut(idx).ok_or(ZramError::BackingStoreIo)?;
        if let Some(mut old) = entry.take() {
            zeroize_bytes(&mut old);
        }
        Ok(())
    }
}

/// Compact slot-state tracker modeling `BLKDISCARD` / free reachability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscardSlotState {
    /// Slot holds live data that may be read.
    Live,
    /// Slot has been discarded (`BLKDISCARD`) or freed; reads yield zeros only.
    Discarded,
}

impl DiscardSlotState {
    /// Returns `true` only when the slot contains live data.
    #[inline]
    pub const fn is_readable(self) -> bool {
        matches!(self, Self::Live)
    }

    /// Transitions the slot to [`Self::Discarded`] and scrubs `buf`.
    #[inline]
    pub fn discard_and_zeroize(&mut self, buf: &mut [u8]) {
        *self = Self::Discarded;
        zeroize_bytes(buf);
    }

    /// Reads from the slot: returns `None` when discarded (zeroed `out`).
    #[inline]
    pub fn read_into(self, src: &[u8], out: &mut [u8]) -> bool {
        if self.is_readable() {
            let n = src.len().min(out.len());
            out[..n].copy_from_slice(&src[..n]);
            true
        } else {
            out.fill(0);
            false
        }
    }
}

/// Configuration for [`ZramDevice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramConfig {
    /// Logical device identifier (for example `0` for `/dev/zram0`).
    pub device_id: u32,
    /// Monotonic boot epoch mixed into per-slot encryption nonces.
    pub boot_epoch: u64,
    /// Logical capacity of the block device in `PAGE_SIZE` pages.
    pub disksize_pages: u64,
    /// Maximum number of `zspage` slabs allocated in RAM.
    pub mem_limit_pages: usize,
    /// Maximum number of slab bytes allocated in RAM.
    pub mem_limit_bytes: usize,
    /// Number of logical compression streams (must be `>= 1`).
    pub streams: usize,
    /// Encryption enforcement policy.
    pub encryption: EncryptionPolicy,
    /// Reject incompressible pages instead of storing them raw.
    pub reject_incompressible: bool,
}

impl ZramConfig {
    /// Total logical capacity in bytes.
    #[inline]
    pub const fn disksize_bytes(self) -> Option<u64> {
        self.disksize_pages.checked_mul(PAGE_SIZE as u64)
    }

    /// Total logical capacity in 512-byte sectors.
    #[inline]
    pub const fn disksize_sectors(self) -> Option<u64> {
        self.disksize_pages.checked_mul(SECTORS_PER_PAGE)
    }
}

impl Default for ZramConfig {
    fn default() -> Self {
        Self {
            device_id: 0,
            boot_epoch: 1,
            disksize_pages: 1024,
            mem_limit_pages: 256,
            mem_limit_bytes: 256 * PAGE_SIZE,
            streams: 4,
            encryption: EncryptionPolicy::Optional,
            reject_incompressible: false,
        }
    }
}

/// Point-in-time metrics and policy counters for [`ZramDevice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZramStats {
    /// Logical compression stream count.
    pub streams: usize,
    /// Active compression algorithm name.
    pub algorithm: &'static str,
    /// `true` when a [`SwapCipher`] is configured.
    pub encrypted: bool,
    /// Active encryption policy.
    pub encryption_policy: EncryptionPolicy,
    /// Attached backing store kind, if any.
    pub backing_kind: Option<BackingDeviceKind>,
    /// Number of pages currently residing on the backing store.
    pub written_back_pages: usize,
    /// Total currently mapped logical pages (RAM + backing store).
    pub mapped_pages: usize,
    /// Currently mapped `same_filled` pages.
    pub same_filled_pages: usize,
    /// Currently mapped incompressible (`raw`) pages.
    pub incompressible_pages: usize,
    /// Pages rejected due to [`PageSensitivity`] policy.
    pub non_swappable_rejections: u64,
    /// Backing attachments rejected by the anti-double-compression guard.
    pub double_compression_rejections: u64,
    /// Stores rejected because [`EncryptionPolicy::Required`] lacked a cipher.
    pub encryption_required_rejections: u64,
    /// Decryption failures caused by tampered ciphertext, tag, or nonce.
    pub auth_failures: u64,
    /// Total pages discarded via `BLKDISCARD` / TRIM.
    pub discarded_pages: u64,
    /// Cumulative pages written back to backing storage.
    pub writeback_pages_total: u64,
    /// Per-stream successful page write counts.
    pub stream_writes: Vec<u64>,
    /// Underlying `zsmalloc` slab utilization snapshot.
    pub slab: ZsPoolStats,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PageLocation {
    InRam,
    WrittenBack {
        backing_slot: BackingSlot,
        stored_len: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PageRecord {
    location: PageLocation,
    same_filled: bool,
    raw: bool,
    encrypted: bool,
    lru_seq: u64,
}

struct AttachedBacking<B: BackingStore> {
    kind: BackingDeviceKind,
    store: B,
    next_slot: BackingSlot,
    free_slots: Vec<BackingSlot>,
}

impl<B: BackingStore> AttachedBacking<B> {
    fn alloc_slot(&mut self) -> Result<BackingSlot, ZramError> {
        if let Some(slot) = self.free_slots.pop() {
            return Ok(slot);
        }
        if self.next_slot >= self.store.capacity_pages() {
            return Err(ZramError::BackingStoreFull);
        }
        let slot = self.next_slot;
        self.next_slot += 1;
        Ok(slot)
    }

    fn release_slot(&mut self, slot: BackingSlot) {
        let _ = self.store.discard_slot(slot);
        self.free_slots.push(slot);
    }
}

fn build_slab_for_tag_len(
    mem_limit_pages: usize,
    mem_limit_bytes: usize,
    tag_len: usize,
) -> Result<ZsPool, ZramError> {
    if tag_len > MAX_TAG_LEN {
        return Err(ZramError::InvalidConfig);
    }
    if tag_len == 0 {
        return Ok(ZsPool::new(mem_limit_pages, mem_limit_bytes));
    }
    // Encrypted payloads carry a 1-byte envelope tag plus up to PAGE_SIZE bytes
    // plus the cipher authentication tag.
    let max_obj = 1usize
        .checked_add(PAGE_SIZE)
        .and_then(|n| n.checked_add(tag_len))
        .ok_or(ZramError::InvalidConfig)?;
    let mut classes = Vec::with_capacity(DEFAULT_SIZE_CLASSES.len() + 1);
    classes.extend_from_slice(DEFAULT_SIZE_CLASSES);
    if max_obj > *classes.last().unwrap_or(&PAGE_SIZE) {
        classes.push(max_obj);
    }
    ZsPool::with_config(max_obj, &classes, mem_limit_pages, mem_limit_bytes)
        .map_err(ZramError::from)
}

/// Pure-safe multi-stream `/dev/zram*` compressed block device core built on
/// top of [`ZswapPool`] and [`Compressor`].
pub struct ZramDevice<
    C: Compressor = RleCompressor,
    B: BackingStore = InMemoryBackingStore,
    K: SwapCipher = KeyedTestCipher,
> {
    config: ZramConfig,
    pool: ZswapPool<C>,
    cipher: Option<K>,
    backing: Option<AttachedBacking<B>>,
    pages: BTreeMap<u64, PageRecord>,
    stream_writes: Vec<u64>,
    next_lru_seq: u64,
    non_swappable_rejections: u64,
    double_compression_rejections: u64,
    encryption_required_rejections: u64,
    auth_failures: u64,
    discarded_pages: u64,
    writeback_pages_total: u64,
}

impl ZramDevice<RleCompressor, InMemoryBackingStore, KeyedTestCipher> {
    /// Creates an unencrypted zram device using the built-in [`RleCompressor`].
    pub fn with_rle(config: ZramConfig) -> Result<Self, ZramError> {
        Self::new(config, RleCompressor, None)
    }
}

impl<C: Compressor, B: BackingStore, K: SwapCipher> ZramDevice<C, B, K> {
    /// Creates a new [`ZramDevice`] with the given configuration, compressor,
    /// and optional [`SwapCipher`].
    pub fn new(config: ZramConfig, compressor: C, cipher: Option<K>) -> Result<Self, ZramError> {
        if config.streams == 0 {
            return Err(ZramError::InvalidConfig);
        }
        config.disksize_sectors().ok_or(ZramError::InvalidConfig)?;
        let tag_len = cipher.as_ref().map_or(0, SwapCipher::tag_len);
        let slab = build_slab_for_tag_len(config.mem_limit_pages, config.mem_limit_bytes, tag_len)?;
        let pool_cfg = ZswapConfig {
            max_pages: config.mem_limit_pages,
            max_bytes: config.mem_limit_bytes,
            reject_incompressible: config.reject_incompressible,
        };
        Ok(Self {
            config,
            pool: ZswapPool::with_slab(pool_cfg, compressor, slab),
            cipher,
            backing: None,
            pages: BTreeMap::new(),
            stream_writes: vec![0u64; config.streams],
            next_lru_seq: 1,
            non_swappable_rejections: 0,
            double_compression_rejections: 0,
            encryption_required_rejections: 0,
            auth_failures: 0,
            discarded_pages: 0,
            writeback_pages_total: 0,
        })
    }

    /// Returns the active compression algorithm name.
    #[inline]
    pub fn algorithm_name(&self) -> &'static str {
        self.pool.compressor_name()
    }

    /// Returns the configured device configuration.
    #[inline]
    pub const fn config(&self) -> ZramConfig {
        self.config
    }

    /// Returns the number of configured compression streams.
    #[inline]
    pub const fn streams(&self) -> usize {
        self.config.streams
    }

    /// Returns `true` if `page_idx` currently holds written data (in RAM or on
    /// backing store).
    #[inline]
    pub fn is_mapped(&self, page_idx: u64) -> bool {
        self.pages.contains_key(&page_idx)
    }

    /// Returns `true` if `page_idx` is currently written back to backing storage.
    #[inline]
    pub fn is_written_back(&self, page_idx: u64) -> bool {
        matches!(
            self.pages.get(&page_idx).map(|r| r.location),
            Some(PageLocation::WrittenBack { .. })
        )
    }

    /// Returns the attached backing store, if any.
    #[inline]
    pub fn backing_store(&self) -> Option<&B> {
        self.backing.as_ref().map(|b| &b.store)
    }

    /// Returns a mutable reference to the attached backing store, if any.
    #[inline]
    pub fn backing_store_mut(&mut self) -> Option<&mut B> {
        self.backing.as_mut().map(|b| &mut b.store)
    }

    /// Updates the device's per-device slab memory limit at runtime.
    pub fn set_mem_limit(&mut self, max_pages: usize, max_bytes: usize) {
        self.config.mem_limit_pages = max_pages;
        self.config.mem_limit_bytes = max_bytes;
        self.pool.set_limits(max_pages, max_bytes);
    }

    /// Returns `true` if any logical page is currently stored (RAM or backing).
    #[inline]
    pub fn has_mapped_pages(&self) -> bool {
        !self.pages.is_empty()
    }

    /// Returns the stored slab byte length for `page_idx` (`0` for `same_filled`),
    /// or `None` if unmapped.
    pub fn stored_len_of(&self, page_idx: u64) -> Option<usize> {
        let rec = self.pages.get(&page_idx)?;
        match rec.location {
            PageLocation::InRam => match self.pool.entry(page_idx).map(|e| e.kind) {
                Some(SwapEntryKind::SameFilled { .. }) => Some(0),
                Some(SwapEntryKind::Compressed { stored_len, .. }) => Some(stored_len),
                None => None,
            },
            PageLocation::WrittenBack { stored_len, .. } => Some(stored_len),
        }
    }

    /// Returns total live compressed (or raw fallback) payload bytes across all
    /// mapped entries (`same_filled` pages contribute `0`).
    pub fn compr_data_size_bytes(&self) -> u64 {
        self.pages
            .keys()
            .filter_map(|&idx| self.stored_len_of(idx))
            .fold(0u64, |acc, n| acc.saturating_add(n as u64))
    }

    /// Returns live compressed (or raw fallback) payload bytes currently
    /// resident in RAM slabs (excluding pages written back to backing swap).
    pub fn in_ram_compr_bytes(&self) -> u64 {
        self.pages
            .iter()
            .filter(|(_, rec)| matches!(rec.location, PageLocation::InRam))
            .filter_map(|(&idx, _)| self.stored_len_of(idx))
            .fold(0u64, |acc, n| acc.saturating_add(n as u64))
    }

    /// Increments the non-swappable rejection counter when an external guard
    /// (such as `mlock`) refuses a page before entering [`Self::write_page`].
    #[inline]
    pub(crate) fn record_non_swappable_rejection(&mut self) {
        self.non_swappable_rejections = self.non_swappable_rejections.saturating_add(1);
    }

    /// Returns all currently mapped page indices in `start_page..end_page_exclusive`.
    pub fn mapped_page_keys_in_range(&self, start_page: u64, end_page_exclusive: u64) -> Vec<u64> {
        if start_page >= end_page_exclusive {
            return Vec::new();
        }
        self.pages
            .range(start_page..end_page_exclusive)
            .map(|(&idx, _)| idx)
            .collect()
    }

    /// Updates logical disksize (in `PAGE_SIZE` pages) when no pages are mapped.
    pub fn set_disksize_pages(&mut self, disksize_pages: u64) -> Result<(), ZramError> {
        if disksize_pages == 0 {
            return Err(ZramError::InvalidConfig);
        }
        disksize_pages
            .checked_mul(PAGE_SIZE as u64)
            .ok_or(ZramError::InvalidConfig)?;
        disksize_pages
            .checked_mul(SECTORS_PER_PAGE)
            .ok_or(ZramError::InvalidConfig)?;
        if !self.pages.is_empty() {
            return Err(ZramError::DeviceBusy);
        }
        self.config.disksize_pages = disksize_pages;
        Ok(())
    }

    /// Replaces the compressor in place when no pages are mapped.
    pub fn set_compressor(&mut self, compressor: C) -> Result<(), ZramError> {
        if !self.pages.is_empty() {
            return Err(ZramError::DeviceBusy);
        }
        self.pool.set_compressor(compressor);
        Ok(())
    }

    /// Discards and zeroizes all mapped pages while keeping device configuration
    /// and backing attachment intact.
    pub fn reset_pages(&mut self) -> usize {
        let keys: Vec<u64> = self.pages.keys().copied().collect();
        let count = keys.len();
        for idx in keys {
            let _ = self.discard_page(idx);
        }
        self.stream_writes.fill(0);
        self.next_lru_seq = 1;
        count
    }

    /// Checks whether `kind` is allowed as swap/zram backing storage, recording
    /// any anti-double-compression rejection on this device.
    pub fn check_backing_allowed(&mut self, kind: BackingDeviceKind) -> Result<(), ZramError> {
        if let Err(err) = check_swap_backing_allowed(kind) {
            self.double_compression_rejections += 1;
            return Err(err);
        }
        Ok(())
    }

    /// Replaces the compression algorithm when the device has no mapped pages.
    pub fn reconfigure_compressor<C2: Compressor>(
        self,
        compressor: C2,
    ) -> Result<ZramDevice<C2, B, K>, ZramError> {
        if !self.pages.is_empty() {
            return Err(ZramError::DeviceBusy);
        }
        let mut next = ZramDevice::new(self.config, compressor, self.cipher)?;
        next.backing = self.backing;
        next.non_swappable_rejections = self.non_swappable_rejections;
        next.double_compression_rejections = self.double_compression_rejections;
        next.encryption_required_rejections = self.encryption_required_rejections;
        next.auth_failures = self.auth_failures;
        next.discarded_pages = self.discarded_pages;
        next.writeback_pages_total = self.writeback_pages_total;
        Ok(next)
    }

    /// Attaches a writeback backing store after enforcing the
    /// anti-double-compression guard.
    pub fn attach_backing(&mut self, kind: BackingDeviceKind, store: B) -> Result<(), ZramError> {
        if let Err(err) = check_swap_backing_allowed(kind) {
            self.double_compression_rejections += 1;
            return Err(err);
        }
        if !self.pages.is_empty()
            && self
                .pages
                .values()
                .any(|r| matches!(r.location, PageLocation::WrittenBack { .. }))
        {
            return Err(ZramError::DeviceBusy);
        }
        self.backing = Some(AttachedBacking {
            kind,
            store,
            next_slot: 0,
            free_slots: Vec::new(),
        });
        Ok(())
    }

    /// Detaches the backing store when no pages are currently written back.
    pub fn detach_backing(&mut self) -> Result<Option<B>, ZramError> {
        if self
            .pages
            .values()
            .any(|r| matches!(r.location, PageLocation::WrittenBack { .. }))
        {
            return Err(ZramError::DeviceBusy);
        }
        Ok(self.backing.take().map(|b| b.store))
    }

    /// Returns a snapshot of device, stream, policy, and slab statistics.
    pub fn stats(&self) -> ZramStats {
        let mut same_filled_pages = 0usize;
        let mut incompressible_pages = 0usize;
        let mut written_back_pages = 0usize;
        for rec in self.pages.values() {
            if rec.same_filled {
                same_filled_pages += 1;
            }
            if rec.raw {
                incompressible_pages += 1;
            }
            if matches!(rec.location, PageLocation::WrittenBack { .. }) {
                written_back_pages += 1;
            }
        }
        ZramStats {
            streams: self.config.streams,
            algorithm: self.pool.compressor_name(),
            encrypted: self.cipher.is_some(),
            encryption_policy: self.config.encryption,
            backing_kind: self.backing.as_ref().map(|b| b.kind),
            written_back_pages,
            mapped_pages: self.pages.len(),
            same_filled_pages,
            incompressible_pages,
            non_swappable_rejections: self.non_swappable_rejections,
            double_compression_rejections: self.double_compression_rejections,
            encryption_required_rejections: self.encryption_required_rejections,
            auth_failures: self.auth_failures,
            discarded_pages: self.discarded_pages,
            writeback_pages_total: self.writeback_pages_total,
            stream_writes: self.stream_writes.clone(),
            slab: self.pool.stats().slab,
        }
    }

    /// Checks whether `needle` appears anywhere in live RAM slab storage.
    #[cfg(test)]
    pub(crate) fn slab_raw_contains(&self, needle: &[u8]) -> bool {
        self.pool.slab_raw_contains(needle)
    }

    #[inline]
    fn nonce_for(&self, page_idx: u64) -> SwapNonce {
        SwapNonce::new(self.config.boot_epoch, self.config.device_id, page_idx)
    }

    #[inline]
    fn next_seq(&mut self) -> u64 {
        let seq = self.next_lru_seq;
        self.next_lru_seq = seq.saturating_add(1);
        seq
    }

    fn validate_page_idx(&self, page_idx: u64) -> Result<(), ZramError> {
        if page_idx >= self.config.disksize_pages {
            return Err(ZramError::InvalidSector);
        }
        Ok(())
    }

    fn validate_sector_range(&self, start_sector: u64, byte_len: usize) -> Result<u64, ZramError> {
        if !byte_len.is_multiple_of(SECTOR_SIZE) {
            return Err(ZramError::InvalidSector);
        }
        let sector_count = (byte_len / SECTOR_SIZE) as u64;
        let end = start_sector
            .checked_add(sector_count)
            .ok_or(ZramError::InvalidSector)?;
        let cap = self
            .config
            .disksize_sectors()
            .ok_or(ZramError::InvalidSector)?;
        if end > cap {
            return Err(ZramError::InvalidSector);
        }
        Ok(sector_count)
    }

    fn release_existing_backing(&mut self, page_idx: u64) {
        if let Some(PageLocation::WrittenBack { backing_slot, .. }) =
            self.pages.get(&page_idx).map(|r| r.location)
            && let Some(backing) = self.backing.as_mut()
        {
            backing.release_slot(backing_slot);
        }
    }

    /// Writes a single `PAGE_SIZE` page using stream `page_idx % streams`.
    pub fn write_page(
        &mut self,
        page_idx: u64,
        page: &[u8],
        sensitivity: PageSensitivity,
    ) -> Result<(), ZramError> {
        let stream_id = (page_idx as usize) % self.config.streams;
        self.write_page_on_stream(stream_id, page_idx, page, sensitivity)
    }

    /// Writes a single `PAGE_SIZE` page via the specified compression stream.
    pub fn write_page_on_stream(
        &mut self,
        stream_id: usize,
        page_idx: u64,
        page: &[u8],
        sensitivity: PageSensitivity,
    ) -> Result<(), ZramError> {
        if let Err(err) = SwapEligibility::new(sensitivity).evaluate() {
            self.non_swappable_rejections += 1;
            return Err(err);
        }
        if let Err(err) = self
            .config
            .encryption
            .check_store_allowed(self.cipher.is_some())
        {
            self.encryption_required_rejections += 1;
            return Err(err);
        }
        if stream_id >= self.config.streams {
            return Err(ZramError::InvalidConfig);
        }
        self.validate_page_idx(page_idx)?;
        if page.len() != PAGE_SIZE {
            return Err(ZramError::Zswap(ZswapError::InvalidSize));
        }

        let (same_filled, raw, encrypted) = if let Some(cipher) = self.cipher.as_ref() {
            let mut plaintext = self.encode_envelope(page)?;
            let same_filled = plaintext[0] == ENVELOPE_SAME_FILLED;
            let raw = plaintext[0] == ENVELOPE_RAW;
            let mut sealed = vec![0u8; plaintext.len() + cipher.tag_len()];
            let nonce = self.nonce_for(page_idx);
            let seal_res = cipher.seal(nonce, &plaintext, &mut sealed);
            zeroize_bytes(&mut plaintext);
            let sealed_len = match seal_res {
                Ok(n) => n,
                Err(err) => {
                    zeroize_bytes(&mut sealed);
                    return Err(err);
                }
            };
            let store_res =
                self.pool
                    .store_slab_entry(page_idx, &sealed[..sealed_len], PAGE_SIZE, raw);
            zeroize_bytes(&mut sealed);
            store_res?;
            (same_filled, raw, true)
        } else {
            self.pool.store(page_idx, page)?;
            let (same_filled, raw) = match self.pool.entry(page_idx).map(|e| e.kind) {
                Some(SwapEntryKind::SameFilled { .. }) => (true, false),
                Some(SwapEntryKind::Compressed { raw, .. }) => (false, raw),
                None => (false, false),
            };
            (same_filled, raw, false)
        };

        // If this page previously lived on the backing store, scrub and free the old slot.
        self.release_existing_backing(page_idx);
        let lru_seq = self.next_seq();
        self.pages.insert(
            page_idx,
            PageRecord {
                location: PageLocation::InRam,
                same_filled,
                raw,
                encrypted,
                lru_seq,
            },
        );
        self.stream_writes[stream_id] += 1;
        Ok(())
    }

    fn encode_envelope(&self, page: &[u8]) -> Result<Vec<u8>, ZramError> {
        if let Some(pattern) = detect_same_filled(page) {
            let mut env = Vec::with_capacity(9);
            env.push(ENVELOPE_SAME_FILLED);
            env.extend_from_slice(&pattern.to_le_bytes());
            return Ok(env);
        }
        let mut comp_buf = vec![0u8; PAGE_SIZE];
        let res = self.pool.compressor().compress(page, &mut comp_buf);
        match res {
            Ok(comp_len) if comp_len > 0 && comp_len < PAGE_SIZE => {
                let mut env = Vec::with_capacity(1 + comp_len);
                env.push(ENVELOPE_COMPRESSED);
                env.extend_from_slice(&comp_buf[..comp_len]);
                zeroize_bytes(&mut comp_buf);
                Ok(env)
            }
            Ok(_) | Err(ZswapError::BufferTooSmall) => {
                zeroize_bytes(&mut comp_buf);
                if self.config.reject_incompressible {
                    Err(ZramError::Zswap(ZswapError::CompressionFailed))
                } else {
                    let mut env = Vec::with_capacity(1 + PAGE_SIZE);
                    env.push(ENVELOPE_RAW);
                    env.extend_from_slice(page);
                    Ok(env)
                }
            }
            Err(err) => {
                zeroize_bytes(&mut comp_buf);
                Err(ZramError::Zswap(err))
            }
        }
    }

    fn decode_envelope(&self, env: &[u8], out: &mut [u8]) -> Result<usize, ZramError> {
        let Some((&tag, body)) = env.split_first() else {
            return Err(ZramError::Zswap(ZswapError::DecompressionFailed));
        };
        match tag {
            ENVELOPE_SAME_FILLED => {
                if body.len() != 8 {
                    return Err(ZramError::Zswap(ZswapError::DecompressionFailed));
                }
                let pattern = u64::from_le_bytes([
                    body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                ]);
                fill_same_filled(pattern, &mut out[..PAGE_SIZE])?;
                Ok(PAGE_SIZE)
            }
            ENVELOPE_COMPRESSED => {
                let decoded = self
                    .pool
                    .compressor()
                    .decompress(body, &mut out[..PAGE_SIZE])?;
                if decoded != PAGE_SIZE {
                    return Err(ZramError::Zswap(ZswapError::DecompressionFailed));
                }
                Ok(PAGE_SIZE)
            }
            ENVELOPE_RAW => {
                if body.len() != PAGE_SIZE {
                    return Err(ZramError::Zswap(ZswapError::DecompressionFailed));
                }
                out[..PAGE_SIZE].copy_from_slice(body);
                Ok(PAGE_SIZE)
            }
            _ => Err(ZramError::Zswap(ZswapError::DecompressionFailed)),
        }
    }

    /// Reads a single `PAGE_SIZE` page into `out`.
    ///
    /// Unwritten and discarded pages read back as all zeros (never stale data).
    pub fn read_page(&mut self, page_idx: u64, out: &mut [u8]) -> Result<usize, ZramError> {
        self.validate_page_idx(page_idx)?;
        if out.len() < PAGE_SIZE {
            return Err(ZramError::BufferTooSmall);
        }
        let Some(rec) = self.pages.get(&page_idx).copied() else {
            out[..PAGE_SIZE].fill(0);
            return Ok(PAGE_SIZE);
        };

        match rec.location {
            PageLocation::InRam => {
                if !rec.encrypted {
                    return self.pool.load(page_idx, out).map_err(ZramError::from);
                }
                let cipher = self.cipher.as_ref().ok_or(ZramError::EncryptionRequired)?;
                let stored_len = match self.pool.entry(page_idx).map(|e| e.kind) {
                    Some(SwapEntryKind::Compressed { stored_len, .. }) => stored_len,
                    _ => return Err(ZramError::Zswap(ZswapError::SlotNotFound)),
                };
                let mut sealed = vec![0u8; stored_len];
                let (read_len, _) = match self.pool.read_slab_entry(page_idx, &mut sealed) {
                    Ok(pair) => pair,
                    Err(err) => {
                        zeroize_bytes(&mut sealed);
                        return Err(ZramError::Zswap(err));
                    }
                };
                let mut plaintext = vec![0u8; read_len];
                let nonce = self.nonce_for(page_idx);
                let open_res = cipher.open(nonce, &sealed[..read_len], &mut plaintext);
                zeroize_bytes(&mut sealed);
                let pt_len = match open_res {
                    Ok(n) => n,
                    Err(err) => {
                        zeroize_bytes(&mut plaintext);
                        zeroize_bytes(&mut out[..PAGE_SIZE]);
                        if err == ZramError::AuthenticationFailed {
                            self.auth_failures += 1;
                        }
                        return Err(err);
                    }
                };
                let dec_res = self.decode_envelope(&plaintext[..pt_len], out);
                zeroize_bytes(&mut plaintext);
                dec_res
            }
            PageLocation::WrittenBack {
                backing_slot,
                stored_len,
            } => {
                let backing = self
                    .backing
                    .as_ref()
                    .ok_or(ZramError::BackingStoreUnavailable)?;
                let mut staging = vec![0u8; stored_len];
                let read_len = match backing.store.read_slot(backing_slot, &mut staging) {
                    Ok(n) => n,
                    Err(err) => {
                        zeroize_bytes(&mut staging);
                        return Err(err);
                    }
                };
                if rec.encrypted {
                    let cipher = self.cipher.as_ref().ok_or(ZramError::EncryptionRequired)?;
                    let mut plaintext = vec![0u8; read_len];
                    let nonce = self.nonce_for(page_idx);
                    let open_res = cipher.open(nonce, &staging[..read_len], &mut plaintext);
                    zeroize_bytes(&mut staging);
                    let pt_len = match open_res {
                        Ok(n) => n,
                        Err(err) => {
                            zeroize_bytes(&mut plaintext);
                            zeroize_bytes(&mut out[..PAGE_SIZE]);
                            if err == ZramError::AuthenticationFailed {
                                self.auth_failures += 1;
                            }
                            return Err(err);
                        }
                    };
                    let dec_res = self.decode_envelope(&plaintext[..pt_len], out);
                    zeroize_bytes(&mut plaintext);
                    dec_res
                } else {
                    let dec_res = self.decode_envelope(&staging[..read_len], out);
                    zeroize_bytes(&mut staging);
                    dec_res
                }
            }
        }
    }

    /// Writes `data` (a multiple of [`SECTOR_SIZE`]) starting at `start_sector`.
    pub fn write_sectors(
        &mut self,
        start_sector: u64,
        data: &[u8],
        sensitivity: PageSensitivity,
    ) -> Result<(), ZramError> {
        if let Err(err) = SwapEligibility::new(sensitivity).evaluate() {
            self.non_swappable_rejections += 1;
            return Err(err);
        }
        if let Err(err) = self
            .config
            .encryption
            .check_store_allowed(self.cipher.is_some())
        {
            self.encryption_required_rejections += 1;
            return Err(err);
        }
        let sector_count = self.validate_sector_range(start_sector, data.len())?;
        if sector_count == 0 {
            return Ok(());
        }

        let mut remaining = sector_count;
        let mut cur_sector = start_sector;
        let mut src_off = 0usize;
        let mut scratch = vec![0u8; PAGE_SIZE];

        while remaining > 0 {
            let page_idx = cur_sector / SECTORS_PER_PAGE;
            let sector_in_page = cur_sector % SECTORS_PER_PAGE;
            let take_sectors = remaining.min(SECTORS_PER_PAGE - sector_in_page);
            let byte_off = (sector_in_page as usize) * SECTOR_SIZE;
            let byte_len = (take_sectors as usize) * SECTOR_SIZE;

            let res = if byte_off == 0 && byte_len == PAGE_SIZE {
                self.write_page(page_idx, &data[src_off..src_off + PAGE_SIZE], sensitivity)
            } else {
                let r = self.read_page(page_idx, &mut scratch);
                if let Err(err) = r {
                    zeroize_bytes(&mut scratch);
                    return Err(err);
                }
                scratch[byte_off..byte_off + byte_len]
                    .copy_from_slice(&data[src_off..src_off + byte_len]);
                self.write_page(page_idx, &scratch, sensitivity)
            };
            zeroize_bytes(&mut scratch);
            res?;

            cur_sector += take_sectors;
            remaining -= take_sectors;
            src_off += byte_len;
        }
        Ok(())
    }

    /// Reads sectors starting at `start_sector` into `out` (a multiple of [`SECTOR_SIZE`]).
    pub fn read_sectors(&mut self, start_sector: u64, out: &mut [u8]) -> Result<usize, ZramError> {
        let sector_count = self.validate_sector_range(start_sector, out.len())?;
        if sector_count == 0 {
            return Ok(0);
        }

        let mut remaining = sector_count;
        let mut cur_sector = start_sector;
        let mut dst_off = 0usize;
        let mut scratch = vec![0u8; PAGE_SIZE];

        while remaining > 0 {
            let page_idx = cur_sector / SECTORS_PER_PAGE;
            let sector_in_page = cur_sector % SECTORS_PER_PAGE;
            let take_sectors = remaining.min(SECTORS_PER_PAGE - sector_in_page);
            let byte_off = (sector_in_page as usize) * SECTOR_SIZE;
            let byte_len = (take_sectors as usize) * SECTOR_SIZE;

            let res = self.read_page(page_idx, &mut scratch);
            if let Err(err) = res {
                zeroize_bytes(&mut scratch);
                zeroize_bytes(&mut out[..dst_off]);
                return Err(err);
            }
            out[dst_off..dst_off + byte_len]
                .copy_from_slice(&scratch[byte_off..byte_off + byte_len]);
            zeroize_bytes(&mut scratch);

            cur_sector += take_sectors;
            remaining -= take_sectors;
            dst_off += byte_len;
        }
        Ok(dst_off)
    }

    /// `BLKDISCARD` / TRIM for a single page: zeroes and frees its RAM slab
    /// entry and discards/zeroizes any backing-store slot immediately.
    pub fn discard_page(&mut self, page_idx: u64) -> Result<bool, ZramError> {
        self.validate_page_idx(page_idx)?;
        let Some(rec) = self.pages.remove(&page_idx) else {
            return Ok(false);
        };
        match rec.location {
            PageLocation::InRam => {
                let _ = self.pool.free(page_idx);
            }
            PageLocation::WrittenBack { backing_slot, .. } => {
                if let Some(backing) = self.backing.as_mut() {
                    backing.release_slot(backing_slot);
                }
            }
        }
        self.discarded_pages += 1;
        Ok(true)
    }

    /// `BLKDISCARD` / TRIM for a sector range.
    ///
    /// Fully covered pages are zeroized and freed immediately; partially
    /// covered edge pages have their discarded sector bytes zeroed in place.
    pub fn discard_sectors(
        &mut self,
        start_sector: u64,
        sector_count: u64,
    ) -> Result<usize, ZramError> {
        let byte_len = usize::try_from(
            sector_count
                .checked_mul(SECTOR_SIZE as u64)
                .ok_or(ZramError::InvalidSector)?,
        )
        .map_err(|_| ZramError::InvalidSector)?;
        self.validate_sector_range(start_sector, byte_len)?;
        if sector_count == 0 {
            return Ok(0);
        }

        let mut discarded_full = 0usize;
        let mut remaining = sector_count;
        let mut cur_sector = start_sector;
        let mut scratch = vec![0u8; PAGE_SIZE];

        while remaining > 0 {
            let page_idx = cur_sector / SECTORS_PER_PAGE;
            let sector_in_page = cur_sector % SECTORS_PER_PAGE;
            let take_sectors = remaining.min(SECTORS_PER_PAGE - sector_in_page);
            let byte_off = (sector_in_page as usize) * SECTOR_SIZE;
            let take_bytes = (take_sectors as usize) * SECTOR_SIZE;

            if byte_off == 0 && take_bytes == PAGE_SIZE {
                if self.discard_page(page_idx)? {
                    discarded_full += 1;
                }
            } else if self.is_mapped(page_idx) {
                let res = self.read_page(page_idx, &mut scratch);
                if let Err(err) = res {
                    zeroize_bytes(&mut scratch);
                    return Err(err);
                }
                zeroize_bytes(&mut scratch[byte_off..byte_off + take_bytes]);
                if scratch.iter().all(|&b| b == 0) {
                    if self.discard_page(page_idx)? {
                        discarded_full += 1;
                    }
                } else {
                    let w = self.write_page(page_idx, &scratch, PageSensitivity::Normal);
                    zeroize_bytes(&mut scratch);
                    w?;
                }
                zeroize_bytes(&mut scratch);
            }

            cur_sector += take_sectors;
            remaining -= take_sectors;
        }
        Ok(discarded_full)
    }

    /// Writes back a single RAM-resident page to the attached backing store and
    /// immediately zeroes and frees its RAM slab slot.
    pub fn writeback_page(&mut self, page_idx: u64) -> Result<(), ZramError> {
        self.validate_page_idx(page_idx)?;
        if self.backing.is_none() {
            return Err(ZramError::BackingStoreUnavailable);
        }
        let Some(rec) = self.pages.get(&page_idx).copied() else {
            return Err(ZramError::Zswap(ZswapError::SlotNotFound));
        };
        if !matches!(rec.location, PageLocation::InRam) {
            return Ok(());
        }

        // Build staging payload without decrypting encrypted slab entries.
        let mut staging = if rec.encrypted {
            let stored_len = match self.pool.entry(page_idx).map(|e| e.kind) {
                Some(SwapEntryKind::Compressed { stored_len, .. }) => stored_len,
                _ => return Err(ZramError::Zswap(ZswapError::SlotNotFound)),
            };
            let mut buf = vec![0u8; stored_len];
            let (read_len, _) = match self.pool.read_slab_entry(page_idx, &mut buf) {
                Ok(pair) => pair,
                Err(err) => {
                    zeroize_bytes(&mut buf);
                    return Err(ZramError::Zswap(err));
                }
            };
            buf.truncate(read_len);
            buf
        } else {
            match self.pool.entry(page_idx).map(|e| e.kind) {
                Some(SwapEntryKind::SameFilled { pattern }) => {
                    let mut buf = Vec::with_capacity(9);
                    buf.push(ENVELOPE_SAME_FILLED);
                    buf.extend_from_slice(&pattern.to_le_bytes());
                    buf
                }
                Some(SwapEntryKind::Compressed {
                    stored_len, raw, ..
                }) => {
                    let mut raw_buf = vec![0u8; stored_len];
                    let (read_len, _) = match self.pool.read_slab_entry(page_idx, &mut raw_buf) {
                        Ok(pair) => pair,
                        Err(err) => {
                            zeroize_bytes(&mut raw_buf);
                            return Err(ZramError::Zswap(err));
                        }
                    };
                    let mut env = Vec::with_capacity(1 + read_len);
                    env.push(if raw {
                        ENVELOPE_RAW
                    } else {
                        ENVELOPE_COMPRESSED
                    });
                    env.extend_from_slice(&raw_buf[..read_len]);
                    zeroize_bytes(&mut raw_buf);
                    env
                }
                None => return Err(ZramError::Zswap(ZswapError::SlotNotFound)),
            }
        };

        let stored_len = staging.len();
        let backing = self
            .backing
            .as_mut()
            .ok_or(ZramError::BackingStoreUnavailable)?;
        let backing_slot = match backing.alloc_slot() {
            Ok(slot) => slot,
            Err(err) => {
                zeroize_bytes(&mut staging);
                return Err(err);
            }
        };
        let write_res = backing.store.write_slot(backing_slot, &staging);
        zeroize_bytes(&mut staging);
        if let Err(err) = write_res {
            backing.release_slot(backing_slot);
            return Err(err);
        }

        // Evict from RAM slab (which zeroizes the freed slab slot).
        let _ = self.pool.free(page_idx);
        if let Some(entry) = self.pages.get_mut(&page_idx) {
            entry.location = PageLocation::WrittenBack {
                backing_slot,
                stored_len,
            };
        }
        self.writeback_pages_total += 1;
        Ok(())
    }

    /// Writes back up to `max_pages` oldest RAM-resident pages (LRU order).
    pub fn writeback_idle(&mut self, max_pages: usize) -> Result<usize, ZramError> {
        if self.backing.is_none() {
            return Err(ZramError::BackingStoreUnavailable);
        }
        let candidates = self.pool.lru_candidates(max_pages);
        let mut count = 0usize;
        for page_idx in candidates {
            if matches!(
                self.pages.get(&page_idx).map(|r| r.location),
                Some(PageLocation::InRam)
            ) {
                match self.writeback_page(page_idx) {
                    Ok(()) => count += 1,
                    Err(ZramError::BackingStoreFull) => break,
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(count)
    }

    /// Writes back up to `max_pages` incompressible (`raw`) RAM-resident pages
    /// in LRU order.
    pub fn writeback_incompressible(&mut self, max_pages: usize) -> Result<usize, ZramError> {
        if self.backing.is_none() {
            return Err(ZramError::BackingStoreUnavailable);
        }
        let mut candidates: Vec<(u64, u64)> = self
            .pages
            .iter()
            .filter_map(|(&idx, rec)| {
                if rec.raw && matches!(rec.location, PageLocation::InRam) {
                    Some((rec.lru_seq, idx))
                } else {
                    None
                }
            })
            .collect();
        candidates.sort_unstable();
        candidates.truncate(max_pages);

        let mut count = 0usize;
        for (_, page_idx) in candidates {
            match self.writeback_page(page_idx) {
                Ok(()) => count += 1,
                Err(ZramError::BackingStoreFull) => break,
                Err(err) => return Err(err),
            }
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn pattern_page(seed: u8) -> Vec<u8> {
        let mut page = vec![0u8; PAGE_SIZE];
        for (i, byte) in page.iter_mut().enumerate() {
            *byte = seed.wrapping_add(((i / 16) % 7) as u8);
        }
        page
    }

    fn incompressible_page(seed: u64) -> Vec<u8> {
        let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
        let mut page = vec![0u8; PAGE_SIZE];
        for chunk in page.as_chunks_mut::<8>().0 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            chunk.copy_from_slice(&x.to_le_bytes());
        }
        page
    }

    fn canary_page(canary: &[u8]) -> Vec<u8> {
        let mut page = vec![0x11u8; PAGE_SIZE];
        page[64..64 + canary.len()].copy_from_slice(canary);
        page[1024..1024 + canary.len()].copy_from_slice(canary);
        page
    }

    #[test]
    fn zram_read_write_discard_and_partial_sectors() {
        let mut dev = ZramDevice::with_rle(ZramConfig {
            disksize_pages: 8,
            mem_limit_pages: 8,
            mem_limit_bytes: 8 * PAGE_SIZE,
            streams: 4,
            ..ZramConfig::default()
        })
        .expect("valid config");

        let p0 = pattern_page(0x10);
        let p3 = incompressible_page(0xABCD_1234);
        dev.write_page(0, &p0, PageSensitivity::Normal)
            .expect("write p0");
        dev.write_page(3, &p3, PageSensitivity::Normal)
            .expect("write p3");

        // Multi-stream routing recorded distinct stream writes.
        let stats = dev.stats();
        assert_eq!(stats.stream_writes[0], 1);
        assert_eq!(stats.stream_writes[3], 1);
        assert_eq!(stats.mapped_pages, 2);

        // Sector-level partial write updates only target sectors.
        let mut patch = vec![0x77u8; SECTOR_SIZE * 2];
        patch[0] = 0xDE;
        patch[SECTOR_SIZE] = 0xAD;
        dev.write_sectors(2, &patch, PageSensitivity::Normal)
            .expect("sector write");

        let mut expected = p0.clone();
        expected[2 * SECTOR_SIZE..4 * SECTOR_SIZE].copy_from_slice(&patch);
        let mut out = vec![0u8; PAGE_SIZE];
        assert_eq!(dev.read_page(0, &mut out), Ok(PAGE_SIZE));
        assert_eq!(out, expected);

        let mut sec_out = vec![0u8; SECTOR_SIZE * 2];
        assert_eq!(dev.read_sectors(2, &mut sec_out), Ok(SECTOR_SIZE * 2));
        assert_eq!(sec_out, patch);

        // Partial discard zeroes only discarded sectors.
        assert_eq!(dev.discard_sectors(2, 1), Ok(0));
        assert_eq!(dev.read_sectors(2, &mut sec_out), Ok(SECTOR_SIZE * 2));
        assert_eq!(&sec_out[..SECTOR_SIZE], &[0u8; SECTOR_SIZE]);
        assert_eq!(&sec_out[SECTOR_SIZE..], &patch[SECTOR_SIZE..]);

        // Full page BLKDISCARD frees slot and returns zeros on subsequent reads.
        assert_eq!(dev.discard_sectors(0, SECTORS_PER_PAGE), Ok(1));
        assert!(!dev.is_mapped(0));
        assert_eq!(dev.read_page(0, &mut out), Ok(PAGE_SIZE));
        assert!(out.iter().all(|&b| b == 0));

        // Unwritten page reads as zeros.
        assert_eq!(dev.read_page(7, &mut out), Ok(PAGE_SIZE));
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    fn zram_same_filled_dedup_and_limits_and_reconfigure() {
        let mut dev = ZramDevice::with_rle(ZramConfig {
            disksize_pages: 4,
            mem_limit_pages: 0,
            mem_limit_bytes: 0,
            streams: 2,
            ..ZramConfig::default()
        })
        .expect("valid config");

        let repeated = vec![0xA5u8; PAGE_SIZE];
        dev.write_page(1, &repeated, PageSensitivity::Normal)
            .expect("same_filled fits with zero quota");
        assert_eq!(dev.stats().slab.allocated_pages, 0);
        assert_eq!(dev.stats().same_filled_pages, 1);

        let mut out = vec![0u8; PAGE_SIZE];
        assert_eq!(dev.read_page(1, &mut out), Ok(PAGE_SIZE));
        assert_eq!(out, repeated);

        // Cannot reconfigure compressor while pages are mapped.
        let busy = dev.reconfigure_compressor(RleCompressor);
        assert!(matches!(busy, Err(ZramError::DeviceBusy)));

        // Fresh empty device accepts compressor reconfiguration and runtime limit bump.
        let mut empty = ZramDevice::with_rle(ZramConfig {
            disksize_pages: 4,
            mem_limit_pages: 0,
            mem_limit_bytes: 0,
            streams: 2,
            ..ZramConfig::default()
        })
        .expect("valid config")
        .reconfigure_compressor(RleCompressor)
        .expect("reconfigure empty");
        assert_eq!(empty.algorithm_name(), "rle");
        assert_eq!(
            empty.write_page(0, &pattern_page(1), PageSensitivity::Normal),
            Err(ZramError::Zswap(ZswapError::OutOfMemory))
        );
        empty.set_mem_limit(2, 2 * PAGE_SIZE);
        empty
            .write_page(0, &pattern_page(1), PageSensitivity::Normal)
            .expect("fits after limit increase");
    }

    #[test]
    fn zram_rejects_zram_backing_double_compression() {
        let mut dev = ZramDevice::with_rle(ZramConfig {
            disksize_pages: 8,
            mem_limit_pages: 8,
            mem_limit_bytes: 8 * PAGE_SIZE,
            streams: 2,
            ..ZramConfig::default()
        })
        .expect("valid");
        let store = InMemoryBackingStore::new(16);
        assert_eq!(
            dev.attach_backing(BackingDeviceKind::Zram, store),
            Err(ZramError::DoubleCompressionDisallowed)
        );
        assert_eq!(dev.stats().double_compression_rejections, 1);
        assert!(dev.backing_store().is_none());

        dev.attach_backing(BackingDeviceKind::RawBlock, InMemoryBackingStore::new(16))
            .expect("raw block allowed");
        assert_eq!(dev.stats().backing_kind, Some(BackingDeviceKind::RawBlock));
        let _ = dev.detach_backing().expect("detach empty");

        dev.attach_backing(BackingDeviceKind::Nvme, InMemoryBackingStore::new(16))
            .expect("nvme allowed");
        assert_eq!(dev.stats().backing_kind, Some(BackingDeviceKind::Nvme));
    }

    #[test]
    fn zram_refuses_all_four_protected_page_classes() {
        let mut dev = ZramDevice::with_rle(ZramConfig {
            disksize_pages: 4,
            mem_limit_pages: 4,
            mem_limit_bytes: 4 * PAGE_SIZE,
            streams: 2,
            ..ZramConfig::default()
        })
        .expect("valid");

        let page = pattern_page(0x42);
        let protected = [
            PageSensitivity::MemfdSecret,
            PageSensitivity::Vtl1Private,
            PageSensitivity::DmaPinned,
            PageSensitivity::HardRtPartition,
        ];

        for (i, &cls) in protected.iter().enumerate() {
            assert!(!cls.is_swappable());
            assert_eq!(
                SwapEligibility::new(cls).evaluate(),
                Err(ZramError::NonSwappable)
            );
            assert_eq!(
                dev.write_page(i as u64, &page, cls),
                Err(ZramError::NonSwappable)
            );
            assert_eq!(
                dev.write_sectors(i as u64 * SECTORS_PER_PAGE, &page, cls),
                Err(ZramError::NonSwappable)
            );
            assert!(!dev.is_mapped(i as u64));
        }

        let stats = dev.stats();
        assert_eq!(stats.non_swappable_rejections, 8);
        assert_eq!(stats.mapped_pages, 0);
        assert_eq!(stats.slab.allocated_pages, 0);
        assert_eq!(stats.stream_writes, vec![0, 0]);
    }

    #[test]
    fn zram_encryption_required_fails_closed_without_cipher() {
        let mut dev = ZramDevice::with_rle(ZramConfig {
            disksize_pages: 4,
            mem_limit_pages: 4,
            mem_limit_bytes: 4 * PAGE_SIZE,
            streams: 2,
            encryption: EncryptionPolicy::Required,
            ..ZramConfig::default()
        })
        .expect("valid");
        let page = pattern_page(7);
        assert_eq!(
            dev.write_page(0, &page, PageSensitivity::Normal),
            Err(ZramError::EncryptionRequired)
        );
        assert_eq!(
            dev.write_sectors(0, &page, PageSensitivity::Normal),
            Err(ZramError::EncryptionRequired)
        );
        assert_eq!(dev.stats().encryption_required_rejections, 2);
        assert_eq!(dev.stats().mapped_pages, 0);
    }

    #[test]
    fn zram_encrypted_roundtrip_tamper_detection_and_zero_plaintext_canaries() {
        let key = [0x5Au8; 32];
        let canary = b"MOSS_SECRET_CANARY_9876543210!";
        let secret_page = canary_page(canary);
        let random_secret = {
            let mut p = incompressible_page(0xCAFE_BABE_DEAD_BEEF);
            p[128..128 + canary.len()].copy_from_slice(canary);
            p
        };
        let same_filled_secret = {
            let mut p = vec![0u8; PAGE_SIZE];
            for chunk in p.as_chunks_mut::<8>().0 {
                chunk.copy_from_slice(b"CANARY!!");
            }
            p
        };

        let mut dev = ZramDevice::new(
            ZramConfig {
                device_id: 2,
                boot_epoch: 99,
                disksize_pages: 8,
                mem_limit_pages: 8,
                mem_limit_bytes: 8 * (PAGE_SIZE + 1 + KeyedTestCipher::TAG_LEN),
                streams: 4,
                encryption: EncryptionPolicy::Required,
                reject_incompressible: false,
            },
            RleCompressor,
            Some(KeyedTestCipher::new(key)),
        )
        .expect("valid encrypted device");
        dev.attach_backing(BackingDeviceKind::Nvme, InMemoryBackingStore::new(4))
            .expect("attach nvme");

        dev.write_page(0, &secret_page, PageSensitivity::Normal)
            .expect("write secret");
        dev.write_page(1, &random_secret, PageSensitivity::Normal)
            .expect("write random secret");
        dev.write_page(2, &same_filled_secret, PageSensitivity::Normal)
            .expect("write same_filled secret");

        // Zero plaintext canary bytes anywhere in live encrypted slab memory.
        assert!(!dev.slab_raw_contains(canary));
        assert!(!dev.slab_raw_contains(b"CANARY!!"));

        // Writeback incompressible (page 1) and idle (page 0).
        assert_eq!(dev.writeback_incompressible(4), Ok(1));
        assert!(dev.is_written_back(1));
        assert_eq!(dev.writeback_idle(1), Ok(1));
        assert!(dev.is_written_back(0));

        // Zero plaintext canary bytes on backing store OR remaining slabs.
        let backing = dev.backing_store().expect("attached");
        assert!(!backing.raw_bytes_contains(canary));
        assert!(!backing.raw_bytes_contains(b"CANARY!!"));
        assert!(!dev.slab_raw_contains(canary));
        assert!(!dev.slab_raw_contains(b"CANARY!!"));

        // Full authenticated round-trip from both backing store and RAM slab.
        let mut out = vec![0u8; PAGE_SIZE];
        assert_eq!(dev.read_page(0, &mut out), Ok(PAGE_SIZE));
        assert_eq!(out, secret_page);
        assert_eq!(dev.read_page(1, &mut out), Ok(PAGE_SIZE));
        assert_eq!(out, random_secret);
        assert_eq!(dev.read_page(2, &mut out), Ok(PAGE_SIZE));
        assert_eq!(out, same_filled_secret);

        // Tamper a byte on backing store slot 0 (page 1) -> AuthenticationFailed & zeroed out.
        let slot0 = dev
            .backing_store_mut()
            .expect("backing")
            .slots
            .get_mut(0)
            .and_then(|s| s.as_mut())
            .expect("slot 0 occupied");
        slot0[5] ^= 0x01;
        out.fill(0xEE);
        assert_eq!(
            dev.read_page(1, &mut out),
            Err(ZramError::AuthenticationFailed)
        );
        assert!(out.iter().all(|&b| b == 0));
        assert_eq!(dev.stats().auth_failures, 1);

        // Tamper authentication tag byte on backing store slot 1 (page 0) -> AuthenticationFailed.
        let slot1 = dev
            .backing_store_mut()
            .expect("backing")
            .slots
            .get_mut(1)
            .and_then(|s| s.as_mut())
            .expect("slot 1 occupied");
        let last = slot1.len() - 1;
        slot1[last] ^= 0x80;
        out.fill(0xEE);
        assert_eq!(
            dev.read_page(0, &mut out),
            Err(ZramError::AuthenticationFailed)
        );
        assert!(out.iter().all(|&b| b == 0));
        assert_eq!(dev.stats().auth_failures, 2);

        // Discard frees and scrubs both backing store and RAM slab.
        assert_eq!(dev.discard_page(0), Ok(true));
        assert_eq!(dev.discard_page(1), Ok(true));
        assert_eq!(dev.discard_page(2), Ok(true));
        assert!(
            dev.backing_store()
                .expect("backing")
                .inspect_slot_raw(0)
                .is_none()
        );
        assert!(
            dev.backing_store()
                .expect("backing")
                .inspect_slot_raw(1)
                .is_none()
        );
        assert!(!dev.slab_raw_contains(canary));
        assert_eq!(dev.stats().slab.allocated_pages, 0);
    }

    #[test]
    fn zram_unencrypted_freed_slab_contains_zero_canary_bytes() {
        let canary = b"UNENC_FREED_SLAB_CANARY!";
        let page = canary_page(canary);

        let mut dev = ZramDevice::with_rle(ZramConfig {
            disksize_pages: 4,
            mem_limit_pages: 4,
            mem_limit_bytes: 4 * PAGE_SIZE,
            streams: 2,
            ..ZramConfig::default()
        })
        .expect("valid");
        dev.attach_backing(BackingDeviceKind::RawBlock, InMemoryBackingStore::new(4))
            .expect("attach");

        dev.write_page(0, &page, PageSensitivity::Normal)
            .expect("write");
        // Write a second compressible page of similar size so both share a live slab.
        dev.write_page(
            1,
            &canary_page(b"OTHER_SLOT_MARKER_12345!"),
            PageSensitivity::Normal,
        )
        .expect("write p1");
        assert!(dev.slab_raw_contains(canary));
        assert_eq!(dev.stats().slab.allocated_pages, 1);

        // Discard page 0 -> slot is zeroized even while the slab page remains live.
        assert_eq!(dev.discard_page(0), Ok(true));
        assert_eq!(dev.stats().slab.allocated_pages, 1);
        assert!(!dev.slab_raw_contains(canary));

        // Writeback page 1, verify discard clears backing store too.
        dev.writeback_page(1).expect("wb p1");
        assert!(dev.is_written_back(1));
        assert_eq!(dev.discard_page(1), Ok(true));
        assert!(
            dev.backing_store()
                .expect("backing")
                .inspect_slot_raw(0)
                .is_none()
        );
    }

    #[test]
    fn zram_nonce_domain_separation_fails_on_wrong_nonce() {
        let cipher = KeyedTestCipher::new([0x33u8; 32]);
        let pt = b"nonce-bound-payload";
        let n1 = SwapNonce::new(1, 0, 10);
        let n2 = SwapNonce::new(2, 0, 10);
        let n3 = SwapNonce::new(1, 1, 10);
        let n4 = SwapNonce::new(1, 0, 11);

        let mut sealed = [0u8; 64];
        let sealed_len = cipher.seal(n1, pt, &mut sealed).expect("seal");

        let mut out = [0xAAu8; 64];
        assert_eq!(
            cipher.open(n1, &sealed[..sealed_len], &mut out),
            Ok(pt.len())
        );
        assert_eq!(&out[..pt.len()], pt);

        for wrong in [n2, n3, n4] {
            out.fill(0xAA);
            assert_eq!(
                cipher.open(wrong, &sealed[..sealed_len], &mut out),
                Err(ZramError::AuthenticationFailed)
            );
            assert!(out[..pt.len()].iter().all(|&b| b == 0));
        }
    }
}
