//! Core BPF maps, `ArenaQuota`-compatible byte accounting, epoch-stamped RCU reclamation,
//! Linux 7.3 Global Per-CPU Data (`.percpu`), and pure-safe atomic ring buffers
//! (`#![no_std]`, `#![forbid(unsafe_code)]`).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

use crate::uapi::{
    BPF_ANY, BPF_EXIST, BPF_F_NO_PREALLOC, BPF_NOEXIST, BpfError, BpfMapCreateAttr, BpfMapType,
};

/// Default logical CPU ceiling when none is explicitly configured.
pub const DEFAULT_MAX_CPUS: usize = 64;
/// Maximum logical CPUs accepted by per-CPU maps and `.percpu` descriptors.
pub const MAX_SUPPORTED_CPUS: usize = 1024;
/// Byte size of one BPF ring buffer sample header (`len: u32`, `pg_off: u32`).
pub const BPF_RINGBUF_HDR_SZ: usize = 8;
/// Header bit indicating a sample is reserved and not yet committed.
pub const BPF_RINGBUF_BUSY_BIT: u32 = 1 << 31;
/// Header bit indicating a sample was discarded by the producer.
pub const BPF_RINGBUF_DISCARD_BIT: u32 = 1 << 30;
/// Maximum payload length representable in a ring buffer header.
pub const BPF_RINGBUF_MAX_RECORD_LEN: usize = (1 << 30) - 1;
/// Minimum `max_entries` byte size for `BPF_MAP_TYPE_RINGBUF` / `USER_RINGBUF` via UAPI.
pub const BPF_RINGBUF_MIN_UAPI_SIZE: usize = 4096;
/// Maximum key size in bytes for hash/LPM maps.
pub const MAX_BPF_KEY_SIZE: u32 = 4096;
/// Maximum value size in bytes for BPF maps.
pub const MAX_BPF_VALUE_SIZE: u32 = 64 * 1024;

/// Trait matching `RT-M3` `elymalloc_core::ArenaQuota` for zero-dependency partition accounting.
///
/// Implementations must guarantee overflow-safe charging and complete isolation between
/// independent quota instances: exhausting one partition must never mutate another.
pub trait QuotaAccount {
    /// Attempt to charge `bytes` against this partition quota.
    ///
    /// Returns `true` on success and `false` (leaving accounting unchanged) if charging
    /// `bytes` would overflow `usize` or exceed the partition cap.
    fn try_charge(&self, bytes: usize) -> bool;

    /// Refund `bytes` previously charged via [`Self::try_charge`].
    fn release(&self, bytes: usize);
}

/// Pure-safe overflow-checked byte quota matching `elymalloc_core::ArenaQuota` semantics.
pub struct BpfQuota {
    limit_bytes: usize,
    live_bytes: AtomicUsize,
    peak_bytes: AtomicUsize,
    alloc_count: AtomicU64,
    denied_count: AtomicU64,
}

impl BpfQuota {
    /// Create a new partition quota capped at `limit_bytes`.
    #[cfg(not(loom))]
    pub const fn new(limit_bytes: usize) -> Self {
        Self {
            limit_bytes,
            live_bytes: AtomicUsize::new(0),
            peak_bytes: AtomicUsize::new(0),
            alloc_count: AtomicU64::new(0),
            denied_count: AtomicU64::new(0),
        }
    }

    /// Create a new partition quota capped at `limit_bytes` (Loom build).
    #[cfg(loom)]
    pub fn new(limit_bytes: usize) -> Self {
        Self {
            limit_bytes,
            live_bytes: AtomicUsize::new(0),
            peak_bytes: AtomicUsize::new(0),
            alloc_count: AtomicU64::new(0),
            denied_count: AtomicU64::new(0),
        }
    }

    /// Configured hard cap in bytes.
    #[inline]
    pub const fn limit_bytes(&self) -> usize {
        self.limit_bytes
    }

    /// Current live charged byte count.
    #[inline]
    pub fn live_bytes(&self) -> usize {
        self.live_bytes.load(Ordering::Acquire)
    }

    /// High-water mark of charged bytes observed since creation.
    #[inline]
    pub fn peak_bytes(&self) -> usize {
        self.peak_bytes.load(Ordering::Acquire)
    }

    /// Remaining byte headroom (`limit_bytes.saturating_sub(live_bytes)`).
    #[inline]
    pub fn remaining_bytes(&self) -> usize {
        self.limit_bytes.saturating_sub(self.live_bytes())
    }

    /// Number of successful non-zero charges.
    #[inline]
    pub fn alloc_count(&self) -> u64 {
        self.alloc_count.load(Ordering::Acquire)
    }

    /// Number of denied charge attempts (`-ENOMEM`).
    #[inline]
    pub fn denied_count(&self) -> u64 {
        self.denied_count.load(Ordering::Acquire)
    }
}

impl QuotaAccount for BpfQuota {
    fn try_charge(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut cur = self.live_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                self.denied_count.fetch_add(1, Ordering::Relaxed);
                return false;
            };
            if next > self.limit_bytes {
                self.denied_count.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            match self.live_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.alloc_count.fetch_add(1, Ordering::Relaxed);
                    // Update peak monotonically.
                    let mut peak = self.peak_bytes.load(Ordering::Relaxed);
                    while next > peak {
                        match self.peak_bytes.compare_exchange_weak(
                            peak,
                            next,
                            Ordering::Release,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(observed) => peak = observed,
                        }
                    }
                    return true;
                }
                Err(observed) => cur = observed,
            }
        }
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut cur = self.live_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(bytes);
            match self.live_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(observed) => cur = observed,
            }
        }
    }
}

/// Pure helper checking whether charging `bytes` onto `live` stays within `limit` without overflow.
#[inline]
pub const fn quota_can_charge(live: usize, bytes: usize, limit: usize) -> Option<usize> {
    match live.checked_add(bytes) {
        Some(next) if next <= limit => Some(next),
        _ => None,
    }
}

/// Epoch/generation-stamped RCU reclamation tracker (zero `unsafe`).
///
/// Readers pin the current global epoch in a fixed slot table on entry and release it on
/// exit. Removed map entries are retired with the epoch at removal time and only refund
/// their quota/memory once every active reader has moved past that epoch.
pub struct RcuEpoch<const SLOTS: usize> {
    global_epoch: AtomicU64,
    /// `0` means inactive slot; non-zero stores the pinned epoch (`>= 1`).
    reader_epochs: [AtomicU64; SLOTS],
}

impl<const SLOTS: usize> RcuEpoch<SLOTS> {
    /// Creates a new epoch tracker starting at epoch `1`.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            global_epoch: AtomicU64::new(1),
            reader_epochs: [const { AtomicU64::new(0) }; SLOTS],
        }
    }

    /// Creates a new epoch tracker starting at epoch `1` (Loom build).
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            global_epoch: AtomicU64::new(1),
            reader_epochs: core::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Current global epoch (`>= 1`).
    #[inline]
    pub fn current_epoch(&self) -> u64 {
        self.global_epoch.load(Ordering::Acquire)
    }

    /// Advances the global epoch and returns the new epoch number.
    #[inline]
    pub fn advance_epoch(&self) -> u64 {
        self.global_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    /// Enters an RCU read-side critical section on `slot`, returning the pinned epoch.
    pub fn reader_enter(&self, slot: usize) -> Result<u64, BpfError> {
        if slot >= SLOTS {
            return Err(BpfError::InvalidArg);
        }
        let epoch = self.global_epoch.load(Ordering::Acquire);
        self.reader_epochs[slot].store(epoch, Ordering::Release);
        // Re-check in case global_epoch raced ahead between load and store.
        let confirmed = self.global_epoch.load(Ordering::Acquire);
        if confirmed != epoch {
            self.reader_epochs[slot].store(confirmed, Ordering::Release);
            Ok(confirmed)
        } else {
            Ok(epoch)
        }
    }

    /// Exits an RCU read-side critical section on `slot`.
    pub fn reader_exit(&self, slot: usize) -> Result<(), BpfError> {
        if slot >= SLOTS {
            return Err(BpfError::InvalidArg);
        }
        self.reader_epochs[slot].store(0, Ordering::Release);
        Ok(())
    }

    /// Computes the safe reclamation watermark: any entry retired at an epoch strictly
    /// less than the returned value has zero active readers that could observe it.
    pub fn reclaim_watermark(&self) -> u64 {
        let mut min_active = self.global_epoch.load(Ordering::Acquire);
        for slot in &self.reader_epochs {
            let e = slot.load(Ordering::Acquire);
            if e != 0 && e < min_active {
                min_active = e;
            }
        }
        min_active
    }

    /// True if a retired entry stamped with `retired_epoch` can be freed safely right now.
    #[inline]
    pub fn can_reclaim(&self, retired_epoch: u64) -> bool {
        retired_epoch < self.reclaim_watermark()
    }
}

impl<const SLOTS: usize> Default for RcuEpoch<SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

/// Retired dynamic-entry byte record awaiting RCU grace period expiration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RetiredBytes {
    epoch: u64,
    bytes: usize,
}

/// Pure-safe single-node retired-list helper for deferred RCU quota refunds.
#[derive(Clone, Debug, Default)]
pub struct RcuRetiredList {
    pending: Vec<RetiredBytes>,
}

impl RcuRetiredList {
    /// Creates an empty retired list.
    pub const fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    /// Records `bytes` removed at `epoch` for deferred reclamation.
    #[inline]
    pub fn retire(&mut self, epoch: u64, bytes: usize) {
        if bytes > 0 {
            self.pending.push(RetiredBytes { epoch, bytes });
        }
    }

    /// Number of retired records waiting for a grace period.
    #[inline]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Total bytes still pending reclamation.
    pub fn pending_bytes(&self) -> usize {
        self.pending
            .iter()
            .map(|r| r.bytes)
            .fold(0usize, usize::saturating_add)
    }

    /// Reclaims all entries with `epoch < watermark`, refunding their bytes to `quota`.
    /// Returns the total bytes reclaimed.
    pub fn reclaim_with<Q: QuotaAccount>(&mut self, watermark: u64, quota: &Q) -> usize {
        let mut reclaimed = 0usize;
        self.pending.retain(|entry| {
            if entry.epoch < watermark {
                reclaimed = reclaimed.saturating_add(entry.bytes);
                false
            } else {
                true
            }
        });
        if reclaimed > 0 {
            quota.release(reclaimed);
        }
        reclaimed
    }

    /// Force-reclaims all pending entries (used on map drop) and returns total reclaimed bytes.
    pub fn drain_all<Q: QuotaAccount>(&mut self, quota: &Q) -> usize {
        let reclaimed = self
            .pending
            .drain(..)
            .map(|r| r.bytes)
            .fold(0usize, usize::saturating_add);
        if reclaimed > 0 {
            quota.release(reclaimed);
        }
        reclaimed
    }
}

/// Linux 7.3 Global Per-CPU Data (`.percpu`) section descriptor.
///
/// Describes a contiguous per-CPU data region indexed directly by `cpu_id * stride + offset`
/// with zero hash-table lookup overhead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PercpuDataDesc {
    /// ELF/BTF section name (typically `".percpu"`).
    pub section_name: String,
    /// Unaligned per-CPU section payload size in bytes.
    pub size: usize,
    /// Required power-of-two alignment in bytes (`>= 1`).
    pub align: usize,
    /// Number of logical CPUs backed by the region.
    pub num_cpus: usize,
    /// Aligned byte stride between adjacent CPU slices.
    pub stride: usize,
}

/// Computes aligned `(stride, total_bytes)` for a `.percpu` section with zero allocation.
#[inline]
pub const fn percpu_layout(
    size: usize,
    align: usize,
    num_cpus: usize,
) -> Result<(usize, usize), BpfError> {
    if size == 0 || align == 0 || !align.is_power_of_two() {
        return Err(BpfError::InvalidArg);
    }
    if num_cpus == 0 || num_cpus > MAX_SUPPORTED_CPUS {
        return Err(BpfError::InvalidArg);
    }
    let mask = align - 1;
    let Some(aligned) = size.checked_add(mask) else {
        return Err(BpfError::Overflow);
    };
    let stride = aligned & !mask;
    let Some(total) = stride.checked_mul(num_cpus) else {
        return Err(BpfError::Overflow);
    };
    Ok((stride, total))
}

/// Resolves the direct O(1) byte offset for `(cpu_id, offset, len)` in a `.percpu` region.
#[inline]
pub const fn percpu_resolve_offset(
    size: usize,
    stride: usize,
    num_cpus: usize,
    cpu_id: usize,
    offset: usize,
    len: usize,
) -> Result<usize, BpfError> {
    if cpu_id >= num_cpus {
        return Err(BpfError::InvalidArg);
    }
    let Some(end) = offset.checked_add(len) else {
        return Err(BpfError::Overflow);
    };
    if end > size {
        return Err(BpfError::Fault);
    }
    let Some(base) = cpu_id.checked_mul(stride) else {
        return Err(BpfError::Overflow);
    };
    match base.checked_add(offset) {
        Some(res) => Ok(res),
        None => Err(BpfError::Overflow),
    }
}

impl PercpuDataDesc {
    /// Validates and builds a `.percpu` section descriptor with overflow-checked stride.
    pub fn new(
        section_name: &str,
        size: usize,
        align: usize,
        num_cpus: usize,
    ) -> Result<Self, BpfError> {
        if section_name.is_empty() {
            return Err(BpfError::InvalidArg);
        }
        let (stride, _total) = percpu_layout(size, align, num_cpus)?;
        Ok(Self {
            section_name: String::from(section_name),
            size,
            align,
            num_cpus,
            stride,
        })
    }

    /// Total backing byte length across all CPUs (`stride * num_cpus`).
    #[inline]
    pub fn total_bytes(&self) -> Option<usize> {
        self.stride.checked_mul(self.num_cpus)
    }

    /// Direct O(1) byte offset for `(cpu_id, offset)` within the flat buffer.
    #[inline]
    pub fn resolve_offset(
        &self,
        cpu_id: usize,
        offset: usize,
        len: usize,
    ) -> Result<usize, BpfError> {
        percpu_resolve_offset(self.size, self.stride, self.num_cpus, cpu_id, offset, len)
    }
}

/// Backing store for a Linux 7.3 Global Per-CPU Data (`.percpu`) section.
pub struct PercpuDataStore<Q: QuotaAccount> {
    desc: PercpuDataDesc,
    data: Box<[u8]>,
    quota: Arc<Q>,
    charged_bytes: usize,
}

impl<Q: QuotaAccount> PercpuDataStore<Q> {
    /// Allocates and zero-initializes a `.percpu` store charged to `quota`.
    pub fn new(desc: PercpuDataDesc, quota: Arc<Q>) -> Result<Self, BpfError> {
        let total = desc.total_bytes().ok_or(BpfError::Overflow)?;
        if !quota.try_charge(total) {
            return Err(BpfError::NoMem);
        }
        let data = vec![0u8; total].into_boxed_slice();
        Ok(Self {
            desc,
            data,
            quota,
            charged_bytes: total,
        })
    }

    /// Descriptor metadata for this `.percpu` region.
    #[inline]
    pub fn desc(&self) -> &PercpuDataDesc {
        &self.desc
    }

    /// Direct O(1) read of `dst.len()` bytes from `cpu_id` at `offset`.
    pub fn read_slice(&self, cpu_id: usize, offset: usize, dst: &mut [u8]) -> Result<(), BpfError> {
        let base = self.desc.resolve_offset(cpu_id, offset, dst.len())?;
        dst.copy_from_slice(&self.data[base..base + dst.len()]);
        Ok(())
    }

    /// Direct O(1) write of `src` to `cpu_id` at `offset`.
    pub fn write_slice(
        &mut self,
        cpu_id: usize,
        offset: usize,
        src: &[u8],
    ) -> Result<(), BpfError> {
        let base = self.desc.resolve_offset(cpu_id, offset, src.len())?;
        self.data[base..base + src.len()].copy_from_slice(src);
        Ok(())
    }

    /// Convenience direct O(1) `u64` read from `cpu_id` at `offset`.
    pub fn read_u64(&self, cpu_id: usize, offset: usize) -> Result<u64, BpfError> {
        let mut buf = [0u8; 8];
        self.read_slice(cpu_id, offset, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    /// Convenience direct O(1) `u64` write to `cpu_id` at `offset`.
    pub fn write_u64(&mut self, cpu_id: usize, offset: usize, value: u64) -> Result<(), BpfError> {
        self.write_slice(cpu_id, offset, &value.to_le_bytes())
    }
}

impl<Q: QuotaAccount> Drop for PercpuDataStore<Q> {
    fn drop(&mut self) {
        self.quota.release(self.charged_bytes);
    }
}

/// Pure-safe lock-free SPSC ring buffer implementing `BPF_MAP_TYPE_RINGBUF` and
/// `BPF_MAP_TYPE_USER_RINGBUF` record semantics (zero `unsafe`, Loom-verifiable).
///
/// Each record is framed by an 8-byte header (`len: u32` with optional
/// [`BPF_RINGBUF_BUSY_BIT`] / [`BPF_RINGBUF_DISCARD_BIT`], `pg_off: u32`) followed by
/// `len` payload bytes.
pub struct BpfRingBuf {
    buf: Box<[AtomicU8]>,
    capacity: usize,
    mask: usize,
    /// Producer cursor (monotonically increasing byte offset).
    prod_pos: AtomicU64,
    /// Consumer cursor (monotonically increasing byte offset).
    cons_pos: AtomicU64,
    /// Number of dropped submissions due to insufficient ring space.
    dropped: AtomicU64,
    /// Whether this instance models `BPF_MAP_TYPE_USER_RINGBUF`.
    is_user_ringbuf: bool,
}

/// Handle returned by [`BpfRingBuf::reserve`] for a reserved record slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingBufReservation {
    /// Absolute producer byte offset of the record header.
    pub header_pos: u64,
    /// Payload length in bytes.
    pub payload_len: usize,
}

impl BpfRingBuf {
    /// Creates a ring buffer with `capacity` bytes (must be a non-zero power of two >= 16).
    pub fn with_capacity(capacity: usize, is_user_ringbuf: bool) -> Result<Self, BpfError> {
        if capacity < 16 || !capacity.is_power_of_two() {
            return Err(BpfError::InvalidArg);
        }
        let mut storage = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            storage.push(AtomicU8::new(0));
        }
        Ok(Self {
            buf: storage.into_boxed_slice(),
            capacity,
            mask: capacity - 1,
            prod_pos: AtomicU64::new(0),
            cons_pos: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            is_user_ringbuf,
        })
    }

    /// Ring byte capacity (power of two).
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// True if this buffer represents `BPF_MAP_TYPE_USER_RINGBUF`.
    #[inline]
    pub const fn is_user_ringbuf(&self) -> bool {
        self.is_user_ringbuf
    }

    /// Current occupied byte count (`prod_pos - cons_pos`, clamped to `capacity`).
    #[inline]
    pub fn occupied_bytes(&self) -> usize {
        let prod = self.prod_pos.load(Ordering::Acquire);
        let cons = self.cons_pos.load(Ordering::Acquire);
        (prod.wrapping_sub(cons) as usize).min(self.capacity)
    }

    /// Total records dropped because the ring was full.
    #[inline]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Acquire)
    }

    #[inline]
    fn write_bytes_at(&self, abs_pos: u64, src: &[u8]) {
        for (i, &b) in src.iter().enumerate() {
            let idx = (abs_pos.wrapping_add(i as u64) as usize) & self.mask;
            self.buf[idx].store(b, Ordering::Relaxed);
        }
    }

    #[inline]
    fn read_bytes_at(&self, abs_pos: u64, dst: &mut [u8]) {
        for (i, slot) in dst.iter_mut().enumerate() {
            let idx = (abs_pos.wrapping_add(i as u64) as usize) & self.mask;
            *slot = self.buf[idx].load(Ordering::Relaxed);
        }
    }

    /// Reserve space for a record of `payload_len` bytes, marking its header `BUSY`.
    pub fn reserve(&self, payload_len: usize) -> Result<RingBufReservation, BpfError> {
        if payload_len > BPF_RINGBUF_MAX_RECORD_LEN {
            return Err(BpfError::InvalidArg);
        }
        let total = BPF_RINGBUF_HDR_SZ
            .checked_add(payload_len)
            .ok_or(BpfError::Overflow)?;
        if total > self.capacity {
            return Err(BpfError::TooBig);
        }

        let prod = self.prod_pos.load(Ordering::Relaxed);
        let cons = self.cons_pos.load(Ordering::Acquire);
        let used = prod.wrapping_sub(cons) as usize;
        let free = self.capacity.saturating_sub(used);
        if total > free {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Err(BpfError::Again);
        }

        let busy_len = (payload_len as u32) | BPF_RINGBUF_BUSY_BIT;
        let pg_off = (prod as usize & self.mask) as u32;
        self.write_bytes_at(prod, &busy_len.to_le_bytes());
        self.write_bytes_at(prod.wrapping_add(4), &pg_off.to_le_bytes());
        self.prod_pos
            .store(prod.wrapping_add(total as u64), Ordering::Release);

        Ok(RingBufReservation {
            header_pos: prod,
            payload_len,
        })
    }

    /// Write payload bytes and commit a reserved slot by clearing `BUSY`.
    pub fn submit(&self, resv: RingBufReservation, payload: &[u8]) -> Result<(), BpfError> {
        if payload.len() != resv.payload_len {
            return Err(BpfError::InvalidArg);
        }
        self.write_bytes_at(
            resv.header_pos.wrapping_add(BPF_RINGBUF_HDR_SZ as u64),
            payload,
        );
        let committed_len = resv.payload_len as u32;
        self.write_bytes_at(resv.header_pos, &committed_len.to_le_bytes());
        // Publish payload and header clear via Release store to prod_pos.
        let prod = self.prod_pos.load(Ordering::Relaxed);
        self.prod_pos.store(prod, Ordering::Release);
        Ok(())
    }

    /// Discard a reserved slot without exposing its payload to consumers.
    pub fn discard(&self, resv: RingBufReservation) {
        let discard_len = (resv.payload_len as u32) | BPF_RINGBUF_DISCARD_BIT;
        self.write_bytes_at(resv.header_pos, &discard_len.to_le_bytes());
        let prod = self.prod_pos.load(Ordering::Relaxed);
        self.prod_pos.store(prod, Ordering::Release);
    }

    /// Convenience single-call `reserve` + `submit`.
    pub fn output(&self, payload: &[u8]) -> Result<(), BpfError> {
        let resv = self.reserve(payload.len())?;
        self.submit(resv, payload)
    }

    /// Consume the next committed record, skipping discarded records.
    ///
    /// Returns `Ok(None)` if empty or if the head record is still `BUSY`.
    pub fn consume(&self) -> Result<Option<Vec<u8>>, BpfError> {
        loop {
            let cons = self.cons_pos.load(Ordering::Relaxed);
            let prod = self.prod_pos.load(Ordering::Acquire);
            if cons == prod {
                return Ok(None);
            }
            let mut len_bytes = [0u8; 4];
            self.read_bytes_at(cons, &mut len_bytes);
            let raw_len = u32::from_le_bytes(len_bytes);
            if (raw_len & BPF_RINGBUF_BUSY_BIT) != 0 {
                return Ok(None);
            }
            let payload_len =
                (raw_len & !(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT)) as usize;
            let total = BPF_RINGBUF_HDR_SZ
                .checked_add(payload_len)
                .ok_or(BpfError::Overflow)?;
            if total > (prod.wrapping_sub(cons) as usize) {
                return Err(BpfError::Fault);
            }
            if (raw_len & BPF_RINGBUF_DISCARD_BIT) != 0 {
                self.cons_pos
                    .store(cons.wrapping_add(total as u64), Ordering::Release);
                continue;
            }
            let mut payload = vec![0u8; payload_len];
            self.read_bytes_at(cons.wrapping_add(BPF_RINGBUF_HDR_SZ as u64), &mut payload);
            self.cons_pos
                .store(cons.wrapping_add(total as u64), Ordering::Release);
            return Ok(Some(payload));
        }
    }
}

/// Entry metadata for LRU eviction tracking.
#[derive(Clone, Debug)]
struct LruEntry {
    value: Vec<u8>,
    last_used: u64,
}

/// Per-CPU LRU entry metadata.
#[derive(Clone, Debug)]
struct LruPercpuEntry {
    values: Vec<Vec<u8>>,
    last_used: u64,
}

/// LPM trie key pairing prefix bit length with raw prefix bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LpmKey {
    prefix_len: u32,
    data: Vec<u8>,
}

impl LpmKey {
    fn parse(raw: &[u8], data_len: usize) -> Result<Self, BpfError> {
        if raw.len() != data_len + 4 {
            return Err(BpfError::InvalidArg);
        }
        let prefix_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let max_bits = (data_len as u32).checked_mul(8).ok_or(BpfError::Overflow)?;
        if prefix_len > max_bits {
            return Err(BpfError::InvalidArg);
        }
        let mut data = raw[4..].to_vec();
        mask_prefix_bits(&mut data, prefix_len);
        Ok(Self { prefix_len, data })
    }

    fn matches(&self, query: &[u8]) -> bool {
        let full_bytes = (self.prefix_len / 8) as usize;
        let rem_bits = (self.prefix_len % 8) as u8;
        if query.len() < full_bytes {
            return false;
        }
        if self.data[..full_bytes] != query[..full_bytes] {
            return false;
        }
        if rem_bits > 0 {
            if full_bytes >= query.len() || full_bytes >= self.data.len() {
                return false;
            }
            let mask = 0xFFu8 << (8 - rem_bits);
            if (self.data[full_bytes] & mask) != (query[full_bytes] & mask) {
                return false;
            }
        }
        true
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.extend_from_slice(&self.prefix_len.to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }
}

#[inline]
fn mask_prefix_bits(data: &mut [u8], prefix_len: u32) {
    let full_bytes = (prefix_len / 8) as usize;
    let rem_bits = (prefix_len % 8) as u8;
    if full_bytes < data.len() {
        if rem_bits > 0 {
            let mask = 0xFFu8 << (8 - rem_bits);
            data[full_bytes] &= mask;
            for b in &mut data[full_bytes + 1..] {
                *b = 0;
            }
        } else {
            for b in &mut data[full_bytes..] {
                *b = 0;
            }
        }
    }
}

enum MapStorage {
    Hash(BTreeMap<Vec<u8>, Vec<u8>>),
    Array(Vec<Vec<u8>>),
    PercpuHash(BTreeMap<Vec<u8>, Vec<Vec<u8>>>),
    PercpuArray(Vec<Vec<Vec<u8>>>),
    LruHash {
        entries: BTreeMap<Vec<u8>, LruEntry>,
        clock: u64,
    },
    LruPercpuHash {
        entries: BTreeMap<Vec<u8>, LruPercpuEntry>,
        clock: u64,
    },
    LpmTrie(BTreeMap<LpmKey, Vec<u8>>),
    RingBuf(BpfRingBuf),
    LocalStorage(BTreeMap<u64, Vec<u8>>),
}

/// Unified pure-safe BPF map supporting all 15 non-arena core Linux map types with
/// strict partition quota accounting and deferred RCU reclamation.
pub struct BpfMap<Q: QuotaAccount> {
    map_type: BpfMapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    num_cpus: usize,
    quota: Arc<Q>,
    charged_bytes: usize,
    rcu_epoch: u64,
    retired: RcuRetiredList,
    storage: MapStorage,
}

impl<Q: QuotaAccount> BpfMap<Q> {
    /// Creates a BPF map validated against `attr`, backed by `num_cpus` and charged to `quota`.
    ///
    /// For `BPF_MAP_TYPE_ARENA`, use [`crate::arena::ArenaMap`] directly.
    pub fn create(
        attr: &BpfMapCreateAttr,
        num_cpus: usize,
        quota: Arc<Q>,
    ) -> Result<Self, BpfError> {
        if num_cpus == 0 || num_cpus > MAX_SUPPORTED_CPUS {
            return Err(BpfError::InvalidArg);
        }
        if attr.map_type == BpfMapType::Arena {
            return Err(BpfError::NotSupp);
        }
        if attr.map_type.is_ringbuf() {
            if attr.key_size != 0 || attr.value_size != 0 {
                return Err(BpfError::InvalidArg);
            }
            let cap = attr.max_entries as usize;
            if cap < BPF_RINGBUF_MIN_UAPI_SIZE || !cap.is_power_of_two() {
                return Err(BpfError::InvalidArg);
            }
            if !quota.try_charge(cap) {
                return Err(BpfError::NoMem);
            }
            let is_user = attr.map_type == BpfMapType::UserRingBuf;
            let ring = match BpfRingBuf::with_capacity(cap, is_user) {
                Ok(r) => r,
                Err(e) => {
                    quota.release(cap);
                    return Err(e);
                }
            };
            return Ok(Self {
                map_type: attr.map_type,
                key_size: 0,
                value_size: 0,
                max_entries: attr.max_entries,
                map_flags: attr.map_flags,
                num_cpus,
                quota,
                charged_bytes: cap,
                rcu_epoch: 1,
                retired: RcuRetiredList::new(),
                storage: MapStorage::RingBuf(ring),
            });
        }

        if attr.key_size == 0
            || attr.key_size > MAX_BPF_KEY_SIZE
            || attr.value_size == 0
            || attr.value_size > MAX_BPF_VALUE_SIZE
            || attr.max_entries == 0
        {
            return Err(BpfError::InvalidArg);
        }

        let ks = attr.key_size as usize;
        let vs = attr.value_size as usize;
        let max_e = attr.max_entries as usize;

        let (storage, prealloc_bytes) = match attr.map_type {
            BpfMapType::Array | BpfMapType::DevMap | BpfMapType::SockMap | BpfMapType::XskMap => {
                if attr.key_size != 4 {
                    return Err(BpfError::InvalidArg);
                }
                if matches!(
                    attr.map_type,
                    BpfMapType::DevMap | BpfMapType::SockMap | BpfMapType::XskMap
                ) && attr.value_size != 4
                    && attr.value_size != 8
                {
                    return Err(BpfError::InvalidArg);
                }
                let bytes = max_e.checked_mul(vs).ok_or(BpfError::Overflow)?;
                if !quota.try_charge(bytes) {
                    return Err(BpfError::NoMem);
                }
                (MapStorage::Array(vec![vec![0u8; vs]; max_e]), bytes)
            }
            BpfMapType::PercpuArray => {
                if attr.key_size != 4 {
                    return Err(BpfError::InvalidArg);
                }
                let bytes = max_e
                    .checked_mul(vs)
                    .and_then(|b| b.checked_mul(num_cpus))
                    .ok_or(BpfError::Overflow)?;
                if !quota.try_charge(bytes) {
                    return Err(BpfError::NoMem);
                }
                (
                    MapStorage::PercpuArray(vec![vec![vec![0u8; vs]; num_cpus]; max_e]),
                    bytes,
                )
            }
            BpfMapType::Hash => (MapStorage::Hash(BTreeMap::new()), 0),
            BpfMapType::PercpuHash => (MapStorage::PercpuHash(BTreeMap::new()), 0),
            BpfMapType::LruHash => (
                MapStorage::LruHash {
                    entries: BTreeMap::new(),
                    clock: 0,
                },
                0,
            ),
            BpfMapType::LruPercpuHash => (
                MapStorage::LruPercpuHash {
                    entries: BTreeMap::new(),
                    clock: 0,
                },
                0,
            ),
            BpfMapType::LpmTrie => {
                if ks <= 4 || (attr.map_flags & BPF_F_NO_PREALLOC) == 0 {
                    return Err(BpfError::InvalidArg);
                }
                (MapStorage::LpmTrie(BTreeMap::new()), 0)
            }
            BpfMapType::TaskStorage | BpfMapType::InodeStorage | BpfMapType::SkStorage => {
                if ks != 8 || (attr.map_flags & BPF_F_NO_PREALLOC) == 0 {
                    return Err(BpfError::InvalidArg);
                }
                (MapStorage::LocalStorage(BTreeMap::new()), 0)
            }
            BpfMapType::RingBuf | BpfMapType::UserRingBuf | BpfMapType::Arena => unreachable!(),
        };

        Ok(Self {
            map_type: attr.map_type,
            key_size: attr.key_size,
            value_size: attr.value_size,
            max_entries: attr.max_entries,
            map_flags: attr.map_flags,
            num_cpus,
            quota,
            charged_bytes: prealloc_bytes,
            rcu_epoch: 1,
            retired: RcuRetiredList::new(),
            storage,
        })
    }

    /// Map kind discriminant.
    #[inline]
    pub const fn map_type(&self) -> BpfMapType {
        self.map_type
    }

    /// Key size in bytes.
    #[inline]
    pub const fn key_size(&self) -> u32 {
        self.key_size
    }

    /// Value size in bytes.
    #[inline]
    pub const fn value_size(&self) -> u32 {
        self.value_size
    }

    /// Configured maximum entry count (or ring buffer byte capacity).
    #[inline]
    pub const fn max_entries(&self) -> u32 {
        self.max_entries
    }

    /// Configured `BPF_F_*` map flags.
    #[inline]
    pub const fn map_flags(&self) -> u32 {
        self.map_flags
    }

    /// Number of logical CPUs backed by per-CPU maps.
    #[inline]
    pub const fn num_cpus(&self) -> usize {
        self.num_cpus
    }

    /// Current live quota bytes charged directly by this map (excluding reclaimed entries).
    #[inline]
    pub const fn charged_bytes(&self) -> usize {
        self.charged_bytes
    }

    /// Bytes awaiting deferred RCU reclamation before being refunded to the quota.
    pub fn pending_rcu_bytes(&self) -> usize {
        self.retired.pending_bytes()
    }

    /// Advance this map's RCU epoch stamp and reclaim any entries strictly older than `watermark`.
    pub fn advance_and_reclaim(&mut self, watermark: u64) -> usize {
        self.rcu_epoch = self.rcu_epoch.saturating_add(1);
        let reclaimed = self.retired.reclaim_with(watermark, &*self.quota);
        self.charged_bytes = self.charged_bytes.saturating_sub(reclaimed);
        reclaimed
    }

    /// Direct access to the underlying [`BpfRingBuf`] for `RINGBUF` / `USER_RINGBUF` maps.
    pub fn as_ringbuf(&self) -> Result<&BpfRingBuf, BpfError> {
        match &self.storage {
            MapStorage::RingBuf(r) => Ok(r),
            _ => Err(BpfError::NotSupp),
        }
    }

    #[inline]
    fn entry_byte_cost(&self) -> Result<usize, BpfError> {
        let ks = self.key_size as usize;
        let vs = self.value_size as usize;
        if self.map_type.is_percpu() {
            vs.checked_mul(self.num_cpus)
                .and_then(|v| v.checked_add(ks))
                .ok_or(BpfError::Overflow)
        } else {
            ks.checked_add(vs).ok_or(BpfError::Overflow)
        }
    }

    #[inline]
    fn charge_entry(&mut self, bytes: usize) -> Result<(), BpfError> {
        if !self.quota.try_charge(bytes) {
            return Err(BpfError::NoMem);
        }
        self.charged_bytes = self.charged_bytes.saturating_add(bytes);
        Ok(())
    }

    #[inline]
    fn retire_entry(&mut self, bytes: usize) {
        self.retired.retire(self.rcu_epoch, bytes);
    }

    /// Lookup an element by `key` (for per-CPU maps, reads CPU 0; prefer [`Self::lookup_cpu`]).
    pub fn lookup(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, BpfError> {
        self.lookup_cpu(key, 0)
    }

    /// Lookup an element for a specific logical `cpu_id`.
    pub fn lookup_cpu(&mut self, key: &[u8], cpu_id: usize) -> Result<Option<Vec<u8>>, BpfError> {
        if self.map_type.is_ringbuf() {
            return Err(BpfError::NotSupp);
        }
        if key.len() != self.key_size as usize {
            return Err(BpfError::InvalidArg);
        }
        if cpu_id >= self.num_cpus {
            return Err(BpfError::InvalidArg);
        }

        match &mut self.storage {
            MapStorage::Hash(map) => Ok(map.get(key).cloned()),
            MapStorage::Array(vec) => {
                let idx = u32::from_le_bytes([key[0], key[1], key[2], key[3]]) as usize;
                Ok(vec.get(idx).cloned())
            }
            MapStorage::PercpuHash(map) => Ok(map.get(key).map(|slots| slots[cpu_id].clone())),
            MapStorage::PercpuArray(vec) => {
                let idx = u32::from_le_bytes([key[0], key[1], key[2], key[3]]) as usize;
                Ok(vec.get(idx).map(|slots| slots[cpu_id].clone()))
            }
            MapStorage::LruHash { entries, clock } => {
                if let Some(entry) = entries.get_mut(key) {
                    *clock = clock.wrapping_add(1);
                    entry.last_used = *clock;
                    Ok(Some(entry.value.clone()))
                } else {
                    Ok(None)
                }
            }
            MapStorage::LruPercpuHash { entries, clock } => {
                if let Some(entry) = entries.get_mut(key) {
                    *clock = clock.wrapping_add(1);
                    entry.last_used = *clock;
                    Ok(Some(entry.values[cpu_id].clone()))
                } else {
                    Ok(None)
                }
            }
            MapStorage::LpmTrie(trie) => {
                let query = LpmKey::parse(key, self.key_size as usize - 4)?;
                let mut best: Option<(u32, &Vec<u8>)> = None;
                for (k, v) in trie.iter() {
                    if k.prefix_len <= query.prefix_len && k.matches(&query.data) {
                        match best {
                            Some((best_len, _)) if best_len >= k.prefix_len => {}
                            _ => best = Some((k.prefix_len, v)),
                        }
                    }
                }
                Ok(best.map(|(_, v)| v.clone()))
            }
            MapStorage::LocalStorage(map) => {
                let mut id_bytes = [0u8; 8];
                id_bytes.copy_from_slice(key);
                let obj_id = u64::from_le_bytes(id_bytes);
                Ok(map.get(&obj_id).cloned())
            }
            MapStorage::RingBuf(_) => Err(BpfError::NotSupp),
        }
    }

    /// Insert or update an element (for per-CPU maps, writes CPU 0; prefer [`Self::update_cpu`]).
    pub fn update(&mut self, key: &[u8], value: &[u8], flags: u64) -> Result<(), BpfError> {
        self.update_cpu(key, value, 0, flags)
    }

    /// Insert or update an element for a specific logical `cpu_id`.
    pub fn update_cpu(
        &mut self,
        key: &[u8],
        value: &[u8],
        cpu_id: usize,
        flags: u64,
    ) -> Result<(), BpfError> {
        if self.map_type.is_ringbuf() {
            return Err(BpfError::NotSupp);
        }
        if key.len() != self.key_size as usize || value.len() != self.value_size as usize {
            return Err(BpfError::InvalidArg);
        }
        if cpu_id >= self.num_cpus {
            return Err(BpfError::InvalidArg);
        }
        if !matches!(flags, BPF_ANY | BPF_NOEXIST | BPF_EXIST) {
            return Err(BpfError::InvalidArg);
        }

        let max_e = self.max_entries as usize;
        let cost = self.entry_byte_cost()?;
        let num_cpus = self.num_cpus;
        let vs = self.value_size as usize;

        match &mut self.storage {
            MapStorage::Array(vec) => {
                let idx = u32::from_le_bytes([key[0], key[1], key[2], key[3]]) as usize;
                let slot = vec.get_mut(idx).ok_or(BpfError::InvalidArg)?;
                if flags == BPF_NOEXIST {
                    return Err(BpfError::Exist);
                }
                slot.copy_from_slice(value);
                Ok(())
            }
            MapStorage::PercpuArray(vec) => {
                let idx = u32::from_le_bytes([key[0], key[1], key[2], key[3]]) as usize;
                let slots = vec.get_mut(idx).ok_or(BpfError::InvalidArg)?;
                if flags == BPF_NOEXIST {
                    return Err(BpfError::Exist);
                }
                slots[cpu_id].copy_from_slice(value);
                Ok(())
            }
            MapStorage::Hash(map) => {
                if let Some(existing) = map.get_mut(key) {
                    if flags == BPF_NOEXIST {
                        return Err(BpfError::Exist);
                    }
                    existing.copy_from_slice(value);
                    return Ok(());
                }
                if flags == BPF_EXIST {
                    return Err(BpfError::NoEnt);
                }
                if map.len() >= max_e {
                    return Err(BpfError::TooBig);
                }
                self.charge_entry(cost)?;
                if let MapStorage::Hash(m) = &mut self.storage {
                    m.insert(key.to_vec(), value.to_vec());
                }
                Ok(())
            }
            MapStorage::PercpuHash(map) => {
                if let Some(slots) = map.get_mut(key) {
                    if flags == BPF_NOEXIST {
                        return Err(BpfError::Exist);
                    }
                    slots[cpu_id].copy_from_slice(value);
                    return Ok(());
                }
                if flags == BPF_EXIST {
                    return Err(BpfError::NoEnt);
                }
                if map.len() >= max_e {
                    return Err(BpfError::TooBig);
                }
                self.charge_entry(cost)?;
                let mut slots = vec![vec![0u8; vs]; num_cpus];
                slots[cpu_id].copy_from_slice(value);
                if let MapStorage::PercpuHash(m) = &mut self.storage {
                    m.insert(key.to_vec(), slots);
                }
                Ok(())
            }
            MapStorage::LruHash { entries, clock } => {
                if let Some(existing) = entries.get_mut(key) {
                    if flags == BPF_NOEXIST {
                        return Err(BpfError::Exist);
                    }
                    *clock = clock.wrapping_add(1);
                    existing.value.copy_from_slice(value);
                    existing.last_used = *clock;
                    return Ok(());
                }
                if flags == BPF_EXIST {
                    return Err(BpfError::NoEnt);
                }
                let mut evicted = false;
                if entries.len() >= max_e {
                    let victim = entries
                        .iter()
                        .min_by_key(|(_, v)| v.last_used)
                        .map(|(k, _)| k.clone());
                    if let Some(vk) = victim {
                        entries.remove(&vk);
                        evicted = true;
                    }
                }
                if !evicted {
                    self.charge_entry(cost)?;
                }
                if let MapStorage::LruHash {
                    entries: m,
                    clock: c,
                } = &mut self.storage
                {
                    *c = c.wrapping_add(1);
                    m.insert(
                        key.to_vec(),
                        LruEntry {
                            value: value.to_vec(),
                            last_used: *c,
                        },
                    );
                }
                Ok(())
            }
            MapStorage::LruPercpuHash { entries, clock } => {
                if let Some(existing) = entries.get_mut(key) {
                    if flags == BPF_NOEXIST {
                        return Err(BpfError::Exist);
                    }
                    *clock = clock.wrapping_add(1);
                    existing.values[cpu_id].copy_from_slice(value);
                    existing.last_used = *clock;
                    return Ok(());
                }
                if flags == BPF_EXIST {
                    return Err(BpfError::NoEnt);
                }
                let mut evicted = false;
                if entries.len() >= max_e {
                    let victim = entries
                        .iter()
                        .min_by_key(|(_, v)| v.last_used)
                        .map(|(k, _)| k.clone());
                    if let Some(vk) = victim {
                        entries.remove(&vk);
                        evicted = true;
                    }
                }
                if !evicted {
                    self.charge_entry(cost)?;
                }
                let mut slots = vec![vec![0u8; vs]; num_cpus];
                slots[cpu_id].copy_from_slice(value);
                if let MapStorage::LruPercpuHash {
                    entries: m,
                    clock: c,
                } = &mut self.storage
                {
                    *c = c.wrapping_add(1);
                    m.insert(
                        key.to_vec(),
                        LruPercpuEntry {
                            values: slots,
                            last_used: *c,
                        },
                    );
                }
                Ok(())
            }
            MapStorage::LpmTrie(trie) => {
                let parsed = LpmKey::parse(key, self.key_size as usize - 4)?;
                if let Some(existing) = trie.get_mut(&parsed) {
                    if flags == BPF_NOEXIST {
                        return Err(BpfError::Exist);
                    }
                    existing.copy_from_slice(value);
                    return Ok(());
                }
                if flags == BPF_EXIST {
                    return Err(BpfError::NoEnt);
                }
                if trie.len() >= max_e {
                    return Err(BpfError::TooBig);
                }
                self.charge_entry(cost)?;
                if let MapStorage::LpmTrie(t) = &mut self.storage {
                    t.insert(parsed, value.to_vec());
                }
                Ok(())
            }
            MapStorage::LocalStorage(map) => {
                let mut id_bytes = [0u8; 8];
                id_bytes.copy_from_slice(key);
                let obj_id = u64::from_le_bytes(id_bytes);
                if let Some(existing) = map.get_mut(&obj_id) {
                    if flags == BPF_NOEXIST {
                        return Err(BpfError::Exist);
                    }
                    existing.copy_from_slice(value);
                    return Ok(());
                }
                if flags == BPF_EXIST {
                    return Err(BpfError::NoEnt);
                }
                if map.len() >= max_e {
                    return Err(BpfError::TooBig);
                }
                self.charge_entry(cost)?;
                if let MapStorage::LocalStorage(m) = &mut self.storage {
                    m.insert(obj_id, value.to_vec());
                }
                Ok(())
            }
            MapStorage::RingBuf(_) => Err(BpfError::NotSupp),
        }
    }

    /// Delete an element by `key`; removed dynamic entries are deferred onto the RCU retired list.
    pub fn delete(&mut self, key: &[u8]) -> Result<(), BpfError> {
        if self.map_type.is_ringbuf() {
            return Err(BpfError::NotSupp);
        }
        if key.len() != self.key_size as usize {
            return Err(BpfError::InvalidArg);
        }
        let cost = self.entry_byte_cost()?;
        let removed = match &mut self.storage {
            MapStorage::Array(_) | MapStorage::PercpuArray(_) => return Err(BpfError::InvalidArg),
            MapStorage::Hash(map) => map.remove(key).is_some(),
            MapStorage::PercpuHash(map) => map.remove(key).is_some(),
            MapStorage::LruHash { entries, .. } => entries.remove(key).is_some(),
            MapStorage::LruPercpuHash { entries, .. } => entries.remove(key).is_some(),
            MapStorage::LpmTrie(trie) => {
                let parsed = LpmKey::parse(key, self.key_size as usize - 4)?;
                trie.remove(&parsed).is_some()
            }
            MapStorage::LocalStorage(map) => {
                let mut id_bytes = [0u8; 8];
                id_bytes.copy_from_slice(key);
                let obj_id = u64::from_le_bytes(id_bytes);
                map.remove(&obj_id).is_some()
            }
            MapStorage::RingBuf(_) => return Err(BpfError::NotSupp),
        };
        if !removed {
            return Err(BpfError::NoEnt);
        }
        self.retire_entry(cost);
        Ok(())
    }

    /// Iterate keys in deterministic order (`BPF_MAP_GET_NEXT_KEY`).
    pub fn get_next_key(&self, key: Option<&[u8]>) -> Result<Option<Vec<u8>>, BpfError> {
        if self.map_type.is_ringbuf() {
            return Err(BpfError::NotSupp);
        }
        if let Some(k) = key
            && k.len() != self.key_size as usize
        {
            return Err(BpfError::InvalidArg);
        }

        match &self.storage {
            MapStorage::Array(vec) => {
                let next = match key {
                    None => 0usize,
                    Some(k) => {
                        let cur = u32::from_le_bytes([k[0], k[1], k[2], k[3]]) as usize;
                        cur.saturating_add(1)
                    }
                };
                if next < vec.len() {
                    Ok(Some((next as u32).to_le_bytes().to_vec()))
                } else {
                    Ok(None)
                }
            }
            MapStorage::PercpuArray(vec) => {
                let next = match key {
                    None => 0usize,
                    Some(k) => {
                        let cur = u32::from_le_bytes([k[0], k[1], k[2], k[3]]) as usize;
                        cur.saturating_add(1)
                    }
                };
                if next < vec.len() {
                    Ok(Some((next as u32).to_le_bytes().to_vec()))
                } else {
                    Ok(None)
                }
            }
            MapStorage::Hash(map) => Ok(next_btree_key(map.keys(), key)),
            MapStorage::PercpuHash(map) => Ok(next_btree_key(map.keys(), key)),
            MapStorage::LruHash { entries, .. } => Ok(next_btree_key(entries.keys(), key)),
            MapStorage::LruPercpuHash { entries, .. } => Ok(next_btree_key(entries.keys(), key)),
            MapStorage::LpmTrie(trie) => match key {
                None => Ok(trie.keys().next().map(LpmKey::encode)),
                Some(k) => {
                    let parsed = LpmKey::parse(k, self.key_size as usize - 4)?;
                    let mut iter = trie.keys();
                    while let Some(cur) = iter.next() {
                        if cur == &parsed {
                            return Ok(iter.next().map(LpmKey::encode));
                        }
                    }
                    Ok(trie.keys().next().map(LpmKey::encode))
                }
            },
            MapStorage::LocalStorage(map) => match key {
                None => Ok(map.keys().next().map(|id| id.to_le_bytes().to_vec())),
                Some(k) => {
                    let mut id_bytes = [0u8; 8];
                    id_bytes.copy_from_slice(k);
                    let target = u64::from_le_bytes(id_bytes);
                    let mut iter = map.keys();
                    while let Some(&cur) = iter.next() {
                        if cur == target {
                            return Ok(iter.next().map(|id| id.to_le_bytes().to_vec()));
                        }
                    }
                    Ok(map.keys().next().map(|id| id.to_le_bytes().to_vec()))
                }
            },
            MapStorage::RingBuf(_) => Err(BpfError::NotSupp),
        }
    }

    /// Removes local storage attached to `object_id` when a task/inode/socket is torn down.
    pub fn remove_object(&mut self, object_id: u64) -> Result<bool, BpfError> {
        if !self.map_type.is_local_storage() {
            return Err(BpfError::NotSupp);
        }
        let cost = self.entry_byte_cost()?;
        let removed = match &mut self.storage {
            MapStorage::LocalStorage(map) => map.remove(&object_id).is_some(),
            _ => unreachable!(),
        };
        if removed {
            self.retire_entry(cost);
        }
        Ok(removed)
    }
}

impl<Q: QuotaAccount> Drop for BpfMap<Q> {
    fn drop(&mut self) {
        let pending = self.retired.drain_all(&*self.quota);
        let remaining = self.charged_bytes.saturating_sub(pending);
        if remaining > 0 {
            self.quota.release(remaining);
        }
        self.charged_bytes = 0;
    }
}

fn next_btree_key<'a>(
    mut keys: impl Iterator<Item = &'a Vec<u8>>,
    cur: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let Some(target) = cur else {
        return keys.next().cloned();
    };
    let mut first = None;
    while let Some(k) = keys.next() {
        if first.is_none() {
            first = Some(k);
        }
        if k.as_slice() == target {
            return keys.next().cloned();
        }
    }
    first.cloned()
}
