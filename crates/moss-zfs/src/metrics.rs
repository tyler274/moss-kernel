//! Zero-allocation `#![no_std]` pure-safe ZFS observability telemetry (`RT-M7`).
//!
//! Provides lock-free atomic counters ([`ZfsTelemetryCounters`]) and fixed-bucket log2
//! latency histograms ([`ZioLatencyHistogram`]) covering TXG syncs/aborts, ARC hits/misses/
//! evictions, RAIDZ parity reconstructions/repairs, and scrub checksum errors. Both snapshots
//! expose plain POD/slice representations cleanly exportable to external kernel telemetry crates
//! (`libkernel-perf`, `moss-ttd`) without introducing cross-crate dependencies.

use crate::sync_prim::{AtomicU64, Ordering};

/// Number of log2 buckets in [`ZioLatencyHistogram`].
///
/// Bucket `0` counts samples in `[0, 1]`, bucket `b` (`1..31`) counts `[2^b, 2^(b+1) - 1]`,
/// and bucket `31` accumulates all samples `>= 2^31`.
pub const ZIO_HIST_BUCKETS: usize = 32;

/// Plain `Copy` snapshot of [`ZfsTelemetryCounters`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ZfsTelemetrySnapshot {
    /// Total Copy-on-Write TXG commits completed.
    pub txg_syncs: u64,
    /// Total TXG commits rolled back or rejected before commit.
    pub txg_aborts: u64,
    /// Total ARC cache lookup hits.
    pub arc_hits: u64,
    /// Total ARC cache lookup misses.
    pub arc_misses: u64,
    /// Total ARC cache resident slot evictions.
    pub arc_evictions: u64,
    /// Total RAIDZ parity-assisted column reconstructions performed.
    pub raidz_reconstructs: u64,
    /// Total RAIDZ leaf/label repairs written back during self-healing scrub.
    pub raidz_repairs: u64,
    /// Total block or column checksum mismatches observed during scrub or ZIO reads.
    pub scrub_checksum_errors: u64,
}

impl ZfsTelemetrySnapshot {
    /// Export counter pairs in canonical `(metric_name, value)` order for zero-alloc sinks.
    #[must_use]
    pub const fn as_pairs(&self) -> [(&'static str, u64); 8] {
        [
            ("zfs_txg_syncs_total", self.txg_syncs),
            ("zfs_txg_aborts_total", self.txg_aborts),
            ("zfs_arc_hits_total", self.arc_hits),
            ("zfs_arc_misses_total", self.arc_misses),
            ("zfs_arc_evictions_total", self.arc_evictions),
            ("zfs_raidz_reconstructs_total", self.raidz_reconstructs),
            ("zfs_raidz_repairs_total", self.raidz_repairs),
            (
                "zfs_scrub_checksum_errors_total",
                self.scrub_checksum_errors,
            ),
        ]
    }
}

/// Lock-free atomic ZFS pipeline counters (`#![no_std]`, zero `unsafe`).
#[derive(Debug, Default)]
pub struct ZfsTelemetryCounters {
    txg_syncs: AtomicU64,
    txg_aborts: AtomicU64,
    arc_hits: AtomicU64,
    arc_misses: AtomicU64,
    arc_evictions: AtomicU64,
    raidz_reconstructs: AtomicU64,
    raidz_repairs: AtomicU64,
    scrub_checksum_errors: AtomicU64,
}

impl ZfsTelemetryCounters {
    /// Create a zero-initialized [`ZfsTelemetryCounters`] instance.
    #[must_use]
    pub fn new() -> Self {
        Self {
            txg_syncs: AtomicU64::new(0),
            txg_aborts: AtomicU64::new(0),
            arc_hits: AtomicU64::new(0),
            arc_misses: AtomicU64::new(0),
            arc_evictions: AtomicU64::new(0),
            raidz_reconstructs: AtomicU64::new(0),
            raidz_repairs: AtomicU64::new(0),
            scrub_checksum_errors: AtomicU64::new(0),
        }
    }

    /// Increment completed TXG commit counter by `1`.
    pub fn record_txg_sync(&self) {
        self.txg_syncs.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment aborted/rolled-back TXG counter by `1`.
    pub fn record_txg_abort(&self) {
        self.txg_aborts.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment ARC hit counter by `1`.
    pub fn record_arc_hit(&self) {
        self.arc_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment ARC miss counter by `1`.
    pub fn record_arc_miss(&self) {
        self.arc_misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Add `count` ARC slot evictions.
    pub fn record_arc_evictions(&self, count: u64) {
        if count > 0 {
            self.arc_evictions.fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Add `count` RAIDZ parity reconstructions.
    pub fn record_raidz_reconstruct(&self, count: u64) {
        if count > 0 {
            self.raidz_reconstructs.fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Add `count` RAIDZ column/label repairs.
    pub fn record_raidz_repair(&self, count: u64) {
        if count > 0 {
            self.raidz_repairs.fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Add `count` scrub/read checksum mismatch detections.
    pub fn record_scrub_checksum_errors(&self, count: u64) {
        if count > 0 {
            self.scrub_checksum_errors
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Capture a point-in-time [`ZfsTelemetrySnapshot`] across all atomic counters.
    #[must_use]
    pub fn snapshot(&self) -> ZfsTelemetrySnapshot {
        ZfsTelemetrySnapshot {
            txg_syncs: self.txg_syncs.load(Ordering::Relaxed),
            txg_aborts: self.txg_aborts.load(Ordering::Relaxed),
            arc_hits: self.arc_hits.load(Ordering::Relaxed),
            arc_misses: self.arc_misses.load(Ordering::Relaxed),
            arc_evictions: self.arc_evictions.load(Ordering::Relaxed),
            raidz_reconstructs: self.raidz_reconstructs.load(Ordering::Relaxed),
            raidz_repairs: self.raidz_repairs.load(Ordering::Relaxed),
            scrub_checksum_errors: self.scrub_checksum_errors.load(Ordering::Relaxed),
        }
    }

    /// Reset all counters to `0`.
    pub fn reset(&self) {
        self.txg_syncs.store(0, Ordering::Relaxed);
        self.txg_aborts.store(0, Ordering::Relaxed);
        self.arc_hits.store(0, Ordering::Relaxed);
        self.arc_misses.store(0, Ordering::Relaxed);
        self.arc_evictions.store(0, Ordering::Relaxed);
        self.raidz_reconstructs.store(0, Ordering::Relaxed);
        self.raidz_repairs.store(0, Ordering::Relaxed);
        self.scrub_checksum_errors.store(0, Ordering::Relaxed);
    }
}

/// Map a sample latency value (`units`) to its exact log2 bucket index (`0..ZIO_HIST_BUCKETS`).
#[must_use]
#[inline]
pub const fn zio_latency_bucket(units: u64) -> usize {
    if units <= 1 {
        0
    } else {
        let floor_log2 = (63 - units.leading_zeros()) as usize;
        if floor_log2 >= ZIO_HIST_BUCKETS {
            ZIO_HIST_BUCKETS - 1
        } else {
            floor_log2
        }
    }
}

/// Return the inclusive upper bound (`2^(bucket + 1) - 1`) represented by bucket `idx`.
#[must_use]
#[inline]
pub const fn zio_bucket_upper_bound(bucket_idx: usize) -> u64 {
    if bucket_idx + 1 >= 64 {
        u64::MAX
    } else {
        (1u64 << (bucket_idx + 1)) - 1
    }
}

/// Plain `Copy` snapshot of [`ZioLatencyHistogram`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZioLatencyHistogramSnapshot {
    /// Total samples recorded.
    pub count: u64,
    /// Saturating sum of all recorded latency samples.
    pub sum_units: u64,
    /// Minimum observed latency sample (`0` when `count == 0`).
    pub min_units: u64,
    /// Maximum observed latency sample (`0` when `count == 0`).
    pub max_units: u64,
    /// Per-bucket sample counts (`0..ZIO_HIST_BUCKETS`).
    pub buckets: [u64; ZIO_HIST_BUCKETS],
}

impl Default for ZioLatencyHistogramSnapshot {
    fn default() -> Self {
        Self {
            count: 0,
            sum_units: 0,
            min_units: 0,
            max_units: 0,
            buckets: [0; ZIO_HIST_BUCKETS],
        }
    }
}

impl ZioLatencyHistogramSnapshot {
    /// Compute the upper bound of the bucket containing the `permille` quantile (`0..=1000`).
    #[must_use]
    pub fn percentile_upper_bound(&self, permille: u16) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let clamped = u64::from(permille.min(1000));
        let target = (self.count as u128 * clamped as u128).div_ceil(1000).max(1) as u64;
        let mut seen = 0u64;
        for (idx, &cnt) in self.buckets.iter().enumerate() {
            seen = seen.saturating_add(cnt);
            if seen >= target {
                return zio_bucket_upper_bound(idx).min(self.max_units.max(1));
            }
        }
        self.max_units
    }
}

/// Lock-free fixed-bucket log2 ZIO latency histogram (`#![no_std]`, zero `unsafe`).
#[derive(Debug)]
pub struct ZioLatencyHistogram {
    count: AtomicU64,
    sum_units: AtomicU64,
    min_units: AtomicU64,
    max_units: AtomicU64,
    buckets: [AtomicU64; ZIO_HIST_BUCKETS],
}

impl Default for ZioLatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl ZioLatencyHistogram {
    /// Create an empty [`ZioLatencyHistogram`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            sum_units: AtomicU64::new(0),
            min_units: AtomicU64::new(u64::MAX),
            max_units: AtomicU64::new(0),
            buckets: core::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Record one latency observation (`units`, e.g. nanoseconds or TSC ticks).
    pub fn record(&self, units: u64) {
        let b = zio_latency_bucket(units);
        self.buckets[b].fetch_add(1, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_units.fetch_add(units, Ordering::Relaxed);

        let mut cur_min = self.min_units.load(Ordering::Relaxed);
        while units < cur_min {
            match self.min_units.compare_exchange_weak(
                cur_min,
                units,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur_min = actual,
            }
        }

        let mut cur_max = self.max_units.load(Ordering::Relaxed);
        while units > cur_max {
            match self.max_units.compare_exchange_weak(
                cur_max,
                units,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur_max = actual,
            }
        }
    }

    /// Capture a [`ZioLatencyHistogramSnapshot`] across all 32 buckets.
    #[must_use]
    pub fn snapshot(&self) -> ZioLatencyHistogramSnapshot {
        let count = self.count.load(Ordering::Relaxed);
        let min_raw = self.min_units.load(Ordering::Relaxed);
        let mut buckets = [0u64; ZIO_HIST_BUCKETS];
        for (dst, src) in buckets.iter_mut().zip(self.buckets.iter()) {
            *dst = src.load(Ordering::Relaxed);
        }
        ZioLatencyHistogramSnapshot {
            count,
            sum_units: self.sum_units.load(Ordering::Relaxed),
            min_units: if count == 0 || min_raw == u64::MAX {
                0
            } else {
                min_raw
            },
            max_units: self.max_units.load(Ordering::Relaxed),
            buckets,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_counters_and_histogram_roundtrip() {
        let counters = ZfsTelemetryCounters::new();
        counters.record_txg_sync();
        counters.record_txg_abort();
        counters.record_arc_hit();
        counters.record_arc_hit();
        counters.record_arc_miss();
        counters.record_arc_evictions(3);
        counters.record_raidz_reconstruct(2);
        counters.record_raidz_repair(1);
        counters.record_scrub_checksum_errors(4);

        let snap = counters.snapshot();
        assert_eq!(snap.txg_syncs, 1);
        assert_eq!(snap.txg_aborts, 1);
        assert_eq!(snap.arc_hits, 2);
        assert_eq!(snap.arc_misses, 1);
        assert_eq!(snap.arc_evictions, 3);
        assert_eq!(snap.raidz_reconstructs, 2);
        assert_eq!(snap.raidz_repairs, 1);
        assert_eq!(snap.scrub_checksum_errors, 4);
        assert_eq!(snap.as_pairs()[0], ("zfs_txg_syncs_total", 1));

        let hist = ZioLatencyHistogram::new();
        assert_eq!(hist.snapshot().count, 0);
        for v in [0u64, 1, 2, 10, 50, 1000, 1_000_000] {
            hist.record(v);
        }
        let hs = hist.snapshot();
        assert_eq!(hs.count, 7);
        assert_eq!(hs.min_units, 0);
        assert_eq!(hs.max_units, 1_000_000);
        assert_eq!(hs.sum_units, 1_001_063);
        assert!(hs.percentile_upper_bound(500) <= hs.percentile_upper_bound(990));
    }
}
