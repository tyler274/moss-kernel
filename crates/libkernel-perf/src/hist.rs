//! `O(1)` atomic log2-bucket latency histogram with `p50`/`p95`/`p99`/`p99.9`/`max` queries.

#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};

/// Number of log2 buckets covering every `u64` nanosecond sample (`0..=64`).
///
/// - Bucket `0`: `0`
/// - Bucket `b` (`1..=64`): `[2^(b-1), 2^b - 1]` (with bucket `64` capped at `u64::MAX`).
pub const NUM_BUCKETS: usize = 65;

/// Maps a nanosecond latency sample `ns` to its log2 bucket index (`0..=64`) in `O(1)`.
#[inline]
pub const fn bucket_for_ns(ns: u64) -> usize {
    if ns == 0 {
        0
    } else {
        (64 - ns.leading_zeros()) as usize
    }
}

/// Returns the inclusive `(low, high)` nanosecond range covered by `bucket` (`0..=64`).
#[inline]
pub const fn bucket_bounds(bucket: usize) -> (u64, u64) {
    if bucket == 0 {
        (0, 0)
    } else if bucket >= 64 {
        (1u64 << 63, u64::MAX)
    } else {
        let low = 1u64 << (bucket - 1);
        let high = low | (low - 1);
        (low, high)
    }
}

/// Lock-free atomic log2-bucket latency histogram (`NUM_BUCKETS = 65`).
pub struct LatencyHist {
    core: AtomicHistCore<NUM_BUCKETS>,
}

/// Generic lock-free atomic histogram backing [`LatencyHist`] (`N = NUM_BUCKETS`).
pub(crate) struct AtomicHistCore<const N: usize> {
    buckets: [AtomicU64; N],
    count: AtomicU64,
    sum_ns: AtomicU64,
    min_ns: AtomicU64,
    max_ns: AtomicU64,
}

impl<const N: usize> AtomicHistCore<N> {
    #[cfg(not(loom))]
    pub(crate) const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; N],
            count: AtomicU64::new(0),
            sum_ns: AtomicU64::new(0),
            min_ns: AtomicU64::new(u64::MAX),
            max_ns: AtomicU64::new(0),
        }
    }

    #[cfg(loom)]
    pub(crate) fn new() -> Self {
        Self {
            buckets: core::array::from_fn(|_| AtomicU64::new(0)),
            count: AtomicU64::new(0),
            sum_ns: AtomicU64::new(0),
            min_ns: AtomicU64::new(u64::MAX),
            max_ns: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn record_in_bucket(&self, bucket: usize, ns: u64) {
        // Single RMW `fetch_min`/`fetch_max` instead of `compare_exchange_weak` loops, so
        // Kani/CBMC need no unwinding through spurious CAS failures.
        self.min_ns.fetch_min(ns, Ordering::AcqRel);
        self.max_ns.fetch_max(ns, Ordering::AcqRel);
        self.buckets[bucket].fetch_add(1, Ordering::Release);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_ns.fetch_add(ns, Ordering::Relaxed);
    }

    pub(crate) fn snapshot_raw(&self) -> ([u64; N], u64, u64, u64, Option<u64>, u64) {
        let mut buckets = [0u64; N];
        let mut bucket_total = 0u64;
        let mut idx = 0usize;
        while idx < N {
            let v = self.buckets[idx].load(Ordering::Acquire);
            buckets[idx] = v;
            bucket_total = bucket_total.saturating_add(v);
            idx += 1;
        }
        let recorded_count = self.count.load(Ordering::Acquire);
        let sum_ns = self.sum_ns.load(Ordering::Acquire);
        let min_ns = self.min_ns.load(Ordering::Acquire);
        let max_ns = self.max_ns.load(Ordering::Acquire);
        let min_opt = if bucket_total > 0 && min_ns <= max_ns {
            Some(min_ns)
        } else {
            None
        };
        (
            buckets,
            bucket_total,
            recorded_count,
            sum_ns,
            min_opt,
            max_ns,
        )
    }
}

impl Default for LatencyHist {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHist {
    /// Creates an empty `LatencyHist`.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            core: AtomicHistCore::new(),
        }
    }

    /// Creates an empty `LatencyHist`.
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            core: AtomicHistCore::new(),
        }
    }

    /// Records one latency sample in nanoseconds in `O(1)`.
    ///
    /// Updates `min_ns` and `max_ns` before publishing the bucket increment with `Release`
    /// ordering so any concurrent `snapshot()` observing a non-empty bucket count via
    /// `Acquire` is guaranteed to observe `min_ns <= max_ns`.
    pub fn record(&self, ns: u64) {
        self.core.record_in_bucket(bucket_for_ns(ns), ns);
    }

    /// Captures a snapshot of the histogram counters for percentile reporting.
    pub fn snapshot(&self) -> LatencyHistSnapshot {
        let (buckets, bucket_total, recorded_count, sum_ns, min_ns, max_ns) =
            self.core.snapshot_raw();
        LatencyHistSnapshot {
            buckets,
            bucket_total,
            recorded_count,
            sum_ns,
            min_ns,
            max_ns,
        }
    }
}

/// Consistent point-in-time snapshot of [`LatencyHist`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatencyHistSnapshot {
    buckets: [u64; NUM_BUCKETS],
    bucket_total: u64,
    recorded_count: u64,
    sum_ns: u64,
    min_ns: Option<u64>,
    max_ns: u64,
}

impl LatencyHistSnapshot {
    /// Total samples counted across all buckets.
    pub const fn count(&self) -> u64 {
        self.bucket_total
    }

    /// Raw atomic sample counter.
    pub const fn recorded_count(&self) -> u64 {
        self.recorded_count
    }

    /// Sum of recorded nanoseconds (wrapping on `u64` overflow).
    pub const fn sum_ns(&self) -> u64 {
        self.sum_ns
    }

    /// Minimum recorded sample in nanoseconds (`None` when empty).
    pub const fn min(&self) -> Option<u64> {
        self.min_ns
    }

    /// Maximum recorded sample in nanoseconds (`0` when empty).
    pub const fn max(&self) -> u64 {
        if self.bucket_total == 0 {
            0
        } else {
            self.max_ns
        }
    }

    /// Per-bucket sample counts.
    pub const fn buckets(&self) -> &[u64; NUM_BUCKETS] {
        &self.buckets
    }

    /// Computes a percentile expressed in parts-per-million (`0..=1_000_000`),
    /// returning an upper-bound nanosecond estimate clamped to `[min, max]`.
    pub fn percentile_ppm(&self, ppm: u32) -> u64 {
        if self.bucket_total == 0 {
            return 0;
        }
        let rank = rank_for_ppm(self.bucket_total, ppm);
        let chosen_bucket = find_percentile_bucket(&self.buckets, rank);

        let (_, high) = bucket_bounds(chosen_bucket);
        let mut est = high.min(self.max_ns);
        if let Some(min_v) = self.min_ns {
            est = est.max(min_v);
        }
        est
    }

    /// Median (`p50`) latency estimate in nanoseconds.
    pub fn p50(&self) -> u64 {
        self.percentile_ppm(500_000)
    }

    /// 95th percentile (`p95`) latency estimate in nanoseconds.
    pub fn p95(&self) -> u64 {
        self.percentile_ppm(950_000)
    }

    /// 99th percentile (`p99`) latency estimate in nanoseconds.
    pub fn p99(&self) -> u64 {
        self.percentile_ppm(990_000)
    }

    /// 99.9th percentile (`p99.9`) latency estimate in nanoseconds.
    pub fn p99_9(&self) -> u64 {
        self.percentile_ppm(999_000)
    }
}

/// Computes the 1-based sample rank `ceil(bucket_total * min(ppm, 1e6) / 1e6).max(1)`.
#[inline]
pub(crate) const fn rank_for_ppm(bucket_total: u64, ppm: u32) -> u64 {
    let ppm_clamped = if ppm > 1_000_000 { 1_000_000 } else { ppm } as u64;
    let raw = if bucket_total <= (1u64 << 42) {
        (bucket_total * ppm_clamped).div_ceil(1_000_000)
    } else {
        let q = bucket_total / 1_000_000;
        let r = bucket_total % 1_000_000;
        q * ppm_clamped + (r * ppm_clamped).div_ceil(1_000_000)
    };
    if raw == 0 { 1 } else { raw }
}

/// Returns the first bucket index whose cumulative count reaches `rank`.
pub(crate) fn find_percentile_bucket(buckets: &[u64], rank: u64) -> usize {
    if buckets.is_empty() {
        return 0;
    }
    let mut cumulative = 0u64;
    let mut chosen_bucket = buckets.len() - 1;
    let mut idx = 0usize;
    while idx < buckets.len() {
        cumulative = cumulative.saturating_add(buckets[idx]);
        if cumulative >= rank {
            chosen_bucket = idx;
            break;
        }
        idx += 1;
    }
    chosen_bucket
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_mapping_covers_zero_powers_and_max() {
        assert_eq!(bucket_for_ns(0), 0);
        assert_eq!(bucket_bounds(0), (0, 0));
        assert_eq!(bucket_for_ns(1), 1);
        assert_eq!(bucket_bounds(1), (1, 1));
        assert_eq!(bucket_for_ns(2), 2);
        assert_eq!(bucket_for_ns(3), 2);
        assert_eq!(bucket_bounds(2), (2, 3));
        assert_eq!(bucket_for_ns(1023), 10);
        assert_eq!(bucket_for_ns(1024), 11);
        assert_eq!(bucket_for_ns(u64::MAX), 64);
        assert_eq!(bucket_bounds(64), (1u64 << 63, u64::MAX));
    }

    #[test]
    fn histogram_percentiles_are_monotone_and_bounded() {
        let hist = LatencyHist::new();
        let empty = hist.snapshot();
        assert_eq!(empty.count(), 0);
        assert_eq!(empty.min(), None);
        assert_eq!(empty.max(), 0);
        assert_eq!(empty.p99(), 0);

        for v in 1..=1000u64 {
            hist.record(v);
        }
        let snap = hist.snapshot();
        assert_eq!(snap.count(), 1000);
        assert_eq!(snap.min(), Some(1));
        assert_eq!(snap.max(), 1000);
        assert!(snap.min().unwrap() <= snap.p50());
        assert!(snap.p50() <= snap.p95());
        assert!(snap.p95() <= snap.p99());
        assert!(snap.p99() <= snap.p99_9());
        assert!(snap.p99_9() <= snap.max());
        assert!(snap.p50() >= 500 && snap.p50() <= 511);
        assert!(snap.p99() >= 990 && snap.p99() <= 1000);
    }
}
