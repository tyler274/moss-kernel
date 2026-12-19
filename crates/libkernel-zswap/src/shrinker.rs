//! `accept_threshold_percent` hysteresis state machine and proactive
//! [`ZswapShrinker`] with contiguous backing-slot [`MergedBio`] coalescing and
//! block-trace counters.
//!
//! This module is pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` with
//! `alloc`, and has zero runtime `unwrap()` calls.

use alloc::vec;
use alloc::vec::Vec;

use crate::mglru::{ReclaimCandidate, ReclaimPolicy};
use crate::swap_slot::{BackingSlot, SwapOffset};
use crate::{PAGE_SIZE, ZswapError};

/// Default pool ceiling percentage where zswap stops accepting new stores.
pub const DEFAULT_HIGH_PERCENT: u8 = 100;

/// Default `accept_threshold_percent` where zswap resumes accepting new stores.
pub const DEFAULT_ACCEPT_THRESHOLD_PERCENT: u8 = 90;

/// Default maximum number of contiguous pages merged into one [`MergedBio`].
pub const DEFAULT_MAX_BIO_PAGES: usize = 32;

/// Default maximum number of pages evicted per proactive shrinker pass.
pub const DEFAULT_MAX_PAGES_PER_PASS: usize = 64;

/// Default scan budget per shrinker pass.
pub const DEFAULT_SHRINK_SCAN_BUDGET: usize = 128;

/// Computes exact integer pool usage percentage (`0..=100`) without overflow.
#[inline]
pub const fn usage_percent(used: u64, capacity: u64) -> u8 {
    if capacity == 0 {
        return if used > 0 { 100 } else { 0 };
    }
    if used >= capacity {
        return 100;
    }
    (((used as u128) * 100) / (capacity as u128)) as u8
}

/// Pure hysteresis transition function for `accept_threshold_percent`.
///
/// - When `currently_accepting` is `true`, transitions to `false` only when
///   `used_percent >= high_percent`.
/// - When `currently_accepting` is `false`, transitions back to `true` only
///   when `used_percent <= accept_threshold_percent`.
/// - Strictly inside `(accept_threshold_percent, high_percent)`, the state is
///   preserved so hovering near the ceiling cannot trigger oscillation storms.
#[inline]
pub const fn next_accepting_state(
    currently_accepting: bool,
    used_percent: u8,
    accept_threshold_percent: u8,
    high_percent: u8,
) -> bool {
    if currently_accepting {
        used_percent < high_percent
    } else {
        used_percent <= accept_threshold_percent
    }
}

/// Configuration for [`AcceptThresholdHysteresis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptThresholdConfig {
    /// Percentage (`1..=100`) at or above which new stores are rejected.
    pub high_percent: u8,
    /// Percentage (`1..=high_percent`) at or below which new stores resume.
    pub accept_threshold_percent: u8,
}

impl Default for AcceptThresholdConfig {
    fn default() -> Self {
        Self {
            high_percent: DEFAULT_HIGH_PERCENT,
            accept_threshold_percent: DEFAULT_ACCEPT_THRESHOLD_PERCENT,
        }
    }
}

impl AcceptThresholdConfig {
    /// Validates threshold bounds and ordering.
    pub const fn validate(&self) -> Result<(), ZswapError> {
        if self.high_percent == 0 || self.high_percent > 100 {
            return Err(ZswapError::InvalidSize);
        }
        if self.accept_threshold_percent == 0 || self.accept_threshold_percent > self.high_percent {
            return Err(ZswapError::InvalidSize);
        }
        Ok(())
    }

    /// Width of the hysteresis deadband in percentage points.
    #[inline]
    pub const fn band(&self) -> u8 {
        self.high_percent
            .saturating_sub(self.accept_threshold_percent)
    }
}

/// Observable counters for [`AcceptThresholdHysteresis`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcceptThresholdStats {
    /// Current accepting state.
    pub accepting: bool,
    /// Most recently evaluated usage percentage (`0..=100`).
    pub last_percent: u8,
    /// Count of `accepting -> rejecting` transitions.
    pub transitions_to_reject: u64,
    /// Count of `rejecting -> accepting` transitions.
    pub transitions_to_accept: u64,
    /// Total evaluations that returned `true` (accepting).
    pub accept_evaluations: u64,
    /// Total evaluations that returned `false` (rejecting).
    pub reject_evaluations: u64,
}

impl AcceptThresholdStats {
    /// Total state transitions across both directions.
    #[inline]
    pub const fn transition_count(&self) -> u64 {
        self.transitions_to_reject
            .saturating_add(self.transitions_to_accept)
    }
}

/// Hysteresis state machine preventing accept/reject oscillation storms when
/// zswap pool usage hovers near 100% capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptThresholdHysteresis {
    config: AcceptThresholdConfig,
    accepting: bool,
    last_percent: u8,
    transitions_to_reject: u64,
    transitions_to_accept: u64,
    accept_evaluations: u64,
    reject_evaluations: u64,
}

impl AcceptThresholdHysteresis {
    /// Creates a new hysteresis state machine initially in the accepting state.
    pub fn new(config: AcceptThresholdConfig) -> Result<Self, ZswapError> {
        config.validate()?;
        Ok(Self {
            config,
            accepting: true,
            last_percent: 0,
            transitions_to_reject: 0,
            transitions_to_accept: 0,
            accept_evaluations: 0,
            reject_evaluations: 0,
        })
    }

    /// Evaluates pool usage `used / capacity` and returns whether new stores
    /// should be accepted.
    pub fn update(&mut self, used: u64, capacity: u64) -> bool {
        self.update_percent(usage_percent(used, capacity))
    }

    /// Evaluates an explicit percentage (`0..=100`, clamped) and returns
    /// whether new stores should be accepted.
    pub fn update_percent(&mut self, raw_percent: u8) -> bool {
        let pct = if raw_percent > 100 { 100 } else { raw_percent };
        let prev = self.accepting;
        let next = next_accepting_state(
            prev,
            pct,
            self.config.accept_threshold_percent,
            self.config.high_percent,
        );
        self.last_percent = pct;
        self.accepting = next;
        if prev && !next {
            self.transitions_to_reject = self.transitions_to_reject.saturating_add(1);
        } else if !prev && next {
            self.transitions_to_accept = self.transitions_to_accept.saturating_add(1);
        }
        if next {
            self.accept_evaluations = self.accept_evaluations.saturating_add(1);
        } else {
            self.reject_evaluations = self.reject_evaluations.saturating_add(1);
        }
        next
    }

    /// Returns the current accepting state without recording an evaluation.
    #[inline]
    pub const fn is_accepting(&self) -> bool {
        self.accepting
    }

    /// Returns the configured high watermark percentage.
    #[inline]
    pub const fn high_percent(&self) -> u8 {
        self.config.high_percent
    }

    /// Returns the configured resume-accepting watermark percentage.
    #[inline]
    pub const fn accept_threshold_percent(&self) -> u8 {
        self.config.accept_threshold_percent
    }

    /// Returns the hysteresis deadband width in percentage points.
    #[inline]
    pub const fn hysteresis_band(&self) -> u8 {
        self.config.band()
    }

    /// Returns total `accepting <-> rejecting` transitions recorded.
    #[inline]
    pub const fn transition_count(&self) -> u64 {
        self.transitions_to_reject
            .saturating_add(self.transitions_to_accept)
    }

    /// Returns a snapshot of hysteresis counters.
    #[inline]
    pub const fn stats(&self) -> AcceptThresholdStats {
        AcceptThresholdStats {
            accepting: self.accepting,
            last_percent: self.last_percent,
            transitions_to_reject: self.transitions_to_reject,
            transitions_to_accept: self.transitions_to_accept,
            accept_evaluations: self.accept_evaluations,
            reject_evaluations: self.reject_evaluations,
        }
    }

    /// Verifies configuration and counter consistency.
    pub const fn check_invariants(&self) -> bool {
        if self.config.validate().is_err() {
            return false;
        }
        if self.last_percent > 100 {
            return false;
        }
        if self.accepting {
            self.transitions_to_accept == self.transitions_to_reject
        } else {
            self.transitions_to_reject == self.transitions_to_accept.saturating_add(1)
        }
    }
}

/// Returns `true` when `next_slot` can be appended to a coalesced BIO starting
/// at `start_slot` with `current_pages` pages without exceeding `max_bio_pages`.
#[inline]
pub const fn can_merge_bio_slot(
    start_slot: BackingSlot,
    current_pages: usize,
    next_slot: BackingSlot,
    max_bio_pages: usize,
) -> bool {
    if current_pages == 0 || current_pages >= max_bio_pages {
        return false;
    }
    match start_slot.checked_add(current_pages as u64) {
        Some(expected) => expected == next_slot,
        None => false,
    }
}

/// Coalesced backing-swap writeback BIO descriptor covering a contiguous run
/// of physical swap slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedBio {
    /// First physical backing slot covered by this BIO.
    pub start_backing_slot: BackingSlot,
    /// Number of contiguous `PAGE_SIZE` pages in this BIO (`1..=max_bio_pages`).
    pub page_count: usize,
    /// Uncompressed backing byte length (`page_count * PAGE_SIZE`).
    pub byte_len: u64,
    /// Total compressed slab bytes released once this BIO completes.
    pub compressed_bytes: u64,
    /// Logical swap offsets covered by this BIO, ordered by ascending backing slot.
    pub logical_offsets: Vec<SwapOffset>,
}

/// Sorts `items` by `(backing_slot, offset)` and coalesces contiguous physical
/// swap slots into [`MergedBio`] descriptors capped at `max_bio_pages`.
pub fn coalesce_writeback_bios(
    mut items: Vec<ReclaimCandidate>,
    max_bio_pages: usize,
) -> Result<Vec<MergedBio>, ZswapError> {
    if max_bio_pages == 0 {
        return Err(ZswapError::InvalidSize);
    }
    if items.is_empty() {
        return Ok(Vec::new());
    }

    items.sort_unstable_by_key(|c| (c.backing_slot, c.offset));

    let page_bytes = PAGE_SIZE as u64;
    let mut bios: Vec<MergedBio> = Vec::new();

    for item in items {
        let merge = if let Some(last) = bios.last() {
            can_merge_bio_slot(
                last.start_backing_slot,
                last.page_count,
                item.backing_slot,
                max_bio_pages,
            )
        } else {
            false
        };

        if merge {
            if let Some(last) = bios.last_mut() {
                last.page_count = last.page_count.saturating_add(1);
                last.byte_len = last.byte_len.saturating_add(page_bytes);
                last.compressed_bytes = last
                    .compressed_bytes
                    .saturating_add(item.compressed_bytes as u64);
                last.logical_offsets.push(item.offset);
            }
        } else {
            bios.push(MergedBio {
                start_backing_slot: item.backing_slot,
                page_count: 1,
                byte_len: page_bytes,
                compressed_bytes: item.compressed_bytes as u64,
                logical_offsets: vec![item.offset],
            });
        }
    }

    Ok(bios)
}

/// Configuration for [`ZswapShrinker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShrinkerConfig {
    /// Maximum number of compressed entries evicted in a single pass.
    pub max_pages_per_pass: usize,
    /// Maximum number of entries scanned per pass by the underlying policy.
    pub scan_budget_per_pass: usize,
    /// Maximum number of contiguous pages coalesced into one [`MergedBio`].
    pub max_bio_pages: usize,
    /// Pool byte capacity used to drive [`AcceptThresholdHysteresis`].
    pub pool_capacity_bytes: u64,
    /// Hysteresis high/resume threshold configuration.
    pub accept_threshold: AcceptThresholdConfig,
}

impl Default for ShrinkerConfig {
    fn default() -> Self {
        Self {
            max_pages_per_pass: DEFAULT_MAX_PAGES_PER_PASS,
            scan_budget_per_pass: DEFAULT_SHRINK_SCAN_BUDGET,
            max_bio_pages: DEFAULT_MAX_BIO_PAGES,
            pool_capacity_bytes: 0,
            accept_threshold: AcceptThresholdConfig::default(),
        }
    }
}

impl ShrinkerConfig {
    /// Validates all shrinker bounds and hysteresis thresholds.
    pub const fn validate(&self) -> Result<(), ZswapError> {
        if self.max_pages_per_pass == 0 || self.scan_budget_per_pass == 0 || self.max_bio_pages == 0
        {
            return Err(ZswapError::InvalidSize);
        }
        self.accept_threshold.validate()
    }
}

/// Cumulative block-trace and pass counters recorded by [`ZswapShrinker`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShrinkerStats {
    /// Total [`MergedBio`] descriptors emitted.
    pub bios_issued: u64,
    /// Total individual page writebacks eliminated by contiguous merging.
    pub bios_merged: u64,
    /// Total swap pages written back across all passes.
    pub pages_written: u64,
    /// Total uncompressed backing bytes written back (`pages_written * PAGE_SIZE`).
    pub bytes_written: u64,
    /// Total compressed slab bytes reclaimed by writeback.
    pub compressed_bytes_reclaimed: u64,
    /// Total shrinker passes executed.
    pub passes: u64,
    /// Maximum number of pages evicted in any single pass.
    pub max_pass_items: usize,
    /// Number of pages evicted in the most recent pass.
    pub last_pass_items: usize,
    /// Number of passes executed with `emergency = true`.
    pub emergency_passes: u64,
    /// Snapshot of the embedded [`AcceptThresholdHysteresis`] counters.
    pub accept_stats: AcceptThresholdStats,
}

/// Result of a single proactive [`ZswapShrinker`] pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShrinkPassReport {
    /// Coalesced writeback BIO descriptors ready for backing-swap submission.
    pub bios: Vec<MergedBio>,
    /// Logical swap offsets selected for writeback and eviction.
    pub evicted_offsets: Vec<SwapOffset>,
    /// Number of pages evicted in this pass.
    pub pages_written: usize,
    /// Number of [`MergedBio`] descriptors emitted in this pass.
    pub bios_issued: usize,
    /// Number of page merges achieved in this pass (`pages_written - bios_issued`).
    pub bios_merged: usize,
    /// Total compressed slab bytes released by this pass.
    pub compressed_bytes_reclaimed: u64,
    /// Pool accepting state after applying reclaimed bytes.
    pub pool_accepting: bool,
    /// Number of entries promoted during the pass's aging walk.
    pub aged_entries: usize,
}

/// Proactive zswap background shrinker pairing [`AcceptThresholdHysteresis`]
/// with any [`ReclaimPolicy`] and coalescing evicted entries into
/// [`MergedBio`] writeback descriptors.
pub struct ZswapShrinker {
    config: ShrinkerConfig,
    hysteresis: AcceptThresholdHysteresis,
    current_compressed_bytes: u64,
    stats: ShrinkerStats,
}

impl ZswapShrinker {
    /// Creates a new [`ZswapShrinker`] after validating `config`.
    pub fn new(config: ShrinkerConfig) -> Result<Self, ZswapError> {
        config.validate()?;
        let hysteresis = AcceptThresholdHysteresis::new(config.accept_threshold)?;
        Ok(Self {
            config,
            hysteresis,
            current_compressed_bytes: 0,
            stats: ShrinkerStats {
                accept_stats: hysteresis.stats(),
                ..ShrinkerStats::default()
            },
        })
    }

    /// Returns the shrinker configuration.
    #[inline]
    pub const fn config(&self) -> ShrinkerConfig {
        self.config
    }

    /// Returns current tracked compressed pool bytes.
    #[inline]
    pub const fn current_compressed_bytes(&self) -> u64 {
        self.current_compressed_bytes
    }

    /// Sets the tracked compressed pool byte usage and updates hysteresis.
    pub fn set_pool_bytes(&mut self, bytes: u64) -> bool {
        self.current_compressed_bytes = bytes;
        self.can_accept()
    }

    /// Adds stored compressed bytes and updates hysteresis.
    pub fn record_store_bytes(&mut self, bytes: u64) -> bool {
        self.current_compressed_bytes = self.current_compressed_bytes.saturating_add(bytes);
        self.can_accept()
    }

    /// Subtracts freed compressed bytes and updates hysteresis.
    pub fn record_free_bytes(&mut self, bytes: u64) -> bool {
        self.current_compressed_bytes = self.current_compressed_bytes.saturating_sub(bytes);
        self.can_accept()
    }

    /// Re-evaluates hysteresis against current pool usage and returns whether
    /// new stores should be accepted.
    pub fn can_accept(&mut self) -> bool {
        let accepting = self.hysteresis.update(
            self.current_compressed_bytes,
            self.config.pool_capacity_bytes,
        );
        self.stats.accept_stats = self.hysteresis.stats();
        accepting
    }

    /// Returns the cached accepting state without adding an evaluation.
    #[inline]
    pub const fn is_accepting(&self) -> bool {
        self.hysteresis.is_accepting()
    }

    /// Returns a read-only reference to the embedded hysteresis state machine.
    #[inline]
    pub const fn hysteresis(&self) -> &AcceptThresholdHysteresis {
        &self.hysteresis
    }

    /// Runs a proactive shrinker pass only when pool usage is above
    /// `accept_threshold_percent`, hysteresis is currently rejecting, or
    /// `emergency` is `true`.
    pub fn run_if_pressured<P: ReclaimPolicy>(
        &mut self,
        policy: &mut P,
        now_ms: u64,
        emergency: bool,
    ) -> Result<ShrinkPassReport, ZswapError> {
        let accepting = self.can_accept();
        let pct = usage_percent(
            self.current_compressed_bytes,
            self.config.pool_capacity_bytes,
        );
        if !emergency && accepting && pct <= self.config.accept_threshold.accept_threshold_percent {
            return Ok(ShrinkPassReport {
                bios: Vec::new(),
                evicted_offsets: Vec::new(),
                pages_written: 0,
                bios_issued: 0,
                bios_merged: 0,
                compressed_bytes_reclaimed: 0,
                pool_accepting: accepting,
                aged_entries: 0,
            });
        }
        self.run_pass(policy, now_ms, emergency)
    }

    /// Executes one strictly bounded proactive shrinker pass against `policy`.
    pub fn run_pass<P: ReclaimPolicy>(
        &mut self,
        policy: &mut P,
        now_ms: u64,
        emergency: bool,
    ) -> Result<ShrinkPassReport, ZswapError> {
        let _ = self.can_accept();
        let aged_entries = policy.age_generations(now_ms);
        let mut evicted = policy.evict_coldest(
            self.config.max_pages_per_pass,
            self.config.scan_budget_per_pass,
            now_ms,
            emergency,
        );
        // Defensive enforcement of the per-pass cap regardless of policy impl.
        evicted.truncate(self.config.max_pages_per_pass);

        let pages_written = evicted.len();
        let evicted_offsets: Vec<SwapOffset> = evicted.iter().map(|c| c.offset).collect();
        let compressed_bytes_reclaimed = evicted
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.compressed_bytes as u64));

        let bios = coalesce_writeback_bios(evicted, self.config.max_bio_pages)?;
        let bios_issued = bios.len();
        let bios_merged = pages_written.saturating_sub(bios_issued);

        self.current_compressed_bytes = self
            .current_compressed_bytes
            .saturating_sub(compressed_bytes_reclaimed);
        let pool_accepting = self.can_accept();

        self.stats.passes = self.stats.passes.saturating_add(1);
        if emergency {
            self.stats.emergency_passes = self.stats.emergency_passes.saturating_add(1);
        }
        self.stats.bios_issued = self.stats.bios_issued.saturating_add(bios_issued as u64);
        self.stats.bios_merged = self.stats.bios_merged.saturating_add(bios_merged as u64);
        self.stats.pages_written = self
            .stats
            .pages_written
            .saturating_add(pages_written as u64);
        self.stats.bytes_written = self
            .stats
            .bytes_written
            .saturating_add((pages_written as u64).saturating_mul(PAGE_SIZE as u64));
        self.stats.compressed_bytes_reclaimed = self
            .stats
            .compressed_bytes_reclaimed
            .saturating_add(compressed_bytes_reclaimed);
        self.stats.last_pass_items = pages_written;
        if pages_written > self.stats.max_pass_items {
            self.stats.max_pass_items = pages_written;
        }
        self.stats.accept_stats = self.hysteresis.stats();

        Ok(ShrinkPassReport {
            bios,
            evicted_offsets,
            pages_written,
            bios_issued,
            bios_merged,
            compressed_bytes_reclaimed,
            pool_accepting,
            aged_entries,
        })
    }

    /// Returns a snapshot of shrinker and hysteresis counters.
    #[inline]
    pub const fn stats(&self) -> ShrinkerStats {
        self.stats
    }

    /// Verifies shrinker bound, conservation, and hysteresis invariants.
    pub const fn check_invariants(&self) -> bool {
        if self.config.validate().is_err() {
            return false;
        }
        if !self.hysteresis.check_invariants() {
            return false;
        }
        if self.stats.max_pass_items > self.config.max_pages_per_pass {
            return false;
        }
        if self.stats.last_pass_items > self.stats.max_pass_items {
            return false;
        }
        if self
            .stats
            .bios_issued
            .saturating_add(self.stats.bios_merged)
            != self.stats.pages_written
        {
            return false;
        }
        if self.stats.emergency_passes > self.stats.passes {
            return false;
        }
        true
    }
}
