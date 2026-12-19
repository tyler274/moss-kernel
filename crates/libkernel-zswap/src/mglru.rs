//! Multi-Gen LRU (MGLRU) generational reclaim policy and Classic 2-list LRU
//! fallback behind a common [`ReclaimPolicy`] trait.
//!
//! This module is pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` with
//! `alloc`, and enforces:
//! - Valid generational ring sizing (`MIN_NR_GENS..=MAX_NR_GENS`, default 4).
//! - Hardware accessed-bit style aging walks (`record_access`,
//!   `age_generations`) that promote referenced pages to the youngest
//!   generation and leave single-shot streaming pages behind to age out.
//! - `min_ttl_ms` thrash protection refusing eviction of young generations
//!   unless `emergency` is set.
//! - Strictly bounded per-pass scan budgets.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::ZswapError;
use crate::swap_slot::{BackingSlot, SwapOffset};

/// Minimum number of generations allowed in [`MglruReclaimer`].
pub const MIN_NR_GENS: usize = 2;

/// Maximum number of generations allowed in [`MglruReclaimer`].
pub const MAX_NR_GENS: usize = 4;

/// Default generation count matching Linux MGLRU.
pub const DEFAULT_NR_GENS: usize = MAX_NR_GENS;

/// Default thrash-protection TTL in milliseconds.
pub const DEFAULT_MIN_TTL_MS: u64 = 1000;

/// Default per-pass scan budget across aging and eviction walks.
pub const DEFAULT_SCAN_BUDGET: usize = 64;

/// Default active-list target share (50%) for [`ClassicLruReclaimer`].
pub const DEFAULT_ACTIVE_RATIO_PERMILLE: u16 = 500;

/// Maximum reference tier tracked per entry (log-style saturation).
pub const MAX_REF_TIER: u8 = 3;

/// Runtime-selectable reclaim policy mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReclaimMode {
    /// Multi-generation LRU with accessed-bit aging and `min_ttl_ms` guard.
    #[default]
    Mglru,
    /// Classic active/inactive 2-list LRU fallback for comparison and tuning.
    ClassicLru,
}

/// Configuration shared by [`MglruReclaimer`] and [`ClassicLruReclaimer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReclaimConfig {
    /// Number of generational ring slots (`MIN_NR_GENS..=MAX_NR_GENS`).
    pub nr_gens: usize,
    /// Minimum age in milliseconds before a generation may be evicted
    /// (bypassed when `emergency` is `true`).
    pub min_ttl_ms: u64,
    /// Maximum number of entries examined during a single aging or eviction pass.
    pub scan_budget: usize,
    /// Target share of live entries kept in the active list by
    /// [`ClassicLruReclaimer`], in permille (`0..=1000`).
    pub active_ratio_permille: u16,
}

impl Default for ReclaimConfig {
    fn default() -> Self {
        Self {
            nr_gens: DEFAULT_NR_GENS,
            min_ttl_ms: DEFAULT_MIN_TTL_MS,
            scan_budget: DEFAULT_SCAN_BUDGET,
            active_ratio_permille: DEFAULT_ACTIVE_RATIO_PERMILLE,
        }
    }
}

impl ReclaimConfig {
    /// Validates generation count, scan budget, and active ratio bounds.
    pub const fn validate(&self) -> Result<(), ZswapError> {
        if !is_gen_count_valid(self.nr_gens) {
            return Err(ZswapError::InvalidSize);
        }
        if self.scan_budget == 0 {
            return Err(ZswapError::InvalidSize);
        }
        if self.active_ratio_permille > 1000 {
            return Err(ZswapError::InvalidSize);
        }
        Ok(())
    }
}

/// Metadata describing an entry inserted into or evicted from a reclaim policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReclaimCandidate {
    /// Logical swap offset.
    pub offset: SwapOffset,
    /// Physical backing swap slot used for writeback coalescing.
    pub backing_slot: BackingSlot,
    /// Compressed slab payload size in bytes.
    pub compressed_bytes: usize,
    /// Generation sequence number assigned at eviction (or `0` for classic LRU).
    pub generation: u64,
    /// Reference tier observed at eviction (`0..=MAX_REF_TIER`).
    pub ref_tier: u8,
}

/// Observable counters maintained by every [`ReclaimPolicy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReclaimPolicyStats {
    /// Currently tracked live entries.
    pub live_entries: usize,
    /// Total entries inserted.
    pub inserts: u64,
    /// Total entries removed explicitly (e.g. swap-in free).
    pub removals: u64,
    /// Total `record_access` hits.
    pub accesses: u64,
    /// Total promotions across generations (or inactive -> active).
    pub promotions: u64,
    /// Total aging passes executed.
    pub aging_passes: u64,
    /// Total entries inspected during aging and eviction walks.
    pub scanned: u64,
    /// Total entries evicted by `evict_coldest`.
    pub evicted: u64,
    /// Number of times non-emergency eviction stopped due to `min_ttl_ms`.
    pub ttl_refusals: u64,
    /// Oldest active generation sequence (`0` for classic LRU).
    pub min_seq: u64,
    /// Youngest active generation sequence (`0` for classic LRU).
    pub max_seq: u64,
}

/// Common interface implemented by [`MglruReclaimer`], [`ClassicLruReclaimer`],
/// and [`AnyReclaimer`].
pub trait ReclaimPolicy {
    /// Returns the active [`ReclaimMode`].
    fn mode(&self) -> ReclaimMode;

    /// Returns the number of live tracked entries.
    fn len(&self) -> usize;

    /// Returns `true` when no entries are tracked.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` when `offset` is currently tracked.
    fn contains(&self, offset: SwapOffset) -> bool;

    /// Tracks a newly stored swap entry. Rejects duplicate live offsets.
    fn insert(
        &mut self,
        offset: SwapOffset,
        backing_slot: BackingSlot,
        compressed_bytes: usize,
        now_ms: u64,
    ) -> Result<(), ZswapError>;

    /// Removes a live entry by logical offset (e.g. on swap-in or invalidation).
    fn remove(&mut self, offset: SwapOffset) -> Option<ReclaimCandidate>;

    /// Records a hardware accessed-bit hit for `offset`. Returns `true` if live.
    fn record_access(&mut self, offset: SwapOffset, now_ms: u64) -> bool;

    /// Runs one bounded aging walk, returning the number of entries promoted.
    fn age_generations(&mut self, now_ms: u64) -> usize;

    /// Evicts up to `max_count` coldest entries while scanning at most
    /// `scan_budget` entries. Non-emergency calls respect `min_ttl_ms`.
    fn evict_coldest(
        &mut self,
        max_count: usize,
        scan_budget: usize,
        now_ms: u64,
        emergency: bool,
    ) -> Vec<ReclaimCandidate>;

    /// Returns a snapshot of policy counters.
    fn stats(&self) -> ReclaimPolicyStats;

    /// Checks structural and accounting invariants.
    fn check_invariants(&self) -> bool;
}

/// Returns `true` iff `nr_gens` is within `MIN_NR_GENS..=MAX_NR_GENS`.
#[inline]
pub const fn is_gen_count_valid(nr_gens: usize) -> bool {
    nr_gens >= MIN_NR_GENS && nr_gens <= MAX_NR_GENS
}

/// Maps a monotonic generation sequence number into its ring bucket index.
#[inline]
pub const fn gen_ring_index(gen_seq: u64, nr_gens: usize) -> usize {
    if nr_gens == 0 {
        return 0;
    }
    (gen_seq % (nr_gens as u64)) as usize
}

/// Returns `true` when `max_seq` can advance without colliding with `min_seq`
/// in a ring of `nr_gens` buckets.
#[inline]
pub const fn can_advance_max_seq(max_seq: u64, min_seq: u64, nr_gens: usize) -> bool {
    if !is_gen_count_valid(nr_gens) || max_seq < min_seq {
        return false;
    }
    max_seq - min_seq < (nr_gens as u64 - 1)
}

/// Returns the clamped scan limit for a single pass.
#[inline]
pub const fn bounded_scan_limit(budget: usize, live_entries: usize) -> usize {
    if budget < live_entries {
        budget
    } else {
        live_entries
    }
}

/// Computes the saturated reference tier (`0..=MAX_REF_TIER`) from a hit count.
#[inline]
pub const fn ref_tier_from_hits(hits: u32) -> u8 {
    match hits {
        0 => 0,
        1 => 1,
        2..=3 => 2,
        _ => MAX_REF_TIER,
    }
}

/// Returns `true` when a generation born at `gen_birth_ms` is protected from
/// eviction by `min_ttl_ms` at timestamp `now_ms`.
#[inline]
pub const fn is_ttl_protected(
    gen_birth_ms: u64,
    now_ms: u64,
    min_ttl_ms: u64,
    emergency: bool,
) -> bool {
    if emergency || min_ttl_ms == 0 {
        return false;
    }
    now_ms.saturating_sub(gen_birth_ms) < min_ttl_ms
}

/// Internal per-entry record tracked by [`MglruReclaimer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MglruEntry {
    offset: SwapOffset,
    backing_slot: BackingSlot,
    compressed_bytes: usize,
    gen_seq: u64,
    accessed: bool,
    refs: u32,
    last_access_ms: u64,
}

impl MglruEntry {
    const fn to_candidate(self) -> ReclaimCandidate {
        ReclaimCandidate {
            offset: self.offset,
            backing_slot: self.backing_slot,
            compressed_bytes: self.compressed_bytes,
            generation: self.gen_seq,
            ref_tier: ref_tier_from_hits(self.refs),
        }
    }
}

/// Pure-safe generational LRU reclaimer modeling Linux MGLRU with:
/// - `MIN_NR_GENS..=MAX_NR_GENS` generation ring buckets,
/// - accessed-bit aging walks with bounded scan budget,
/// - second-chance promotion at the oldest generation during eviction,
/// - `min_ttl_ms` thrash protection against evicting young generations.
pub struct MglruReclaimer {
    config: ReclaimConfig,
    entries: BTreeMap<SwapOffset, MglruEntry>,
    /// Per-ring-slot FIFO queues of logical offsets for each live generation.
    rings: [VecDeque<SwapOffset>; MAX_NR_GENS],
    /// Birth timestamp (ms) of the generation currently occupying each ring slot.
    gen_birth_ms: [u64; MAX_NR_GENS],
    min_seq: u64,
    max_seq: u64,
    stats: ReclaimPolicyStats,
}

impl MglruReclaimer {
    /// Creates a new [`MglruReclaimer`] after validating `config`.
    pub fn new(config: ReclaimConfig) -> Result<Self, ZswapError> {
        config.validate()?;
        Ok(Self {
            config,
            entries: BTreeMap::new(),
            rings: core::array::from_fn(|_| VecDeque::new()),
            gen_birth_ms: [0; MAX_NR_GENS],
            min_seq: 0,
            max_seq: 0,
            stats: ReclaimPolicyStats::default(),
        })
    }

    /// Returns the reclaimer configuration.
    #[inline]
    pub const fn config(&self) -> ReclaimConfig {
        self.config
    }

    /// Returns the oldest live generation sequence.
    #[inline]
    pub const fn min_seq(&self) -> u64 {
        self.min_seq
    }

    /// Returns the youngest active generation sequence.
    #[inline]
    pub const fn max_seq(&self) -> u64 {
        self.max_seq
    }

    /// Returns the number of entries currently seated in `gen_seq`, or `0` if
    /// `gen_seq` lies outside `min_seq..=max_seq`.
    pub fn generation_len(&self, gen_seq: u64) -> usize {
        if gen_seq < self.min_seq || gen_seq > self.max_seq {
            return 0;
        }
        let idx = gen_ring_index(gen_seq, self.config.nr_gens);
        self.rings[idx].len()
    }

    /// Returns the generation sequence currently holding `offset`, if tracked.
    pub fn generation_of(&self, offset: SwapOffset) -> Option<u64> {
        self.entries.get(&offset).map(|e| e.gen_seq)
    }

    /// Advances `min_seq` over any empty oldest generations while preserving
    /// `min_seq <= max_seq`.
    fn prune_empty_oldest_gens(&mut self) {
        while self.min_seq < self.max_seq {
            let idx = gen_ring_index(self.min_seq, self.config.nr_gens);
            if self.rings[idx].is_empty() {
                self.min_seq += 1;
            } else {
                break;
            }
        }
    }

    /// Moves an entry from its current ring bucket into `target_seq` (assumed
    /// valid and strictly within `min_seq..=max_seq`).
    fn relocate_to_gen(&mut self, offset: SwapOffset, target_seq: u64) {
        let Some(entry) = self.entries.get(&offset) else {
            return;
        };
        let old_seq = entry.gen_seq;
        if old_seq == target_seq {
            return;
        }
        let old_idx = gen_ring_index(old_seq, self.config.nr_gens);
        let new_idx = gen_ring_index(target_seq, self.config.nr_gens);
        if let Some(pos) = self.rings[old_idx].iter().position(|&off| off == offset) {
            self.rings[old_idx].remove(pos);
        }
        self.rings[new_idx].push_back(offset);
        if let Some(entry_mut) = self.entries.get_mut(&offset) {
            entry_mut.gen_seq = target_seq;
        }
        self.stats.promotions += 1;
    }

    /// Attempts to rotate `max_seq` forward by one generation when the ring
    /// has a free slot.
    fn try_advance_max_seq(&mut self, now_ms: u64) -> bool {
        self.prune_empty_oldest_gens();
        if !can_advance_max_seq(self.max_seq, self.min_seq, self.config.nr_gens) {
            return false;
        }
        let Some(next_max) = self.max_seq.checked_add(1) else {
            return false;
        };
        self.max_seq = next_max;
        let new_idx = gen_ring_index(next_max, self.config.nr_gens);
        self.gen_birth_ms[new_idx] = now_ms;
        true
    }
}

impl ReclaimPolicy for MglruReclaimer {
    fn mode(&self) -> ReclaimMode {
        ReclaimMode::Mglru
    }

    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    fn contains(&self, offset: SwapOffset) -> bool {
        self.entries.contains_key(&offset)
    }

    fn insert(
        &mut self,
        offset: SwapOffset,
        backing_slot: BackingSlot,
        compressed_bytes: usize,
        now_ms: u64,
    ) -> Result<(), ZswapError> {
        if self.entries.contains_key(&offset) {
            return Err(ZswapError::SlotAlreadyMapped);
        }
        let target_seq = self.max_seq;
        let idx = gen_ring_index(target_seq, self.config.nr_gens);
        if self.entries.is_empty() {
            self.gen_birth_ms[idx] = now_ms;
        }
        let entry = MglruEntry {
            offset,
            backing_slot,
            compressed_bytes,
            gen_seq: target_seq,
            accessed: false,
            refs: 0,
            last_access_ms: now_ms,
        };
        self.entries.insert(offset, entry);
        self.rings[idx].push_back(offset);
        self.stats.inserts += 1;
        Ok(())
    }

    fn remove(&mut self, offset: SwapOffset) -> Option<ReclaimCandidate> {
        let entry = self.entries.remove(&offset)?;
        let idx = gen_ring_index(entry.gen_seq, self.config.nr_gens);
        if let Some(pos) = self.rings[idx].iter().position(|&off| off == offset) {
            self.rings[idx].remove(pos);
        }
        self.prune_empty_oldest_gens();
        self.stats.removals += 1;
        Some(entry.to_candidate())
    }

    fn record_access(&mut self, offset: SwapOffset, now_ms: u64) -> bool {
        let Some(entry) = self.entries.get_mut(&offset) else {
            return false;
        };
        entry.accessed = true;
        entry.refs = entry.refs.saturating_add(1);
        entry.last_access_ms = now_ms;
        self.stats.accesses += 1;
        true
    }

    fn age_generations(&mut self, now_ms: u64) -> usize {
        self.stats.aging_passes += 1;
        if self.entries.is_empty() {
            return 0;
        }

        // Advance the youngest generation when the ring still has headroom.
        // Older unaccessed entries naturally sink toward `min_seq`, while
        // accessed entries are promoted into the new `max_seq` below.
        let _ = self.try_advance_max_seq(now_ms);
        let budget = bounded_scan_limit(self.config.scan_budget, self.entries.len());
        let target_seq = self.max_seq;

        let mut scanned = 0usize;
        let mut promoted = 0usize;
        let mut to_promote = Vec::new();

        // Walk oldest-to-youngest so cold generations are inspected first.
        let mut gen_seq = self.min_seq;
        while gen_seq <= self.max_seq && scanned < budget {
            let idx = gen_ring_index(gen_seq, self.config.nr_gens);
            for &off in &self.rings[idx] {
                if scanned >= budget {
                    break;
                }
                scanned += 1;
                if let Some(entry) = self.entries.get_mut(&off) {
                    if entry.accessed {
                        entry.accessed = false;
                        if entry.gen_seq < target_seq {
                            to_promote.push(off);
                        }
                    } else {
                        // Silent entries decay in reference tier so retired hot
                        // sets eventually become reclaimable on a working-set shift.
                        entry.refs = entry.refs.saturating_sub(1);
                    }
                }
            }
            if gen_seq == self.max_seq {
                break;
            }
            gen_seq += 1;
        }

        for off in to_promote {
            self.relocate_to_gen(off, target_seq);
            promoted += 1;
        }

        self.prune_empty_oldest_gens();
        self.stats.scanned += scanned as u64;
        promoted
    }

    fn evict_coldest(
        &mut self,
        max_count: usize,
        scan_budget: usize,
        now_ms: u64,
        emergency: bool,
    ) -> Vec<ReclaimCandidate> {
        if max_count == 0 || scan_budget == 0 || self.entries.is_empty() {
            return Vec::new();
        }

        self.prune_empty_oldest_gens();
        let budget = bounded_scan_limit(scan_budget, self.entries.len());
        let mut scanned = 0usize;
        let mut evicted = Vec::with_capacity(max_count.min(budget));
        let mut deferred_emergency = Vec::new();

        while evicted.len() < max_count && scanned < budget && !self.entries.is_empty() {
            self.prune_empty_oldest_gens();
            let gen_seq = self.min_seq;
            let idx = gen_ring_index(gen_seq, self.config.nr_gens);
            let birth_ms = self.gen_birth_ms[idx];

            if self.rings[idx].is_empty() {
                break;
            }

            // Refuse to evict young generations before `min_ttl_ms` unless
            // emergency pressure explicitly overrides thrash protection.
            if is_ttl_protected(birth_ms, now_ms, self.config.min_ttl_ms, emergency) {
                self.stats.ttl_refusals += 1;
                break;
            }

            let ring_len = self.rings[idx].len();
            let mut inspected_in_gen = 0usize;

            while inspected_in_gen < ring_len && evicted.len() < max_count && scanned < budget {
                let Some(off) = self.rings[idx].pop_front() else {
                    break;
                };
                inspected_in_gen += 1;
                scanned += 1;

                let Some(entry) = self.entries.get(&off).copied() else {
                    continue;
                };

                // Give recently accessed pages (or multi-ref hot pages in a
                // non-emergency pass) a second chance in the youngest gen.
                let promote_for_access = entry.accessed;
                let protect_hot_tier = !emergency && ref_tier_from_hits(entry.refs) >= 2;

                if promote_for_access || protect_hot_tier {
                    if let Some(entry_mut) = self.entries.get_mut(&off) {
                        if promote_for_access {
                            entry_mut.accessed = false;
                        } else {
                            // Decay tier on protection so unreferenced entries
                            // cannot stay pinned forever.
                            entry_mut.refs = entry_mut.refs.saturating_sub(1);
                        }
                    }
                    let target_idx = gen_ring_index(self.max_seq, self.config.nr_gens);
                    if target_idx == idx {
                        // Ring is collapsed to a single generation; keep hot
                        // entries for fallback eviction if emergency runs dry.
                        if emergency {
                            deferred_emergency.push(off);
                        } else {
                            self.rings[idx].push_back(off);
                        }
                    } else {
                        self.rings[target_idx].push_back(off);
                        if let Some(entry_mut) = self.entries.get_mut(&off) {
                            entry_mut.gen_seq = self.max_seq;
                        }
                        self.stats.promotions += 1;
                    }
                    continue;
                }

                if let Some(removed) = self.entries.remove(&off) {
                    evicted.push(removed.to_candidate());
                }
            }

            // If every entry examined in this generation was deferred during an
            // emergency pass, put them back and fall back to FIFO eviction so
            // emergency reclaim still makes bounded progress.
            if emergency && !deferred_emergency.is_empty() {
                for off in deferred_emergency.drain(..) {
                    if evicted.len() < max_count {
                        if let Some(removed) = self.entries.remove(&off) {
                            evicted.push(removed.to_candidate());
                        }
                    } else {
                        self.rings[idx].push_back(off);
                    }
                }
            }

            self.prune_empty_oldest_gens();
            // Stop after walking the oldest non-empty generation if it still
            // holds entries (wait for aging or next pass before touching newer
            // generations unless empty).
            if !self.rings[idx].is_empty() && !emergency {
                break;
            }
            if !self.rings[idx].is_empty() && emergency && self.min_seq == gen_seq {
                break;
            }
        }

        self.stats.scanned += scanned as u64;
        self.stats.evicted += evicted.len() as u64;
        evicted
    }

    fn stats(&self) -> ReclaimPolicyStats {
        let mut s = self.stats;
        s.live_entries = self.entries.len();
        s.min_seq = self.min_seq;
        s.max_seq = self.max_seq;
        s
    }

    fn check_invariants(&self) -> bool {
        if self.config.validate().is_err() {
            return false;
        }
        if self.min_seq > self.max_seq {
            return false;
        }
        if self.max_seq - self.min_seq >= self.config.nr_gens as u64 {
            return false;
        }

        let mut ring_total = 0usize;
        for slot in 0..MAX_NR_GENS {
            if slot >= self.config.nr_gens && !self.rings[slot].is_empty() {
                return false;
            }
            ring_total += self.rings[slot].len();
            for &off in &self.rings[slot] {
                let Some(entry) = self.entries.get(&off) else {
                    return false;
                };
                if entry.gen_seq < self.min_seq || entry.gen_seq > self.max_seq {
                    return false;
                }
                if gen_ring_index(entry.gen_seq, self.config.nr_gens) != slot {
                    return false;
                }
            }
        }

        ring_total == self.entries.len()
    }
}

/// Internal per-entry record tracked by [`ClassicLruReclaimer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClassicEntry {
    offset: SwapOffset,
    backing_slot: BackingSlot,
    compressed_bytes: usize,
    active: bool,
    last_access_ms: u64,
    refs: u32,
}

impl ClassicEntry {
    const fn to_candidate(self) -> ReclaimCandidate {
        ReclaimCandidate {
            offset: self.offset,
            backing_slot: self.backing_slot,
            compressed_bytes: self.compressed_bytes,
            generation: if self.active { 1 } else { 0 },
            ref_tier: ref_tier_from_hits(self.refs),
        }
    }
}

/// Classic active/inactive 2-list LRU reclaimer implementing [`ReclaimPolicy`]
/// as a baseline fallback for comparative testing and tuning.
///
/// Matches traditional single-reference promotion: any access promotes an
/// inactive entry directly to the MRU end of `active`, and overflowing
/// `active` demotes its LRU tail back to `inactive`.
pub struct ClassicLruReclaimer {
    config: ReclaimConfig,
    entries: BTreeMap<SwapOffset, ClassicEntry>,
    active: VecDeque<SwapOffset>,
    inactive: VecDeque<SwapOffset>,
    stats: ReclaimPolicyStats,
}

impl ClassicLruReclaimer {
    /// Creates a new [`ClassicLruReclaimer`] after validating `config`.
    pub fn new(config: ReclaimConfig) -> Result<Self, ZswapError> {
        config.validate()?;
        Ok(Self {
            config,
            entries: BTreeMap::new(),
            active: VecDeque::new(),
            inactive: VecDeque::new(),
            stats: ReclaimPolicyStats::default(),
        })
    }

    /// Number of entries currently in the active list.
    #[inline]
    pub fn active_len(&self) -> usize {
        self.active.len()
    }

    /// Number of entries currently in the inactive list.
    #[inline]
    pub fn inactive_len(&self) -> usize {
        self.inactive.len()
    }

    fn active_target(&self) -> usize {
        let total = self.entries.len();
        (total.saturating_mul(usize::from(self.config.active_ratio_permille))) / 1000
    }

    fn rebalance_active(&mut self) {
        let target = self.active_target();
        while self.active.len() > target {
            let Some(off) = self.active.pop_front() else {
                break;
            };
            if let Some(entry) = self.entries.get_mut(&off) {
                entry.active = false;
            }
            self.inactive.push_back(off);
        }
    }

    fn remove_from_list(list: &mut VecDeque<SwapOffset>, offset: SwapOffset) {
        if let Some(pos) = list.iter().position(|&off| off == offset) {
            list.remove(pos);
        }
    }
}

impl ReclaimPolicy for ClassicLruReclaimer {
    fn mode(&self) -> ReclaimMode {
        ReclaimMode::ClassicLru
    }

    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    fn contains(&self, offset: SwapOffset) -> bool {
        self.entries.contains_key(&offset)
    }

    fn insert(
        &mut self,
        offset: SwapOffset,
        backing_slot: BackingSlot,
        compressed_bytes: usize,
        now_ms: u64,
    ) -> Result<(), ZswapError> {
        if self.entries.contains_key(&offset) {
            return Err(ZswapError::SlotAlreadyMapped);
        }
        let entry = ClassicEntry {
            offset,
            backing_slot,
            compressed_bytes,
            active: false,
            last_access_ms: now_ms,
            refs: 0,
        };
        self.entries.insert(offset, entry);
        self.inactive.push_back(offset);
        self.stats.inserts += 1;
        Ok(())
    }

    fn remove(&mut self, offset: SwapOffset) -> Option<ReclaimCandidate> {
        let entry = self.entries.remove(&offset)?;
        if entry.active {
            Self::remove_from_list(&mut self.active, offset);
        } else {
            Self::remove_from_list(&mut self.inactive, offset);
        }
        self.stats.removals += 1;
        Some(entry.to_candidate())
    }

    fn record_access(&mut self, offset: SwapOffset, now_ms: u64) -> bool {
        let Some(entry) = self.entries.get_mut(&offset) else {
            return false;
        };
        let was_active = entry.active;
        entry.last_access_ms = now_ms;
        entry.refs = entry.refs.saturating_add(1);
        entry.active = true;
        self.stats.accesses += 1;

        if was_active {
            Self::remove_from_list(&mut self.active, offset);
        } else {
            Self::remove_from_list(&mut self.inactive, offset);
            self.stats.promotions += 1;
        }
        self.active.push_back(offset);
        self.rebalance_active();
        true
    }

    fn age_generations(&mut self, _now_ms: u64) -> usize {
        self.stats.aging_passes += 1;
        let before = self.inactive.len();
        self.rebalance_active();
        let demoted = self.inactive.len().saturating_sub(before);
        self.stats.scanned += demoted as u64;
        demoted
    }

    fn evict_coldest(
        &mut self,
        max_count: usize,
        scan_budget: usize,
        _now_ms: u64,
        _emergency: bool,
    ) -> Vec<ReclaimCandidate> {
        if max_count == 0 || scan_budget == 0 || self.entries.is_empty() {
            return Vec::new();
        }
        self.rebalance_active();
        let budget = bounded_scan_limit(scan_budget, self.entries.len());
        let mut scanned = 0usize;
        let mut evicted = Vec::with_capacity(max_count.min(budget));

        while evicted.len() < max_count && scanned < budget {
            let next = self
                .inactive
                .pop_front()
                .or_else(|| self.active.pop_front());
            let Some(off) = next else {
                break;
            };
            scanned += 1;
            if let Some(entry) = self.entries.remove(&off) {
                evicted.push(entry.to_candidate());
            }
        }

        self.stats.scanned += scanned as u64;
        self.stats.evicted += evicted.len() as u64;
        evicted
    }

    fn stats(&self) -> ReclaimPolicyStats {
        let mut s = self.stats;
        s.live_entries = self.entries.len();
        s
    }

    fn check_invariants(&self) -> bool {
        if self.config.validate().is_err() {
            return false;
        }
        if self.active.len() + self.inactive.len() != self.entries.len() {
            return false;
        }
        for &off in &self.active {
            if !matches!(self.entries.get(&off), Some(e) if e.active) {
                return false;
            }
        }
        for &off in &self.inactive {
            if !matches!(self.entries.get(&off), Some(e) if !e.active) {
                return false;
            }
        }
        true
    }
}

/// Runtime-dispatched reclaim policy wrapping either [`MglruReclaimer`] or
/// [`ClassicLruReclaimer`] without heap boxing in `no_std`.
pub enum AnyReclaimer {
    /// Generational MGLRU policy.
    Mglru(MglruReclaimer),
    /// Classic active/inactive 2-list LRU fallback.
    ClassicLru(ClassicLruReclaimer),
}

impl AnyReclaimer {
    /// Constructs a reclaimer matching `mode` with the given `config`.
    pub fn new(mode: ReclaimMode, config: ReclaimConfig) -> Result<Self, ZswapError> {
        match mode {
            ReclaimMode::Mglru => Ok(Self::Mglru(MglruReclaimer::new(config)?)),
            ReclaimMode::ClassicLru => Ok(Self::ClassicLru(ClassicLruReclaimer::new(config)?)),
        }
    }
}

impl ReclaimPolicy for AnyReclaimer {
    fn mode(&self) -> ReclaimMode {
        match self {
            Self::Mglru(r) => r.mode(),
            Self::ClassicLru(r) => r.mode(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Mglru(r) => r.len(),
            Self::ClassicLru(r) => r.len(),
        }
    }

    fn contains(&self, offset: SwapOffset) -> bool {
        match self {
            Self::Mglru(r) => r.contains(offset),
            Self::ClassicLru(r) => r.contains(offset),
        }
    }

    fn insert(
        &mut self,
        offset: SwapOffset,
        backing_slot: BackingSlot,
        compressed_bytes: usize,
        now_ms: u64,
    ) -> Result<(), ZswapError> {
        match self {
            Self::Mglru(r) => r.insert(offset, backing_slot, compressed_bytes, now_ms),
            Self::ClassicLru(r) => r.insert(offset, backing_slot, compressed_bytes, now_ms),
        }
    }

    fn remove(&mut self, offset: SwapOffset) -> Option<ReclaimCandidate> {
        match self {
            Self::Mglru(r) => r.remove(offset),
            Self::ClassicLru(r) => r.remove(offset),
        }
    }

    fn record_access(&mut self, offset: SwapOffset, now_ms: u64) -> bool {
        match self {
            Self::Mglru(r) => r.record_access(offset, now_ms),
            Self::ClassicLru(r) => r.record_access(offset, now_ms),
        }
    }

    fn age_generations(&mut self, now_ms: u64) -> usize {
        match self {
            Self::Mglru(r) => r.age_generations(now_ms),
            Self::ClassicLru(r) => r.age_generations(now_ms),
        }
    }

    fn evict_coldest(
        &mut self,
        max_count: usize,
        scan_budget: usize,
        now_ms: u64,
        emergency: bool,
    ) -> Vec<ReclaimCandidate> {
        match self {
            Self::Mglru(r) => r.evict_coldest(max_count, scan_budget, now_ms, emergency),
            Self::ClassicLru(r) => r.evict_coldest(max_count, scan_budget, now_ms, emergency),
        }
    }

    fn stats(&self) -> ReclaimPolicyStats {
        match self {
            Self::Mglru(r) => r.stats(),
            Self::ClassicLru(r) => r.stats(),
        }
    }

    fn check_invariants(&self) -> bool {
        match self {
            Self::Mglru(r) => r.check_invariants(),
            Self::ClassicLru(r) => r.check_invariants(),
        }
    }
}
