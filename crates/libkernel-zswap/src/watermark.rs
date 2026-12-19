//! Cooperative memory-pressure watermark protocol between `libkernel-zswap` and
//! `Moss-ZFS` ARC.
//!
//! [`WatermarkCoordinator`] consumes instantaneous [`MemoryTelemetry`] samples and emits
//! bounded [`ReclaimDirective`] budgets across three reclaim levers:
//! 1. Shrinking clean `Moss-ZFS` ARC pages while preserving `arc_min_pages`.
//! 2. Compressing cold anonymous folios into `zswap` while respecting `zswap_max_pages`.
//! 3. Writing back cold `zswap` entries to backing swap while preserving a swap reserve.
//!
//! Hysteresis bands (`high_water` vs `low_water = high_water - hysteresis`) and cooldown
//! damping prevent oscillation and avoid simultaneous max-shrink of both ARC and `zswap`
//! on transient dips.

use crate::ZswapError;

/// Coarse system memory-pressure band tracked with hysteresis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PressureLevel {
    /// Free memory is comfortable; zero reclaim is requested.
    Nominal = 0,
    /// Pressure crossed the elevated watermark; gentle single-lever reclaim begins.
    Elevated = 1,
    /// Pressure crossed the high watermark; stepped reclaim cascades across levers.
    High = 2,
    /// Pressure crossed the critical watermark; emergency bounded reclaim across all levers.
    Critical = 3,
}

/// Instantaneous memory and cache residency telemetry sampled by the coordinator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryTelemetry {
    /// Total managed physical pages.
    pub total_pages: u64,
    /// Currently free physical pages.
    pub free_pages: u64,
    /// Total pages currently occupied by the `Moss-ZFS` ARC cache.
    pub arc_pages: u64,
    /// Subset of `arc_pages` that are clean/unpinned and eligible for eviction.
    pub arc_clean_pages: u64,
    /// Cold anonymous pages eligible to be compressed into `zswap`.
    pub anon_cold_pages: u64,
    /// Pages currently stored in the `zswap` compressed pool.
    pub zswap_pages: u64,
    /// Configured maximum page capacity of the `zswap` compressed pool.
    pub zswap_max_pages: u64,
    /// Free pages available on backing swap storage (e.g. NVMe swap).
    pub swap_backing_free_pages: u64,
}

impl MemoryTelemetry {
    /// Used pages derived as `total_pages.saturating_sub(free_pages)`.
    #[must_use]
    pub const fn used_pages(&self) -> u64 {
        self.total_pages.saturating_sub(self.free_pages)
    }

    /// Clean ARC pages clamped to `arc_pages`.
    #[must_use]
    pub const fn effective_arc_clean(&self) -> u64 {
        if self.arc_clean_pages < self.arc_pages {
            self.arc_clean_pages
        } else {
            self.arc_pages
        }
    }

    /// Remaining page headroom in `zswap` before reaching `zswap_max_pages`.
    #[must_use]
    pub const fn zswap_headroom(&self) -> u64 {
        self.zswap_max_pages.saturating_sub(self.zswap_pages)
    }
}

/// Watermark thresholds, hysteresis, floors, and per-tick reclaim budget caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatermarkConfig {
    /// Used-memory permille (`0..=1000`) to enter [`PressureLevel::Elevated`].
    pub elevated_water_permille: u16,
    /// Used-memory permille (`0..=1000`) to enter [`PressureLevel::High`].
    pub high_water_permille: u16,
    /// Used-memory permille (`0..=1000`) to enter [`PressureLevel::Critical`].
    pub critical_water_permille: u16,
    /// Hysteresis drop (`0..elevated_water_permille`) required before stepping down a level.
    pub hysteresis_permille: u16,
    /// Minimum `Moss-ZFS` ARC page floor protected from reclaim.
    pub arc_min_pages: u64,
    /// Damping cooldown ticks between consecutive non-critical reclaim bursts.
    pub cooldown_ticks: u32,
    /// Maximum clean ARC pages requested to shrink in a single tick.
    pub max_arc_shrink_per_tick: u64,
    /// Maximum cold anonymous pages requested to compress into `zswap` in a single tick.
    pub max_zswap_compress_per_tick: u64,
    /// Maximum cold `zswap` pages requested to write back to backing swap in a single tick.
    pub max_zswap_writeback_per_tick: u64,
    /// Minimum free backing swap pages preserved before halting writeback.
    pub swap_backing_reserve_pages: u64,
}

impl Default for WatermarkConfig {
    fn default() -> Self {
        Self {
            elevated_water_permille: 750,
            high_water_permille: 850,
            critical_water_permille: 930,
            hysteresis_permille: 50,
            arc_min_pages: 128,
            cooldown_ticks: 3,
            max_arc_shrink_per_tick: 64,
            max_zswap_compress_per_tick: 64,
            max_zswap_writeback_per_tick: 32,
            swap_backing_reserve_pages: 64,
        }
    }
}

impl WatermarkConfig {
    /// Validate watermark ordering and permille bounds.
    pub const fn validate(&self) -> Result<(), ZswapError> {
        if self.elevated_water_permille == 0
            || self.elevated_water_permille > self.high_water_permille
            || self.high_water_permille > self.critical_water_permille
            || self.critical_water_permille > 1000
            || self.hysteresis_permille >= self.elevated_water_permille
        {
            return Err(ZswapError::InvalidSize);
        }
        Ok(())
    }

    /// Low watermark for exiting [`PressureLevel::Elevated`].
    #[must_use]
    pub const fn elevated_low_permille(&self) -> u16 {
        self.elevated_water_permille
            .saturating_sub(self.hysteresis_permille)
    }

    /// Low watermark for exiting [`PressureLevel::High`].
    #[must_use]
    pub const fn high_low_permille(&self) -> u16 {
        self.high_water_permille
            .saturating_sub(self.hysteresis_permille)
    }

    /// Low watermark for exiting [`PressureLevel::Critical`].
    #[must_use]
    pub const fn critical_low_permille(&self) -> u16 {
        self.critical_water_permille
            .saturating_sub(self.hysteresis_permille)
    }
}

/// Bounded per-tick reclaim directive emitted by [`WatermarkCoordinator::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReclaimDirective {
    /// Clean `Moss-ZFS` ARC pages to evict (respects `arc_min_pages` and `arc_clean_pages`).
    pub arc_shrink_pages: u64,
    /// Cold anonymous pages to compress into `zswap` (respects `anon_cold_pages` and cap).
    pub zswap_compress_pages: u64,
    /// Cold `zswap` pages to write back to backing swap (respects `zswap_pages` and reserve).
    pub zswap_writeback_pages: u64,
    /// Active pressure level after hysteresis evaluation for this tick.
    pub level: PressureLevel,
}

impl ReclaimDirective {
    /// Zero-reclaim idle directive for the given pressure level.
    #[must_use]
    pub const fn idle(level: PressureLevel) -> Self {
        Self {
            arc_shrink_pages: 0,
            zswap_compress_pages: 0,
            zswap_writeback_pages: 0,
            level,
        }
    }

    /// Total pages requested across all three reclaim levers (saturating).
    #[must_use]
    pub const fn total_pages(&self) -> u64 {
        self.arc_shrink_pages
            .saturating_add(self.zswap_compress_pages)
            .saturating_add(self.zswap_writeback_pages)
    }

    /// Returns `true` when zero reclaim is requested across all levers.
    #[must_use]
    pub const fn is_idle(&self) -> bool {
        self.arc_shrink_pages == 0
            && self.zswap_compress_pages == 0
            && self.zswap_writeback_pages == 0
    }
}

/// Compute integer used-memory ratio in permille (`0..=1000`).
///
/// Returns `0` when `total_pages == 0` so uninitialized telemetry stays [`PressureLevel::Nominal`].
#[must_use]
pub const fn used_permille(total_pages: u64, free_pages: u64) -> u16 {
    if total_pages == 0 {
        return 0;
    }
    let used = total_pages.saturating_sub(free_pages);
    let scaled = (used as u128).saturating_mul(1000);
    let ratio = scaled / (total_pages as u128);
    if ratio > 1000 { 1000 } else { ratio as u16 }
}

/// Compute the next pressure level using immediate escalation and hysteresis-gated de-escalation.
#[must_use]
pub const fn next_pressure_level(
    config: &WatermarkConfig,
    current: PressureLevel,
    permille: u16,
) -> PressureLevel {
    let elev_hi = config.elevated_water_permille;
    let high_hi = config.high_water_permille;
    let crit_hi = config.critical_water_permille;
    let elev_lo = config.elevated_low_permille();
    let high_lo = config.high_low_permille();
    let crit_lo = config.critical_low_permille();

    if permille >= crit_hi || (matches!(current, PressureLevel::Critical) && permille >= crit_lo) {
        PressureLevel::Critical
    } else if permille >= high_hi
        || (matches!(current, PressureLevel::High | PressureLevel::Critical) && permille >= high_lo)
    {
        PressureLevel::High
    } else if permille >= elev_hi
        || (!matches!(current, PressureLevel::Nominal) && permille >= elev_lo)
    {
        PressureLevel::Elevated
    } else {
        PressureLevel::Nominal
    }
}

/// Compute pages needed to return free memory to `goal_used_permille`.
#[must_use]
pub const fn compute_deficit_pages(
    total_pages: u64,
    free_pages: u64,
    goal_used_permille: u16,
) -> u64 {
    if total_pages == 0 {
        return 0;
    }
    let clamped = if goal_used_permille > 1000 {
        1000
    } else {
        goal_used_permille
    };
    let free_permille = 1000u128 - (clamped as u128);
    let target_free = ((total_pages as u128) * free_permille / 1000) as u64;
    target_free.saturating_sub(free_pages)
}

/// Half-budget helper used for gentle single-lever damping (`>= 1` when `cap >= 1`).
#[must_use]
const fn gentle_cap(cap: u64) -> u64 {
    if cap <= 1 { cap } else { cap / 2 }
}

/// Stateful cooperative watermark coordinator arbitrating ARC shrink, `zswap` compression,
/// and `zswap` writeback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatermarkCoordinator {
    config: WatermarkConfig,
    current_level: PressureLevel,
    cooldown_remaining: u32,
    level_transitions: u64,
    total_arc_shrink_requested: u64,
    total_zswap_compress_requested: u64,
    total_zswap_writeback_requested: u64,
}

impl WatermarkCoordinator {
    /// Construct a new coordinator after validating `config`.
    pub const fn new(config: WatermarkConfig) -> Result<Self, ZswapError> {
        if let Err(err) = config.validate() {
            return Err(err);
        }
        Ok(Self {
            config,
            current_level: PressureLevel::Nominal,
            cooldown_remaining: 0,
            level_transitions: 0,
            total_arc_shrink_requested: 0,
            total_zswap_compress_requested: 0,
            total_zswap_writeback_requested: 0,
        })
    }

    /// Current hysteresis-filtered pressure level.
    #[must_use]
    pub const fn level(&self) -> PressureLevel {
        self.current_level
    }

    /// Remaining cooldown damping ticks before the next non-critical reclaim burst.
    #[must_use]
    pub const fn cooldown_remaining(&self) -> u32 {
        self.cooldown_remaining
    }

    /// Active watermark configuration.
    #[must_use]
    pub const fn config(&self) -> &WatermarkConfig {
        &self.config
    }

    /// Total number of pressure-level transitions observed.
    #[must_use]
    pub const fn level_transitions(&self) -> u64 {
        self.level_transitions
    }

    /// Cumulative ARC shrink pages requested over the coordinator's lifetime.
    #[must_use]
    pub const fn total_arc_shrink_requested(&self) -> u64 {
        self.total_arc_shrink_requested
    }

    /// Cumulative `zswap` compression pages requested over the coordinator's lifetime.
    #[must_use]
    pub const fn total_zswap_compress_requested(&self) -> u64 {
        self.total_zswap_compress_requested
    }

    /// Cumulative `zswap` writeback pages requested over the coordinator's lifetime.
    #[must_use]
    pub const fn total_zswap_writeback_requested(&self) -> u64 {
        self.total_zswap_writeback_requested
    }

    /// Dynamically adjust the protected `Moss-ZFS` ARC floor.
    pub const fn set_arc_min_pages(&mut self, arc_min_pages: u64) {
        self.config.arc_min_pages = arc_min_pages;
    }

    /// Evaluate one telemetry tick and emit a bounded cooperative [`ReclaimDirective`].
    ///
    /// Guarantees:
    /// - In [`PressureLevel::Nominal`], returns `(0, 0, 0)`.
    /// - `arc_shrink_pages <= arc_pages.saturating_sub(arc_min_pages)` and `<= arc_clean_pages`.
    /// - `zswap_compress_pages <= anon_cold_pages` and `<= zswap_max_pages.saturating_sub(zswap_pages)`.
    /// - `zswap_writeback_pages <= zswap_pages`, and `0` when backing swap is at/below reserve.
    /// - `arc_shrink_pages + zswap_compress_pages + zswap_writeback_pages` never overflows `u64`.
    pub fn evaluate(&mut self, telemetry: MemoryTelemetry) -> ReclaimDirective {
        let permille = used_permille(telemetry.total_pages, telemetry.free_pages);
        let prev_level = self.current_level;
        let next_level = next_pressure_level(&self.config, prev_level, permille);
        if next_level != prev_level {
            self.level_transitions = self.level_transitions.saturating_add(1);
            self.current_level = next_level;
            // Clear cooldown on upward escalation so acute spikes receive timely relief.
            if next_level > prev_level {
                self.cooldown_remaining = 0;
            }
        }

        if next_level == PressureLevel::Nominal {
            self.cooldown_remaining = self.cooldown_remaining.saturating_sub(1);
            return ReclaimDirective::idle(PressureLevel::Nominal);
        }

        if self.cooldown_remaining > 0 {
            self.cooldown_remaining -= 1;
            if next_level != PressureLevel::Critical {
                return ReclaimDirective::idle(next_level);
            }
        }

        let arc_clean = telemetry.effective_arc_clean();
        let arc_above_floor = telemetry
            .arc_pages
            .saturating_sub(self.config.arc_min_pages);
        let arc_reclaimable = arc_above_floor.min(arc_clean);

        let zswap_headroom = telemetry.zswap_headroom();
        let zswap_compressible = telemetry.anon_cold_pages.min(zswap_headroom);

        let backing_avail = telemetry
            .swap_backing_free_pages
            .saturating_sub(self.config.swap_backing_reserve_pages);
        let zswap_writebackable = telemetry.zswap_pages.min(backing_avail);

        let (arc_shrink, zswap_compress, zswap_writeback) = match next_level {
            PressureLevel::Nominal => (0, 0, 0),
            PressureLevel::Elevated => {
                // Gentle single-lever reclaim: trim clean ARC above floor first; only engage
                // zswap compression if ARC has no reclaimable headroom. Never write back on mild dips.
                let deficit = compute_deficit_pages(
                    telemetry.total_pages,
                    telemetry.free_pages,
                    self.config.elevated_low_permille(),
                );
                let arc_cap = gentle_cap(self.config.max_arc_shrink_per_tick);
                let arc = deficit.min(arc_reclaimable).min(arc_cap);
                let zswap = if arc > 0 {
                    0
                } else {
                    let zcap = gentle_cap(self.config.max_zswap_compress_per_tick);
                    deficit.min(zswap_compressible).min(zcap)
                };
                self.cooldown_remaining = self.config.cooldown_ticks;
                (arc, zswap, 0)
            }
            PressureLevel::High => {
                // Stepped cascade against deficit: reclaim ARC above floor first, then spill
                // remainder into zswap compression, and engage bounded writeback only once
                // zswap is at least 80% full.
                let deficit = compute_deficit_pages(
                    telemetry.total_pages,
                    telemetry.free_pages,
                    self.config.high_low_permille(),
                );
                let arc = deficit
                    .min(arc_reclaimable)
                    .min(self.config.max_arc_shrink_per_tick);
                let rem = deficit.saturating_sub(arc);
                let zswap = rem
                    .min(zswap_compressible)
                    .min(self.config.max_zswap_compress_per_tick);
                let rem = rem.saturating_sub(zswap);
                let zswap_near_full = telemetry.zswap_max_pages == 0
                    || (telemetry.zswap_pages as u128).saturating_mul(10)
                        >= (telemetry.zswap_max_pages as u128).saturating_mul(8);
                let wb = if zswap_near_full {
                    rem.min(zswap_writebackable)
                        .min(gentle_cap(self.config.max_zswap_writeback_per_tick))
                } else {
                    0
                };
                self.cooldown_remaining = self.config.cooldown_ticks;
                (arc, zswap, wb)
            }
            PressureLevel::Critical => {
                // Emergency bounded cascade across all three levers sequentially against deficit.
                let deficit = compute_deficit_pages(
                    telemetry.total_pages,
                    telemetry.free_pages,
                    self.config.elevated_low_permille(),
                );
                let arc = deficit
                    .min(arc_reclaimable)
                    .min(self.config.max_arc_shrink_per_tick);
                let rem = deficit.saturating_sub(arc);
                let zswap = rem
                    .min(zswap_compressible)
                    .min(self.config.max_zswap_compress_per_tick);
                let rem = rem.saturating_sub(zswap);
                let wb = rem
                    .min(zswap_writebackable)
                    .min(self.config.max_zswap_writeback_per_tick);
                self.cooldown_remaining = if self.config.cooldown_ticks > 0 { 1 } else { 0 };
                (arc, zswap, wb)
            }
        };

        self.total_arc_shrink_requested =
            self.total_arc_shrink_requested.saturating_add(arc_shrink);
        self.total_zswap_compress_requested = self
            .total_zswap_compress_requested
            .saturating_add(zswap_compress);
        self.total_zswap_writeback_requested = self
            .total_zswap_writeback_requested
            .saturating_add(zswap_writeback);

        ReclaimDirective {
            arc_shrink_pages: arc_shrink,
            zswap_compress_pages: zswap_compress,
            zswap_writeback_pages: zswap_writeback,
            level: next_level,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    #[derive(Debug, Default)]
    struct SimMetrics {
        regime_reversals: usize,
        emit_pulses: usize,
        arc_floor_violations: usize,
        invariant_violations: usize,
        total_arc_evicted: u64,
        total_zswap_compressed: u64,
        total_writeback_pages: u64,
        max_stall_us: u64,
        mean_stall_us: u64,
        p99_stall_us: u64,
        oom_ticks: usize,
    }

    fn compute_p99(samples: &mut [u64]) -> (u64, u64, u64) {
        if samples.is_empty() {
            return (0, 0, 0);
        }
        samples.sort_unstable();
        let sum: u64 = samples.iter().sum();
        let mean = sum / (samples.len() as u64);
        let idx = ((samples.len() * 99) / 100).min(samples.len() - 1);
        (mean, samples[idx], *samples.last().unwrap_or(&0))
    }

    /// Deterministic mixed ZFS file-cache + anonymous workload delta sequence:
    /// (arc_delta, anon_delta) per tick.
    fn mixed_workload(ticks: usize) -> Vec<(i64, i64)> {
        let mut seq = Vec::with_capacity(ticks);
        for t in 0..ticks {
            let (arc_d, anon_d) = if t < 25 {
                // Phase 1: warm-up into comfortable zone below elevated watermark.
                (14, 14)
            } else if t < 130 {
                // Phase 2: oscillating burst demand hovering across the 80..87% watermark band.
                match t % 6 {
                    0 => (48, 36),
                    1 => (40, 28),
                    2 => (-46, -24),
                    3 => (36, 44),
                    4 => (-44, -30),
                    _ => (-14, -12),
                }
            } else if t < 210 {
                // Phase 3: sustained ramp driving into high and critical pressure.
                if t % 5 == 4 { (-25, -15) } else { (26, 30) }
            } else {
                // Phase 4: recovery wave with intermittent mini-bursts.
                match t % 7 {
                    0 => (35, 30),
                    1 => (20, 15),
                    _ => (-30, -24),
                }
            };
            seq.push((arc_d, anon_d));
        }
        seq
    }

    fn run_simulation(coordinated: bool) -> SimMetrics {
        const TOTAL_PAGES: u64 = 2000;
        const ARC_MIN: u64 = 220;
        const ZSWAP_MAX: u64 = 480;
        const SWAP_RESERVE: u64 = 64;
        const HIGH_THRESHOLD_PERMILLE: u16 = 830;

        let cfg = WatermarkConfig {
            elevated_water_permille: 760,
            high_water_permille: 840,
            critical_water_permille: 920,
            hysteresis_permille: 50,
            arc_min_pages: ARC_MIN,
            cooldown_ticks: 3,
            max_arc_shrink_per_tick: 64,
            max_zswap_compress_per_tick: 64,
            max_zswap_writeback_per_tick: 32,
            swap_backing_reserve_pages: SWAP_RESERVE,
        };
        let mut coord = WatermarkCoordinator::new(cfg).expect("valid config");

        let mut arc_pages: u64 = 380;
        let mut anon_pages: u64 = 720;
        let mut zswap_pages: u64 = 40;
        let mut backing_free: u64 = 1200;

        let mut metrics = SimMetrics::default();
        let mut stalls = Vec::with_capacity(300);
        let mut prev_regime_active = false;
        let mut prev_emit_active = false;

        for (arc_d, anon_d) in mixed_workload(300) {
            // Workload grows/shrinks its clean working set; it does not voluntarily drop
            // its own hot metadata below ARC_MIN (only an unguarded shrinker breaches ARC_MIN).
            arc_pages = if arc_d >= 0 {
                arc_pages.saturating_add(arc_d as u64)
            } else {
                arc_pages.saturating_sub((-arc_d) as u64).max(ARC_MIN)
            };
            anon_pages = if anon_d >= 0 {
                anon_pages.saturating_add(anon_d as u64)
            } else {
                anon_pages.saturating_sub((-anon_d) as u64).max(200)
            };
            // Keep physical usage coherent with workload surges (no free wrap).
            let max_demand = TOTAL_PAGES.saturating_sub(20);
            let demand = arc_pages
                .saturating_add(anon_pages)
                .saturating_add(zswap_pages);
            if demand > max_demand {
                let over = demand - max_demand;
                anon_pages = anon_pages.saturating_sub(over);
            }

            let used = arc_pages
                .saturating_add(anon_pages)
                .saturating_add(zswap_pages);
            let free_pages = TOTAL_PAGES.saturating_sub(used);
            let arc_clean = arc_pages * 3 / 4;
            let anon_cold = anon_pages / 2;

            let telemetry = MemoryTelemetry {
                total_pages: TOTAL_PAGES,
                free_pages,
                arc_pages,
                arc_clean_pages: arc_clean,
                anon_cold_pages: anon_cold,
                zswap_pages,
                zswap_max_pages: ZSWAP_MAX,
                swap_backing_free_pages: backing_free,
            };

            let (regime_active, arc_shrink, zswap_compress, zswap_wb) = if coordinated {
                let d = coord.evaluate(telemetry);
                if d.level == PressureLevel::Nominal && !d.is_idle() {
                    metrics.invariant_violations += 1;
                }
                if d.arc_shrink_pages > arc_pages.saturating_sub(ARC_MIN)
                    || d.arc_shrink_pages > arc_clean
                    || d.zswap_compress_pages > anon_cold
                    || d.zswap_pages_overflow(zswap_pages, ZSWAP_MAX)
                    || d.zswap_writeback_pages > zswap_pages
                {
                    metrics.invariant_violations += 1;
                }
                (
                    d.level != PressureLevel::Nominal,
                    d.arc_shrink_pages,
                    d.zswap_compress_pages,
                    d.zswap_writeback_pages,
                )
            } else {
                // Naive uncoordinated shrinker: single hard threshold, no hysteresis,
                // no cooldown, no ARC floor protection, simultaneous max-shrink of all levers.
                let permille = used_permille(TOTAL_PAGES, free_pages);
                if permille >= HIGH_THRESHOLD_PERMILLE {
                    let arc = arc_clean.min(180);
                    let zswap = anon_cold
                        .min(ZSWAP_MAX.saturating_sub(zswap_pages))
                        .min(140);
                    let wb = zswap_pages.min(backing_free).min(80);
                    (true, arc, zswap, wb)
                } else {
                    (false, 0, 0, 0)
                }
            };

            if regime_active != prev_regime_active {
                metrics.regime_reversals += 1;
                prev_regime_active = regime_active;
            }
            let emit_active = arc_shrink > 0 || zswap_compress > 0 || zswap_wb > 0;
            if emit_active != prev_emit_active {
                metrics.emit_pulses += 1;
                prev_emit_active = emit_active;
            }

            // Apply reclaim effects to simulated pools.
            arc_pages = arc_pages.saturating_sub(arc_shrink);
            anon_pages = anon_pages.saturating_sub(zswap_compress);
            // Assume 2:1 compression ratio: compressing N anon pages consumes N/2 zswap pages.
            let zswap_growth = zswap_compress.div_ceil(2);
            zswap_pages = zswap_pages
                .saturating_add(zswap_growth)
                .min(ZSWAP_MAX)
                .saturating_sub(zswap_wb);
            backing_free = backing_free.saturating_sub(zswap_wb);

            metrics.total_arc_evicted += arc_shrink;
            metrics.total_zswap_compressed += zswap_compress;
            metrics.total_writeback_pages += zswap_wb;

            if arc_pages < ARC_MIN {
                metrics.arc_floor_violations += 1;
            }

            let post_used = arc_pages
                .saturating_add(anon_pages)
                .saturating_add(zswap_pages);
            let post_free = TOTAL_PAGES.saturating_sub(post_used);
            if post_free < 40 {
                metrics.oom_ticks += 1;
            }

            // Shared physical stall-latency cost model (microseconds per tick).
            let arc_drop_us = arc_shrink; // 1 us/page drop clean cache
            let zswap_comp_us = zswap_compress.saturating_mul(2); // 2 us/page compress in RAM
            let wb_io_us = zswap_wb.saturating_mul(15); // 15 us/page NVMe writeback
            let arc_refill_thrash_us = ARC_MIN.saturating_sub(arc_pages).saturating_mul(20);
            let direct_reclaim_stall_us = 120u64.saturating_sub(post_free).saturating_mul(25);
            let simultaneous_contention_us = if arc_shrink > 64 && zswap_compress > 64 {
                350
            } else {
                0
            };

            let tick_stall = arc_drop_us
                .saturating_add(zswap_comp_us)
                .saturating_add(wb_io_us)
                .saturating_add(arc_refill_thrash_us)
                .saturating_add(direct_reclaim_stall_us)
                .saturating_add(simultaneous_contention_us);
            stalls.push(tick_stall);
        }

        let (mean, p99, max) = compute_p99(&mut stalls);
        metrics.mean_stall_us = mean;
        metrics.p99_stall_us = p99;
        metrics.max_stall_us = max;
        metrics
    }

    impl ReclaimDirective {
        fn zswap_pages_overflow(self, current: u64, cap: u64) -> bool {
            if current <= cap {
                current.saturating_add(self.zswap_compress_pages) > cap
            } else {
                self.zswap_compress_pages > 0
            }
        }
    }

    #[test]
    fn config_validation_and_nominal_idle() {
        assert_eq!(
            WatermarkConfig {
                elevated_water_permille: 900,
                high_water_permille: 850,
                ..WatermarkConfig::default()
            }
            .validate(),
            Err(ZswapError::InvalidSize)
        );
        assert_eq!(
            WatermarkConfig {
                hysteresis_permille: 800,
                elevated_water_permille: 750,
                ..WatermarkConfig::default()
            }
            .validate(),
            Err(ZswapError::InvalidSize)
        );

        let mut coord = WatermarkCoordinator::new(WatermarkConfig::default()).expect("valid");
        let idle = coord.evaluate(MemoryTelemetry {
            total_pages: 1000,
            free_pages: 500,
            arc_pages: 300,
            arc_clean_pages: 200,
            anon_cold_pages: 100,
            zswap_pages: 50,
            zswap_max_pages: 200,
            swap_backing_free_pages: 500,
        });
        assert_eq!(idle, ReclaimDirective::idle(PressureLevel::Nominal));
        assert_eq!(coord.level(), PressureLevel::Nominal);
    }

    #[test]
    fn hysteresis_and_floor_and_backing_reserve_invariants() {
        let cfg = WatermarkConfig {
            elevated_water_permille: 750,
            high_water_permille: 850,
            critical_water_permille: 930,
            hysteresis_permille: 50,
            arc_min_pages: 200,
            cooldown_ticks: 2,
            max_arc_shrink_per_tick: 80,
            max_zswap_compress_per_tick: 80,
            max_zswap_writeback_per_tick: 40,
            swap_backing_reserve_pages: 50,
        };
        let mut coord = WatermarkCoordinator::new(cfg).expect("valid");

        // Enter High at 86% used with ARC barely above floor (220 vs 200) and exhausted backing swap.
        let d1 = coord.evaluate(MemoryTelemetry {
            total_pages: 1000,
            free_pages: 140,
            arc_pages: 220,
            arc_clean_pages: 200,
            anon_cold_pages: 100,
            zswap_pages: 200,
            zswap_max_pages: 200,
            swap_backing_free_pages: 40, // below reserve 50 -> writeback must be 0
        });
        assert_eq!(d1.level, PressureLevel::High);
        assert_eq!(d1.arc_shrink_pages, 20); // strictly preserves arc_min_pages=200
        assert_eq!(d1.zswap_compress_pages, 0); // zswap already at max 200
        assert_eq!(d1.zswap_writeback_pages, 0); // backing exhausted

        // Cooldown tick suppresses repeated High reclaim.
        let d2 = coord.evaluate(MemoryTelemetry {
            total_pages: 1000,
            free_pages: 180, // 82% used >= high_lo (80%) -> stays High
            arc_pages: 240,
            arc_clean_pages: 100,
            anon_cold_pages: 100,
            zswap_pages: 100,
            zswap_max_pages: 200,
            swap_backing_free_pages: 200,
        });
        assert_eq!(d2.level, PressureLevel::High);
        assert!(d2.is_idle());

        // Drop below elevated_lo (70%) returns immediately to Nominal with zero directive.
        let d3 = coord.evaluate(MemoryTelemetry {
            total_pages: 1000,
            free_pages: 320, // 68% used
            arc_pages: 240,
            arc_clean_pages: 100,
            anon_cold_pages: 100,
            zswap_pages: 100,
            zswap_max_pages: 200,
            swap_backing_free_pages: 200,
        });
        assert_eq!(d3, ReclaimDirective::idle(PressureLevel::Nominal));
    }

    #[test]
    fn critical_pressure_respects_all_caps_and_backing_reserve() {
        let cfg = WatermarkConfig {
            arc_min_pages: 100,
            max_arc_shrink_per_tick: 50,
            max_zswap_compress_per_tick: 40,
            max_zswap_writeback_per_tick: 30,
            swap_backing_reserve_pages: 20,
            ..WatermarkConfig::default()
        };
        let mut coord = WatermarkCoordinator::new(cfg).expect("valid");
        let d = coord.evaluate(MemoryTelemetry {
            total_pages: 1000,
            free_pages: 40, // 96% used -> Critical
            arc_pages: 300,
            arc_clean_pages: 250,
            anon_cold_pages: 200,
            zswap_pages: 100,
            zswap_max_pages: 200,
            swap_backing_free_pages: 35, // 15 pages above reserve
        });
        assert_eq!(d.level, PressureLevel::Critical);
        assert_eq!(d.arc_shrink_pages, 50);
        assert_eq!(d.zswap_compress_pages, 40);
        assert_eq!(d.zswap_writeback_pages, 15);
    }

    #[test]
    fn coordinated_beats_uncoordinated_on_mixed_pressure_workload() {
        let coord = run_simulation(true);
        let naive = run_simulation(false);

        #[cfg(not(target_os = "none"))]
        {
            extern crate std;
            std::println!(
                "SIM coordinated: regime_reversals={} emit_pulses={} floor_viol={} inv_viol={} arc_evict={} zswap_comp={} wb={} mean_us={} p99_us={} max_us={} oom_ticks={}",
                coord.regime_reversals,
                coord.emit_pulses,
                coord.arc_floor_violations,
                coord.invariant_violations,
                coord.total_arc_evicted,
                coord.total_zswap_compressed,
                coord.total_writeback_pages,
                coord.mean_stall_us,
                coord.p99_stall_us,
                coord.max_stall_us,
                coord.oom_ticks,
            );
            std::println!(
                "SIM uncoordinated: regime_reversals={} emit_pulses={} floor_viol={} inv_viol={} arc_evict={} zswap_comp={} wb={} mean_us={} p99_us={} max_us={} oom_ticks={}",
                naive.regime_reversals,
                naive.emit_pulses,
                naive.arc_floor_violations,
                naive.invariant_violations,
                naive.total_arc_evicted,
                naive.total_zswap_compressed,
                naive.total_writeback_pages,
                naive.mean_stall_us,
                naive.p99_stall_us,
                naive.max_stall_us,
                naive.oom_ticks,
            );
        }

        assert_eq!(coord.invariant_violations, 0);
        assert_eq!(coord.arc_floor_violations, 0);
        assert!(
            coord.regime_reversals < naive.regime_reversals,
            "expected fewer regime reversals: coord={} vs naive={}",
            coord.regime_reversals,
            naive.regime_reversals
        );
        assert!(
            coord.p99_stall_us < naive.p99_stall_us,
            "expected lower p99 stall latency: coord={} vs naive={}",
            coord.p99_stall_us,
            naive.p99_stall_us
        );
    }
}
