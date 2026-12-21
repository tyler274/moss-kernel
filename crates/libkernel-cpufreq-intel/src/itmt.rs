//! Intel Turbo Boost Max Technology 3.0 (`ITMT`) core priority ranking.
//!
//! Mirrors the core-priority ordering semantics of Linux `v7.4`
//! `arch/x86/kernel/itmt.c` without heap allocation.

/// Input descriptor for a single logical CPU's peak HWP performance capability.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ItmtCoreInput {
    /// Logical CPU identifier.
    pub cpu_id: u32,
    /// `IA32_HWP_CAPABILITIES.highest_perf` (unitless, `0..=255`).
    pub highest_perf: u8,
}

/// Ranked ITMT output entry for a logical CPU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ItmtCoreEntry {
    /// Logical CPU identifier.
    pub cpu_id: u32,
    /// Raw `highest_perf` reported by HWP.
    pub highest_perf: u8,
    /// Normalized scheduler priority in `0..=1024` (higher is preferred).
    pub priority: u16,
    /// `true` if this core strictly exceeds the minimum `highest_perf` in the set.
    pub is_favored: bool,
}

/// Ranks CPUs for ITMT in-place by descending `highest_perf`, breaking ties by
/// ascending `cpu_id`.
///
/// Returns `true` if the set is ITMT-capable (at least two distinct
/// `highest_perf` values exist).
pub fn rank_itmt_cores(inputs: &[ItmtCoreInput], out: &mut [ItmtCoreEntry]) -> bool {
    let n = inputs.len().min(out.len());
    if n == 0 {
        return false;
    }

    let mut min_perf = u8::MAX;
    let mut max_perf = u8::MIN;
    let mut i = 0;
    while i < n {
        let p = inputs[i].highest_perf;
        if p < min_perf {
            min_perf = p;
        }
        if p > max_perf {
            max_perf = p;
        }
        out[i] = ItmtCoreEntry {
            cpu_id: inputs[i].cpu_id,
            highest_perf: p,
            priority: 0,
            is_favored: false,
        };
        i += 1;
    }

    let capable = max_perf > min_perf;
    i = 0;
    while i < n {
        let p = out[i].highest_perf;
        let priority = if max_perf == 0 {
            0
        } else {
            // Exact integer scaling into 0..=1024; cannot overflow u32.
            (((p as u32) * 1024) / (max_perf as u32)) as u16
        };
        out[i].priority = priority;
        out[i].is_favored = capable && p == max_perf;
        i += 1;
    }

    // Insertion sort: deterministic, zero allocation, small core counts.
    let mut j = 1;
    while j < n {
        let key = out[j];
        let mut k = j;
        while k > 0 && precedes(key, out[k - 1]) {
            out[k] = out[k - 1];
            k -= 1;
        }
        out[k] = key;
        j += 1;
    }

    capable
}

/// Returns `true` if `a` strictly outranks `b` in ITMT order.
#[inline]
const fn precedes(a: ItmtCoreEntry, b: ItmtCoreEntry) -> bool {
    a.highest_perf > b.highest_perf || (a.highest_perf == b.highest_perf && a.cpu_id < b.cpu_id)
}

/// Fixed-capacity ITMT tracker for scheduler preference queries.
#[derive(Clone, Copy, Debug)]
pub struct ItmtTracker<const MAX_CPUS: usize> {
    capable: bool,
    enabled: bool,
    count: usize,
    entries: [ItmtCoreEntry; MAX_CPUS],
}

impl<const MAX_CPUS: usize> Default for ItmtTracker<MAX_CPUS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_CPUS: usize> ItmtTracker<MAX_CPUS> {
    /// Creates an empty, disabled ITMT tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            capable: false,
            enabled: false,
            count: 0,
            entries: [ItmtCoreEntry {
                cpu_id: 0,
                highest_perf: 0,
                priority: 0,
                is_favored: false,
            }; MAX_CPUS],
        }
    }

    /// Recomputes ITMT rankings from `inputs` and enables ITMT when capable.
    pub fn update(&mut self, inputs: &[ItmtCoreInput]) -> bool {
        let n = inputs.len().min(MAX_CPUS);
        self.count = n;
        self.capable = rank_itmt_cores(&inputs[..n], &mut self.entries[..n]);
        self.enabled = self.capable;
        self.capable
    }

    /// Returns `true` if the platform exhibited asymmetric peak HWP ratings.
    #[must_use]
    pub const fn is_capable(&self) -> bool {
        self.capable
    }

    /// Returns `true` if ITMT preference selection is currently enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Enables or disables ITMT preference selection (fails closed when incapable).
    pub const fn set_enabled(&mut self, enable: bool) {
        self.enabled = enable && self.capable;
    }

    /// Returns the ranked entries slice in descending priority order.
    #[must_use]
    pub fn ranked(&self) -> &[ItmtCoreEntry] {
        &self.entries[..self.count]
    }

    /// Selects the highest-priority CPU present in `online_mask` (up to 64 CPUs).
    #[must_use]
    pub fn preferred_cpu(&self, online_mask: u64) -> Option<u32> {
        if !self.enabled {
            return None;
        }
        for entry in &self.entries[..self.count] {
            if entry.cpu_id < 64 && (online_mask & (1_u64 << entry.cpu_id)) != 0 {
                return Some(entry.cpu_id);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_favored_cores_and_ties_deterministically() {
        let inputs = [
            ItmtCoreInput {
                cpu_id: 2,
                highest_perf: 50,
            },
            ItmtCoreInput {
                cpu_id: 1,
                highest_perf: 58,
            },
            ItmtCoreInput {
                cpu_id: 0,
                highest_perf: 58,
            },
            ItmtCoreInput {
                cpu_id: 3,
                highest_perf: 42,
            },
        ];
        let mut tracker = ItmtTracker::<8>::new();
        assert!(tracker.update(&inputs));
        assert!(tracker.is_capable());
        assert!(tracker.is_enabled());

        let ranked = tracker.ranked();
        assert_eq!(ranked[0].cpu_id, 0);
        assert_eq!(ranked[0].priority, 1024);
        assert!(ranked[0].is_favored);
        assert_eq!(ranked[1].cpu_id, 1);
        assert!(ranked[1].is_favored);
        assert_eq!(ranked[2].cpu_id, 2);
        assert!(!ranked[2].is_favored);
        assert_eq!(ranked[3].cpu_id, 3);
        assert!(!ranked[3].is_favored);

        assert_eq!(tracker.preferred_cpu(0b1110), Some(1));
        assert_eq!(tracker.preferred_cpu(0b1000), Some(3));
        assert_eq!(tracker.preferred_cpu(0), None);
    }

    #[test]
    fn uniform_cores_report_not_capable() {
        let inputs = [
            ItmtCoreInput {
                cpu_id: 0,
                highest_perf: 48,
            },
            ItmtCoreInput {
                cpu_id: 1,
                highest_perf: 48,
            },
        ];
        let mut tracker = ItmtTracker::<4>::new();
        assert!(!tracker.update(&inputs));
        assert!(!tracker.is_capable());
        tracker.set_enabled(true);
        assert!(!tracker.is_enabled());
        assert_eq!(tracker.preferred_cpu(0b11), None);
    }
}
