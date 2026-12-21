//! Pure-safe scheduler preemption priority comparisons (`SCHED_DEADLINE`,
//! real-time priorities, and EEVDF fallback) and CBS/MemGuard throttle delay
//! merging.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod uclamp;

/// Synthetic `rt_priority` assigned to `SCHED_DEADLINE` tasks (above RT 1..=99).
pub const DEADLINE_RT_PRIO: u8 = 100;

/// Returns `true` when a waiting runnable task `candidate` should preempt
/// `current` based on RT priority or `SCHED_DEADLINE` earliest deadline first.
#[must_use]
pub fn should_preempt_rt_or_dl<D: Ord>(
    candidate_rt_prio: u8,
    candidate_dl: Option<D>,
    current_rt_prio: u8,
    current_dl: Option<D>,
) -> bool {
    if candidate_rt_prio > current_rt_prio {
        return true;
    }
    if candidate_rt_prio == DEADLINE_RT_PRIO && current_rt_prio == DEADLINE_RT_PRIO {
        return match (candidate_dl, current_dl) {
            (Some(c), Some(cur)) => c < cur,
            (Some(_), None) => true,
            (None, _) => false,
        };
    }
    false
}

/// Combines optional CBS and MemGuard throttle delays into the governing delay.
#[must_use]
pub const fn merge_throttle_delay_nanos(cbs: Option<u64>, memguard: Option<u64>) -> Option<u64> {
    match (cbs, memguard) {
        (Some(a), Some(b)) => Some(if a > b { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Tracks the earliest upcoming refill timestamp across throttled tasks.
#[must_use]
pub const fn earliest_refill(current: Option<u64>, candidate: u64) -> u64 {
    match current {
        Some(c) if c < candidate => c,
        _ => candidate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rt_and_deadline_preemption() {
        assert!(should_preempt_rt_or_dl::<u64>(50, None, 10, None));
        assert!(!should_preempt_rt_or_dl::<u64>(10, None, 50, None));
        assert!(should_preempt_rt_or_dl(
            DEADLINE_RT_PRIO,
            Some(100),
            DEADLINE_RT_PRIO,
            Some(200)
        ));
        assert!(!should_preempt_rt_or_dl(
            DEADLINE_RT_PRIO,
            Some(300),
            DEADLINE_RT_PRIO,
            Some(200)
        ));
        assert!(should_preempt_rt_or_dl(
            DEADLINE_RT_PRIO,
            Some(10),
            DEADLINE_RT_PRIO,
            None
        ));
        assert!(!should_preempt_rt_or_dl(
            DEADLINE_RT_PRIO,
            None,
            DEADLINE_RT_PRIO,
            Some(10)
        ));
    }

    #[test]
    fn throttle_and_refill_merging() {
        assert_eq!(merge_throttle_delay_nanos(None, None), None);
        assert_eq!(merge_throttle_delay_nanos(Some(50), None), Some(50));
        assert_eq!(merge_throttle_delay_nanos(None, Some(80)), Some(80));
        assert_eq!(merge_throttle_delay_nanos(Some(50), Some(80)), Some(80));
        assert_eq!(merge_throttle_delay_nanos(Some(90), Some(80)), Some(90));
        assert_eq!(earliest_refill(None, 500), 500);
        assert_eq!(earliest_refill(Some(400), 500), 400);
        assert_eq!(earliest_refill(Some(600), 500), 500);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_merge_throttle_takes_max() {
        let a: Option<u64> = kani::any();
        let b: Option<u64> = kani::any();
        let merged = merge_throttle_delay_nanos(a, b);
        if let (Some(x), Some(m)) = (a, merged) {
            assert!(m >= x);
        }
        if let (Some(y), Some(m)) = (b, merged) {
            assert!(m >= y);
        }
    }
}
