//! Fail-closed fault recovery primitives (`RT-M6.1`).
//!
//! Provides the architecture-independent policy, anti-livelock recovery budget,
//! and Ring-0 exception-table (`__moss_ex_table`) binary-search primitives used
//! by Moss's opt-in memory-fault recovery architecture:
//!
//! - [`FaultPolicy`] defaults strictly to [`FaultPolicy::FailClosed`]; no fault
//!   recovery path is ever active unless opted into explicitly.
//! - [`RecoveryBudget`] bounds the number of recovered faults within a sliding
//!   nanosecond window so fault loops deterministically escalate to fail-closed
//!   termination.
//! - [`ExTableEntry`] and [`ExTable`] implement zero-allocation, panic-free
//!   lookup over linker-emitted `(insn_rip, fixup_rip)` pairs (`rust-lld` and
//!   `ElyLD`).

use core::mem::{align_of, size_of};

/// Opt-in memory-fault recovery policy for a process or partition.
///
/// Always defaults to [`FaultPolicy::FailClosed`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum FaultPolicy {
    /// Strict fail-closed termination (default; no fault recovery).
    #[default]
    FailClosed = 0,
    /// Opt-in POSIX `SIGSEGV` delivery with full `SA_SIGINFO`/`ucontext_t`.
    PosixSigsegv = 1,
    /// Opt-in signal-free `userfaultfd(2)` userspace page-fault handling.
    Userfaultfd = 2,
    /// Opt-in checkpoint rollback within a bounded recovery budget.
    SafeResumeCheckpoint = 3,
    /// Opt-in warm/cold partition restart with heap quota reclamation.
    RestartPartition = 4,
}

impl FaultPolicy {
    /// Decodes a raw userspace policy discriminant, rejecting unknown values.
    #[inline]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::FailClosed),
            1 => Some(Self::PosixSigsegv),
            2 => Some(Self::Userfaultfd),
            3 => Some(Self::SafeResumeCheckpoint),
            4 => Some(Self::RestartPartition),
            _ => None,
        }
    }

    /// Returns `true` only when the policy explicitly opts into recovery.
    #[inline]
    pub const fn allows_recovery(self) -> bool {
        !matches!(self, Self::FailClosed)
    }
}

/// Decision returned by [`RecoveryBudget::record_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryDecision {
    /// Fault recovery may proceed within the configured budget.
    Allow,
    /// Budget exhausted (or zero); caller must escalate to fail-closed termination.
    EscalateFailClosed,
}

/// Anti-livelock fault-recovery budget over a nanosecond time window.
///
/// Tracks recovered faults against `max_faults` inside `window_ns`. If
/// `window_ns == 0`, `max_faults` acts as an absolute lifetime cap until
/// [`RecoveryBudget::reset`] is called. If `max_faults == 0`, every fault
/// immediately escalates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryBudget {
    max_faults: u32,
    window_ns: u64,
    count: u32,
    window_start_ns: u64,
}

impl RecoveryBudget {
    /// Creates a new recovery budget allowing at most `max_faults` recoveries
    /// per `window_ns` nanoseconds (`0` = no automatic window rollover).
    #[inline]
    pub const fn new(max_faults: u32, window_ns: u64) -> Self {
        Self {
            max_faults,
            window_ns,
            count: 0,
            window_start_ns: 0,
        }
    }

    /// Creates a strictly fail-closed budget that allows zero recoveries.
    #[inline]
    pub const fn fail_closed() -> Self {
        Self::new(0, 0)
    }

    /// Returns the configured maximum faults per window.
    #[inline]
    pub const fn max_faults(&self) -> u32 {
        self.max_faults
    }

    /// Returns the configured window duration in nanoseconds.
    #[inline]
    pub const fn window_ns(&self) -> u64 {
        self.window_ns
    }

    /// Returns the number of faults currently charged in the active window.
    #[inline]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// Resets the active fault counter and window timestamp.
    #[inline]
    pub fn reset(&mut self) {
        self.count = 0;
        self.window_start_ns = 0;
    }

    /// Records a recoverable fault at monotonic timestamp `now_ns`.
    ///
    /// Returns [`RecoveryDecision::Allow`] while `count < max_faults`, or
    /// [`RecoveryDecision::EscalateFailClosed`] once the budget is exhausted.
    #[inline]
    pub fn record_fault(&mut self, now_ns: u64) -> RecoveryDecision {
        if self.max_faults == 0 {
            return RecoveryDecision::EscalateFailClosed;
        }

        if self.count > 0
            && self.window_ns > 0
            && now_ns.saturating_sub(self.window_start_ns) >= self.window_ns
        {
            self.count = 0;
            self.window_start_ns = now_ns;
        }

        if self.count == 0 {
            self.window_start_ns = now_ns;
        }

        if self.count < self.max_faults {
            self.count += 1;
            RecoveryDecision::Allow
        } else {
            RecoveryDecision::EscalateFailClosed
        }
    }
}

/// One entry in the Ring-0 `.__moss_ex_table` exception fixup section.
///
/// Each entry pairs a faulting kernel instruction address (`insn_rip`) with
/// the recovery landing pad (`fixup_rip`) within the same kernel image.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExTableEntry {
    /// Virtual address of the potentially faulting Ring-0 instruction.
    pub insn_rip: u64,
    /// Virtual address of the fixup landing pad to redirect `RIP` to.
    pub fixup_rip: u64,
}

const _: () = {
    assert!(size_of::<ExTableEntry>() == 16);
    assert!(align_of::<ExTableEntry>() == 8);
};

/// Pure `no_std` lookup and sorting operations over an [`ExTableEntry`] slice.
pub struct ExTable;

impl ExTable {
    /// Returns `true` if `entries` is sorted in non-decreasing `insn_rip` order.
    pub fn is_sorted(entries: &[ExTableEntry]) -> bool {
        let mut i = 1;
        while i < entries.len() {
            if entries[i - 1].insn_rip > entries[i].insn_rip {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Sorts `entries` in ascending `insn_rip` order in place without allocation.
    pub fn sort_in_place(entries: &mut [ExTableEntry]) {
        let mut i = 1;
        while i < entries.len() {
            let mut j = i;
            while j > 0 && entries[j - 1].insn_rip > entries[j].insn_rip {
                entries.swap(j - 1, j);
                j -= 1;
            }
            i += 1;
        }
    }

    /// Binary-searches a sorted [`ExTableEntry`] slice for an exact `insn_rip`.
    ///
    /// Complexity: O(log N), zero allocations, panic-free.
    #[inline]
    pub fn lookup_sorted(entries: &[ExTableEntry], rip: u64) -> Option<u64> {
        let mut lo = 0usize;
        let mut hi = entries.len();
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            let cur = entries[mid].insn_rip;
            if cur == rip {
                return Some(entries[mid].fixup_rip);
            } else if cur < rip {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    /// Looks up `rip` in `entries`, using O(log N) binary search when sorted
    /// and falling back to an exact linear scan if the linker left entries
    /// unsorted.
    #[inline]
    pub fn lookup(entries: &[ExTableEntry], rip: u64) -> Option<u64> {
        if Self::is_sorted(entries) {
            Self::lookup_sorted(entries, rip)
        } else {
            let mut i = 0;
            while i < entries.len() {
                if entries[i].insn_rip == rip {
                    return Some(entries[i].fixup_rip);
                }
                i += 1;
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fault_policy_defaults_fail_closed() {
        let policy = FaultPolicy::default();
        assert_eq!(policy, FaultPolicy::FailClosed);
        assert!(!policy.allows_recovery());
        assert_eq!(FaultPolicy::from_raw(0), Some(FaultPolicy::FailClosed));
        assert_eq!(FaultPolicy::from_raw(1), Some(FaultPolicy::PosixSigsegv));
        assert_eq!(
            FaultPolicy::from_raw(4),
            Some(FaultPolicy::RestartPartition)
        );
        assert_eq!(FaultPolicy::from_raw(99), None);
        assert!(FaultPolicy::PosixSigsegv.allows_recovery());
    }

    #[test]
    fn recovery_budget_enforces_bound_and_window_rollover() {
        let mut closed = RecoveryBudget::fail_closed();
        assert_eq!(
            closed.record_fault(10),
            RecoveryDecision::EscalateFailClosed
        );

        let mut budget = RecoveryBudget::new(3, 1_000);
        assert_eq!(budget.record_fault(100), RecoveryDecision::Allow);
        assert_eq!(budget.record_fault(200), RecoveryDecision::Allow);
        assert_eq!(budget.record_fault(999), RecoveryDecision::Allow);
        assert_eq!(budget.count(), 3);
        assert_eq!(
            budget.record_fault(1_099),
            RecoveryDecision::EscalateFailClosed
        );

        // Once the 1000ns window elapses, the counter rolls over cleanly.
        assert_eq!(budget.record_fault(1_100), RecoveryDecision::Allow);
        assert_eq!(budget.count(), 1);
        budget.reset();
        assert_eq!(budget.count(), 0);
    }

    #[test]
    fn ex_table_sort_and_lookup() {
        let mut table = [
            ExTableEntry {
                insn_rip: 0x3000,
                fixup_rip: 0x3010,
            },
            ExTableEntry {
                insn_rip: 0x1000,
                fixup_rip: 0x1010,
            },
            ExTableEntry {
                insn_rip: 0x2000,
                fixup_rip: 0x2010,
            },
        ];
        assert!(!ExTable::is_sorted(&table));
        assert_eq!(ExTable::lookup(&table, 0x2000), Some(0x2010));
        assert_eq!(ExTable::lookup(&table, 0x2001), None);

        ExTable::sort_in_place(&mut table);
        assert!(ExTable::is_sorted(&table));
        assert_eq!(ExTable::lookup_sorted(&table, 0x1000), Some(0x1010));
        assert_eq!(ExTable::lookup_sorted(&table, 0x2000), Some(0x2010));
        assert_eq!(ExTable::lookup_sorted(&table, 0x3000), Some(0x3010));
        assert_eq!(ExTable::lookup_sorted(&table, 0x0fff), None);
        assert_eq!(ExTable::lookup_sorted(&table, 0x3001), None);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_fault_policy_default_is_fail_closed() {
        let p = FaultPolicy::default();
        assert_eq!(p, FaultPolicy::FailClosed);
        assert!(!p.allows_recovery());

        let raw: u32 = kani::any();
        match FaultPolicy::from_raw(raw) {
            Some(FaultPolicy::FailClosed) => assert_eq!(raw, 0),
            Some(other) => {
                assert!(raw >= 1 && raw <= 4);
                assert!(other.allows_recovery());
            }
            None => assert!(raw > 4),
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_recovery_budget_enforces_strict_bound() {
        let max_faults: u32 = kani::any();
        kani::assume(max_faults <= 5);
        let mut budget = RecoveryBudget::new(max_faults, 0);

        let mut i: u32 = 0;
        while i < max_faults {
            assert_eq!(budget.record_fault(i as u64), RecoveryDecision::Allow);
            i += 1;
        }
        assert_eq!(budget.count(), max_faults);
        assert_eq!(
            budget.record_fault(max_faults as u64),
            RecoveryDecision::EscalateFailClosed
        );
    }

    #[kani::proof]
    fn kani_recovery_budget_window_reset_and_saturating_sub() {
        let window_ns: u64 = kani::any();
        kani::assume(window_ns > 0 && window_ns < u64::MAX / 2);
        let t0: u64 = kani::any();
        kani::assume(t0 <= u64::MAX - window_ns);
        let t1: u64 = kani::any();

        let mut budget = RecoveryBudget::new(1, window_ns);
        assert_eq!(budget.record_fault(t0), RecoveryDecision::Allow);

        let decision = budget.record_fault(t1);
        if t1.saturating_sub(t0) >= window_ns {
            assert_eq!(decision, RecoveryDecision::Allow);
            assert_eq!(budget.count(), 1);
        } else {
            assert_eq!(decision, RecoveryDecision::EscalateFailClosed);
            assert_eq!(budget.count(), 1);
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_ex_table_binary_search_finds_exact_entry() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        let c: u64 = kani::any();
        let d: u64 = kani::any();
        kani::assume(a < b && b < c && c < d);

        let entries = [
            ExTableEntry {
                insn_rip: a,
                fixup_rip: 1,
            },
            ExTableEntry {
                insn_rip: b,
                fixup_rip: 2,
            },
            ExTableEntry {
                insn_rip: c,
                fixup_rip: 3,
            },
            ExTableEntry {
                insn_rip: d,
                fixup_rip: 4,
            },
        ];
        assert!(ExTable::is_sorted(&entries));

        let idx: usize = kani::any();
        kani::assume(idx < 4);
        assert_eq!(
            ExTable::lookup_sorted(&entries, entries[idx].insn_rip),
            Some(entries[idx].fixup_rip)
        );
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_ex_table_binary_search_rejects_absent_rip() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        let c: u64 = kani::any();
        let d: u64 = kani::any();
        kani::assume(a < b && b < c && c < d);

        let entries = [
            ExTableEntry {
                insn_rip: a,
                fixup_rip: 11,
            },
            ExTableEntry {
                insn_rip: b,
                fixup_rip: 22,
            },
            ExTableEntry {
                insn_rip: c,
                fixup_rip: 33,
            },
            ExTableEntry {
                insn_rip: d,
                fixup_rip: 44,
            },
        ];

        let query: u64 = kani::any();
        kani::assume(query != a && query != b && query != c && query != d);
        assert_eq!(ExTable::lookup_sorted(&entries, query), None);
    }
}
