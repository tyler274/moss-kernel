//! Pure `#![no_std]` INTEGRITY-style partition, capability, QoS, and health
//! telemetry descriptors (`RT-M4` / `RT-M5` / `RT-M6.4` / `M6.5d`).
//!
//! All state transitions, capability attenuation checks, heap quota charges,
//! and restart counters are safe, allocation-free value transforms so they can
//! be formally verified with Kani and exercised in host unit tests.

/// Monotonic identifier for an isolation partition (`0` = system root partition).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct PartitionId(pub u32);

impl PartitionId {
    /// Identifier reserved for the root system partition.
    pub const ROOT: Self = Self(0);

    /// Returns the raw partition ID.
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Least-privilege capability mask bound to an isolation partition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct PartitionCaps(u32);

impl PartitionCaps {
    /// Empty capability mask (strict fail-closed isolation).
    pub const NONE: Self = Self(0);
    /// Permitted to configure real-time scheduling parameters (`SCHED_FIFO`/`DEADLINE`).
    pub const RT_SCHED: Self = Self(1 << 0);
    /// Permitted direct device / DMA partition bindings.
    pub const DMA_DIRECT: Self = Self(1 << 1);
    /// Permitted opt-in fault recovery (`SafeResumeCheckpoint` / `RestartPartition`).
    pub const FAULT_RECOVERY: Self = Self(1 << 2);
    /// Permitted hardware cache-way / memory-bandwidth QoS policy updates.
    pub const QOS_CONTROL: Self = Self(1 << 3);
    /// System partition administration capability.
    pub const ADMIN: Self = Self(1 << 4);
    /// Default root partition capabilities.
    pub const ROOT_ALL: Self = Self((1 << 5) - 1);
    /// Default unprivileged user partition capabilities.
    pub const USER_DEFAULT: Self = Self(Self::FAULT_RECOVERY.0);

    /// Returns the raw capability bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Constructs capabilities from raw bits, masking off reserved bits.
    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ROOT_ALL.0)
    }

    /// Returns `true` when every bit in `required` is present in `self`.
    #[inline]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Attenuates `self` by intersecting with `allowed`.
    #[inline]
    pub const fn attenuate(self, allowed: Self) -> Self {
        Self(self.0 & allowed.0)
    }
}

impl core::ops::BitOr for PartitionCaps {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self((self.0 | rhs.0) & Self::ROOT_ALL.0)
    }
}

impl core::ops::BitAnd for PartitionCaps {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// Lifecycle state tracked by the Health Monitor for each partition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum PartitionState {
    /// Healthy, running normally within configured fault & quota budgets.
    #[default]
    Active = 0,
    /// Experienced recoverable faults inside its anti-livelock budget.
    Degraded = 1,
    /// Executing a warm or cold restart transition.
    Restarting = 2,
    /// Escalated fail-closed after exhausting budget or fatal non-recoverable fault.
    Faulted = 3,
}

impl PartitionState {
    /// Returns a compact static label suitable for `/proc/kdebug`.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Degraded => "degraded",
            Self::Restarting => "restarting",
            Self::Faulted => "faulted",
        }
    }
}

/// Per-partition hardware QoS assignment (`M6.5d` `IA32_PQR_ASSOC`, `CAT_L3`, `MBA`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PartitionQosPolicy {
    /// Requested Class of Service ID (`CLOSID`).
    pub clos_id: u16,
    /// Resource Monitoring ID (`RMID`).
    pub rmid: u16,
    /// Desired L3 Cache Bitmask (`0` = hardware default / unpartitioned).
    pub l3_cbm_mask: u32,
    /// Desired Memory Bandwidth Allocation delay percent (`0` = unthrottled).
    pub mba_delay_pct: u16,
}

/// Per-partition fault-recovery & heap memory quota accounting (`RT-M4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionQuota {
    /// Maximum allowed heap bytes (`u64::MAX` = unbounded system quota).
    pub heap_limit_bytes: u64,
    /// Currently charged heap bytes for this partition.
    pub heap_used_bytes: u64,
    /// Cumulative bytes reclaimed across partition warm/cold restarts.
    pub heap_reclaimed_bytes: u64,
}

impl Default for PartitionQuota {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl PartitionQuota {
    /// Creates an unbounded quota (used by the system root partition).
    #[inline]
    pub const fn unbounded() -> Self {
        Self {
            heap_limit_bytes: u64::MAX,
            heap_used_bytes: 0,
            heap_reclaimed_bytes: 0,
        }
    }

    /// Creates a bounded partition quota with limit `heap_limit_bytes`.
    #[inline]
    pub const fn bounded(heap_limit_bytes: u64) -> Self {
        Self {
            heap_limit_bytes,
            heap_used_bytes: 0,
            heap_reclaimed_bytes: 0,
        }
    }

    /// Attempts to charge `bytes` against `heap_limit_bytes`.
    #[inline]
    pub fn try_charge(&mut self, bytes: u64) -> bool {
        let Some(next) = self.heap_used_bytes.checked_add(bytes) else {
            return false;
        };
        if next > self.heap_limit_bytes {
            return false;
        }
        self.heap_used_bytes = next;
        true
    }

    /// Reclaims all active heap charges (e.g. on `RestartPartition`).
    #[inline]
    pub fn reclaim_all(&mut self) -> u64 {
        let reclaimed = self.heap_used_bytes;
        self.heap_reclaimed_bytes = self.heap_reclaimed_bytes.saturating_add(reclaimed);
        self.heap_used_bytes = 0;
        reclaimed
    }
}

/// Cumulative Health Monitor telemetry recorded for a partition (`RT-M5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HealthStatus {
    /// Current lifecycle state.
    pub state: PartitionState,
    /// Total faults recovered via `SafeResumeCheckpoint` or `RestartPartition`.
    pub fault_recoveries: u64,
    /// Total faults that escalated fail-closed (budget exhausted or fatal).
    pub escalations: u64,
    /// Total warm partition restarts completed.
    pub warm_restarts: u64,
    /// Total cold partition restarts completed.
    pub cold_restarts: u64,
    /// Total QoS (`PQR_ASSOC`) policy updates applied to this partition.
    pub qos_updates: u64,
    /// Architectural trap/exception vector (or signal number) of last fault.
    pub last_fault_vector: u32,
    /// Faulting address (`CR2` / `FAR_EL1` / `RIP`) of last recorded fault.
    pub last_fault_addr: u64,
    /// Monotonic kernel uptime (ns) of the last state or fault transition.
    pub last_transition_ns: u64,
}

impl HealthStatus {
    /// Records an intra-budget fault recovery transition.
    #[inline]
    pub fn record_recovery(&mut self, vector: u32, fault_addr: u64, now_ns: u64) {
        self.state = PartitionState::Degraded;
        self.fault_recoveries = self.fault_recoveries.saturating_add(1);
        self.last_fault_vector = vector;
        self.last_fault_addr = fault_addr;
        self.last_transition_ns = now_ns;
    }

    /// Records a fail-closed escalation.
    #[inline]
    pub fn record_escalation(&mut self, vector: u32, fault_addr: u64, now_ns: u64) {
        self.state = PartitionState::Faulted;
        self.escalations = self.escalations.saturating_add(1);
        self.last_fault_vector = vector;
        self.last_fault_addr = fault_addr;
        self.last_transition_ns = now_ns;
    }

    /// Records a warm or cold restart transition, moving back to `Active`.
    #[inline]
    pub fn record_restart(&mut self, cold: bool, vector: u32, fault_addr: u64, now_ns: u64) {
        self.state = PartitionState::Restarting;
        self.fault_recoveries = self.fault_recoveries.saturating_add(1);
        if cold {
            self.cold_restarts = self.cold_restarts.saturating_add(1);
        } else {
            self.warm_restarts = self.warm_restarts.saturating_add(1);
        }
        self.last_fault_vector = vector;
        self.last_fault_addr = fault_addr;
        self.last_transition_ns = now_ns;
        self.state = PartitionState::Active;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_caps_and_quota_reclaim() {
        let attenuated = PartitionCaps::ROOT_ALL
            .attenuate(PartitionCaps::FAULT_RECOVERY | PartitionCaps::QOS_CONTROL);
        assert!(attenuated.contains(PartitionCaps::FAULT_RECOVERY));
        assert!(!attenuated.contains(PartitionCaps::ADMIN));

        let mut quota = PartitionQuota::bounded(4096);
        assert!(quota.try_charge(3072));
        assert!(!quota.try_charge(2048));
        assert_eq!(quota.reclaim_all(), 3072);
        assert_eq!(quota.heap_used_bytes, 0);
        assert_eq!(quota.heap_reclaimed_bytes, 3072);
        assert!(quota.try_charge(4096));
    }

    #[test]
    fn health_status_transitions() {
        let mut h = HealthStatus::default();
        assert_eq!(h.state, PartitionState::Active);
        h.record_recovery(14, 0x1000, 100);
        assert_eq!(h.state, PartitionState::Degraded);
        assert_eq!(h.fault_recoveries, 1);

        h.record_restart(false, 14, 0x2000, 200);
        assert_eq!(h.state, PartitionState::Active);
        assert_eq!(h.warm_restarts, 1);
        assert_eq!(h.cold_restarts, 0);

        h.record_escalation(13, 0xDEAD, 300);
        assert_eq!(h.state, PartitionState::Faulted);
        assert_eq!(h.escalations, 1);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_partition_caps_attenuation_never_amplifies() {
        let parent = PartitionCaps::from_bits_truncate(kani::any());
        let mask = PartitionCaps::from_bits_truncate(kani::any());
        let child = parent.attenuate(mask);
        assert!(parent.contains(child));
        assert!(mask.contains(child));
    }

    #[kani::proof]
    fn kani_partition_quota_bounded_and_reclaimable() {
        let limit: u64 = kani::any();
        let charge_a: u64 = kani::any();
        let charge_b: u64 = kani::any();
        let mut q = PartitionQuota::bounded(limit);

        if q.try_charge(charge_a) {
            assert!(q.heap_used_bytes <= limit);
        } else {
            assert_eq!(q.heap_used_bytes, 0);
        }

        let before = q.heap_used_bytes;
        if q.try_charge(charge_b) {
            assert!(q.heap_used_bytes <= limit);
            assert_eq!(q.heap_used_bytes, before + charge_b);
        } else {
            assert_eq!(q.heap_used_bytes, before);
        }

        let used = q.heap_used_bytes;
        let reclaimed = q.reclaim_all();
        assert_eq!(reclaimed, used);
        assert_eq!(q.heap_used_bytes, 0);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::atomic::{AtomicU32, Ordering};
    use loom::sync::{Arc, Mutex};
    use loom::thread;

    #[inline]
    const fn pack_qos(clos_id: u16, rmid: u16) -> u32 {
        ((clos_id as u32) << 16) | (rmid as u32)
    }

    #[inline]
    const fn unpack_qos(packed: u32) -> (u16, u16) {
        ((packed >> 16) as u16, (packed & 0xFFFF) as u16)
    }

    #[test]
    fn loom_partition_quota_concurrent_charge_and_reclaim() {
        loom::model(|| {
            let quota = Arc::new(Mutex::new(PartitionQuota::bounded(4096)));

            let q1 = Arc::clone(&quota);
            let t1 = thread::spawn(move || {
                let mut g = q1.lock().unwrap();
                let charged = g.try_charge(2048);
                assert!(g.heap_used_bytes <= g.heap_limit_bytes);
                charged
            });

            let q2 = Arc::clone(&quota);
            let t2 = thread::spawn(move || {
                let mut g = q2.lock().unwrap();
                let _ = g.try_charge(3072);
                assert!(g.heap_used_bytes <= g.heap_limit_bytes);
                let used = g.heap_used_bytes;
                assert_eq!(g.reclaim_all(), used);
                assert_eq!(g.heap_used_bytes, 0);
            });

            t1.join().unwrap();
            t2.join().unwrap();

            let mut g = quota.lock().unwrap();
            assert!(g.heap_used_bytes <= g.heap_limit_bytes);
            let _ = g.reclaim_all();
            assert_eq!(g.heap_used_bytes, 0);
        });
    }

    #[test]
    fn loom_partition_qos_packed_atomic_u32_parity() {
        loom::model(|| {
            let qos_packed = Arc::new(AtomicU32::new(pack_qos(1, 10)));

            let q_writer = Arc::clone(&qos_packed);
            let writer = thread::spawn(move || {
                q_writer.store(pack_qos(4, 42), Ordering::Release);
            });

            let observed = unpack_qos(qos_packed.load(Ordering::Acquire));
            assert!(observed == (1, 10) || observed == (4, 42));

            writer.join().unwrap();
            assert_eq!(unpack_qos(qos_packed.load(Ordering::Acquire)), (4, 42));
        });
    }
}
