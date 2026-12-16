//! Concurrent vCPU state and NPT memory-slot generation coordination.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

const STATE_SHIFT: u32 = 60;
const STATE_MASK: u64 = 0b11 << STATE_SHIFT;
const GEN_MASK: u64 = (1u64 << STATE_SHIFT) - 1;

/// Execution lifecycle state of a single KVM vCPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VcpuState {
    /// Idle / ready to enter `KVM_RUN`.
    Idle = 0,
    /// Actively executing inside `VMRUN`.
    Running = 1,
    /// Halted (`HLT`) waiting for interrupt injection.
    Halted = 2,
    /// Destroyed / torn down.
    Stopped = 3,
}

impl VcpuState {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Idle,
            1 => Self::Running,
            2 => Self::Halted,
            3 => Self::Stopped,
            _ => unreachable!("invalid VcpuState"),
        }
    }
}

#[inline]
const fn pack(state: VcpuState, epoch: u64) -> u64 {
    ((state as u64) << STATE_SHIFT) | (epoch & GEN_MASK)
}

#[inline]
fn unpack(raw: u64) -> (VcpuState, u64) {
    (
        VcpuState::from_u8(((raw & STATE_MASK) >> STATE_SHIFT) as u8),
        raw & GEN_MASK,
    )
}

/// Atomic vCPU run-state & NPT slot generation coordinator.
///
/// Packs `(VcpuState, npt_gen)` into a single `AtomicU64` so a concurrent
/// `bump_npt_and_kick` racing with `exit_guest(true, observed_gen)` can never
/// strand a vCPU in `Halted` with a missed NPT update.
pub struct VcpuRunCoordinator {
    packed: AtomicU64,
}

impl VcpuRunCoordinator {
    /// Creates a new `VcpuRunCoordinator` in `Idle` state at generation `1`.
    pub fn new() -> Self {
        Self {
            packed: AtomicU64::new(pack(VcpuState::Idle, 1)),
        }
    }

    /// Loads current `VcpuState`.
    pub fn state(&self) -> VcpuState {
        unpack(self.packed.load(Ordering::Acquire)).0
    }

    /// Loads current NPT generation.
    pub fn npt_generation(&self) -> u64 {
        unpack(self.packed.load(Ordering::Acquire)).1
    }

    /// Transitions `Idle -> Running` and returns the observed NPT generation.
    pub fn try_enter_guest(&self) -> Option<u64> {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let (st, epoch) = unpack(cur);
            if st != VcpuState::Idle {
                return None;
            }
            let next = pack(VcpuState::Running, epoch);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Exits guest execution (`Running -> Halted` only if `npt_gen == observed_gen`,
    /// otherwise `Running -> Idle` so no concurrent NPT kick is lost).
    pub fn exit_guest(&self, halted: bool, observed_gen: u64) {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let (st, epoch) = unpack(cur);
            if st != VcpuState::Running {
                return;
            }
            let next_state = if halted && epoch == observed_gen {
                VcpuState::Halted
            } else {
                VcpuState::Idle
            };
            let next = pack(next_state, epoch);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Publishes an NPT slot update by bumping `npt_gen` and waking a `Halted` vCPU.
    pub fn bump_npt_and_kick(&self) -> u64 {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let (st, epoch) = unpack(cur);
            let next_gen = (epoch + 1) & GEN_MASK;
            let next_state = if st == VcpuState::Halted {
                VcpuState::Idle
            } else {
                st
            };
            let next = pack(next_state, next_gen);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_gen,
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Default for VcpuRunCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

const NESTED_ACTIVE_BIT: u64 = 1 << 63;
const NESTED_FLUSH_BIT: u64 = 1 << 62;
const NESTED_EPOCH_MASK: u64 = (1u64 << 62) - 1;

/// Atomic coordinator synchronizing L0 NPT invalidations with nested L2
/// `VMRUN` entries and `ShadowNptTable` TLB flushes.
///
/// Packs `(l2_active, pending_flush, l0_epoch)` into a single `AtomicU64` so
/// a concurrent `invalidate_l0_mapping()` can never race silently across an L2
/// entry/exit transition without either forcing a TLB flush on entry or
/// reporting staleness on exit.
pub struct NestedTlbCoordinator {
    packed: AtomicU64,
}

impl NestedTlbCoordinator {
    /// Creates a new `NestedTlbCoordinator` at epoch `1` with no pending flush.
    #[must_use]
    pub fn new() -> Self {
        Self {
            packed: AtomicU64::new(1),
        }
    }

    /// Attempts to enter L2 guest mode (`l2_active: false -> true`).
    ///
    /// Atomically clears and returns `pending_flush` along with the observed
    /// `l0_epoch`, or returns `None` if L2 is already active.
    pub fn try_enter_l2(&self) -> Option<(u64, bool)> {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            if (cur & NESTED_ACTIVE_BIT) != 0 {
                return None;
            }
            let epoch = cur & NESTED_EPOCH_MASK;
            let need_flush = (cur & NESTED_FLUSH_BIT) != 0;
            let next = NESTED_ACTIVE_BIT | epoch;
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some((epoch, need_flush)),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Exits L2 guest mode (`l2_active: true -> false`).
    ///
    /// Returns `true` if `l0_epoch` advanced during L2 execution (requiring a
    /// `ShadowNptTable::sync_with_l0` before the next nested `VMRUN`).
    pub fn exit_l2(&self, observed_l0_epoch: u64) -> bool {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            if (cur & NESTED_ACTIVE_BIT) == 0 {
                return false;
            }
            let epoch = cur & NESTED_EPOCH_MASK;
            let flush_bit = cur & NESTED_FLUSH_BIT;
            let next = flush_bit | epoch;
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return epoch != observed_l0_epoch,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Publishes an L0 NPT mapping change, bumping `l0_epoch` and marking a
    /// mandatory TLB flush (`pending_flush = true`).
    pub fn invalidate_l0_mapping(&self) -> u64 {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let active_bit = cur & NESTED_ACTIVE_BIT;
            let next_epoch = ((cur & NESTED_EPOCH_MASK) + 1) & NESTED_EPOCH_MASK;
            let next = active_bit | NESTED_FLUSH_BIT | next_epoch;
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_epoch,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns `true` if a shadow TLB flush is pending.
    pub fn pending_flush(&self) -> bool {
        (self.packed.load(Ordering::Acquire) & NESTED_FLUSH_BIT) != 0
    }

    /// Returns `true` if L2 is currently executing.
    pub fn l2_active(&self) -> bool {
        (self.packed.load(Ordering::Acquire) & NESTED_ACTIVE_BIT) != 0
    }

    /// Returns the current L0 epoch.
    pub fn l0_epoch(&self) -> u64 {
        self.packed.load(Ordering::Acquire) & NESTED_EPOCH_MASK
    }
}

impl Default for NestedTlbCoordinator {
    fn default() -> Self {
        Self::new()
    }
}
