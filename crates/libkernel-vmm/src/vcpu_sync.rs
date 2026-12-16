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
