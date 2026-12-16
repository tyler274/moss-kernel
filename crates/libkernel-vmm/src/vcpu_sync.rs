//! Concurrent vCPU state and NPT memory-slot generation coordination.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, AtomicU64, Ordering};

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

/// Atomic vCPU run-state & NPT slot generation coordinator.
pub struct VcpuRunCoordinator {
    state: AtomicU8,
    npt_gen: AtomicU64,
}

impl VcpuRunCoordinator {
    /// Creates a new `VcpuRunCoordinator` in `Idle` state at generation `1`.
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(VcpuState::Idle as u8),
            npt_gen: AtomicU64::new(1),
        }
    }

    /// Loads current `VcpuState`.
    pub fn state(&self) -> VcpuState {
        VcpuState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Loads current NPT generation.
    pub fn npt_generation(&self) -> u64 {
        self.npt_gen.load(Ordering::Acquire)
    }

    /// Transitions `Idle -> Running` and returns the observed NPT generation.
    pub fn try_enter_guest(&self) -> Option<u64> {
        self.state
            .compare_exchange(
                VcpuState::Idle as u8,
                VcpuState::Running as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()?;
        Some(self.npt_gen.load(Ordering::Acquire))
    }

    /// Exits guest execution (`Running -> Idle` or `Halted`).
    pub fn exit_guest(&self, halted: bool) {
        let next = if halted {
            VcpuState::Halted as u8
        } else {
            VcpuState::Idle as u8
        };
        let _ = self.state.compare_exchange(
            VcpuState::Running as u8,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// Publishes an NPT slot update by bumping `npt_gen` and waking a `Halted` vCPU.
    pub fn bump_npt_and_kick(&self) -> u64 {
        let next = self.npt_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.state.compare_exchange(
            VcpuState::Halted as u8,
            VcpuState::Idle as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        next
    }
}

impl Default for VcpuRunCoordinator {
    fn default() -> Self {
        Self::new()
    }
}
