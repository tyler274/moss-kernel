//! Pure `#![no_std]` RAII `KernelFpuGuard` ownership state machine (`M6.5a`).
//!
//! Core kernel code compiles soft-float (`-sse,-avx`). Any in-kernel SIMD
//! routine (e.g., ZFS AVX-512 Fletcher4/BLAKE3/AES-GCM) MUST execute inside a
//! [`KernelFpuGuard`] which enforces:
//! - **Hard-IRQ rejection**: returns `Err(KernelFpuDenied::InHardIrq)` so
//!   callers cleanly fall back to scalar code without touching SIMD registers.
//! - **Non-nesting**: returns `Err(KernelFpuDenied::Nested)` if a guard is
//!   already active on this CPU.
//! - **Preemption disabling**: increments `preempt_count` on entry and
//!   decrements it identically on `Drop` (zero leak).
//! - **Zero stale kernel SIMD state**: `Drop` always zeroizes kernel SIMD
//!   registers (`VZEROUPPER` / ZMM wipe) and restores the saved user FPU state
//!   before re-enabling preemption.

/// Reason a [`KernelFpuGuard`] acquisition was denied (caller must use scalar fallback).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelFpuDenied {
    /// Currently executing in hard-IRQ context; SIMD use is forbidden.
    InHardIrq,
    /// A `KernelFpuGuard` is already active on this CPU (nesting forbidden).
    Nested,
    /// Preemption counter would overflow.
    PreemptOverflow,
}

/// Per-CPU FPU ownership state tracked by [`KernelFpuGuard`].
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuFpuState {
    pub preempt_count: u32,
    pub in_hard_irq: bool,
    pub kernel_fpu_active: bool,
    pub user_state_saved: bool,
    pub dirty_simd_regs: bool,
}

/// Linear token returned by [`CpuFpuState::try_begin`] and consumed by
/// [`CpuFpuState::end`].
#[derive(Debug, PartialEq, Eq)]
pub struct KernelFpuToken {
    _private: (),
}

impl CpuFpuState {
    /// Creates a clean initial per-CPU FPU state.
    pub const fn new() -> Self {
        Self {
            preempt_count: 0,
            in_hard_irq: false,
            kernel_fpu_active: false,
            user_state_saved: false,
            dirty_simd_regs: false,
        }
    }

    /// Attempts to enter a kernel FPU/SIMD section on the current CPU.
    pub fn try_begin(&mut self) -> Result<KernelFpuToken, KernelFpuDenied> {
        if self.in_hard_irq {
            return Err(KernelFpuDenied::InHardIrq);
        }
        if self.kernel_fpu_active {
            return Err(KernelFpuDenied::Nested);
        }
        let next_preempt = self
            .preempt_count
            .checked_add(1)
            .ok_or(KernelFpuDenied::PreemptOverflow)?;

        self.preempt_count = next_preempt;
        self.kernel_fpu_active = true;
        self.user_state_saved = true;
        self.dirty_simd_regs = true;

        Ok(KernelFpuToken { _private: () })
    }

    /// Exits a kernel FPU/SIMD section, restoring preemption count and
    /// clearing dirty/active flags.
    pub fn end(&mut self, _token: KernelFpuToken) {
        debug_assert!(self.kernel_fpu_active);
        debug_assert!(self.user_state_saved);
        debug_assert!(self.preempt_count > 0);

        self.dirty_simd_regs = false;
        self.user_state_saved = false;
        self.kernel_fpu_active = false;
        self.preempt_count = self.preempt_count.saturating_sub(1);
    }

    /// Returns `true` if returning to Ring 3 is safe (no active kernel FPU
    /// guard and no stale kernel SIMD register contents).
    #[inline]
    pub const fn is_clean_for_user_return(&self) -> bool {
        !self.kernel_fpu_active && !self.dirty_simd_regs
    }
}

/// Architecture hooks invoked by [`KernelFpuGuard`] on entry and drop.
pub trait KernelFpuOps {
    /// Saves the current user FPU/SIMD register state (`XSAVES`/`XSAVE`/`FXSAVE`).
    fn save_user_state(&mut self);
    /// Zeroizes kernel SIMD registers (`VZEROUPPER`/ZMM clear) and restores
    /// the previously saved user FPU/SIMD state (`XRSTORS`/`XRSTOR`/`FXRSTOR`).
    fn zeroize_and_restore_user_state(&mut self);
}

/// RAII guard for bounded in-kernel SIMD execution.
pub struct KernelFpuGuard<'a, Ops: KernelFpuOps> {
    state: &'a mut CpuFpuState,
    ops: &'a mut Ops,
    token: Option<KernelFpuToken>,
}

impl<'a, Ops: KernelFpuOps> KernelFpuGuard<'a, Ops> {
    /// Attempts to acquire kernel FPU ownership. On failure (hard IRQ or
    /// nesting), neither `state` nor `ops` is mutated and the caller must use
    /// its scalar fallback.
    pub fn try_new(state: &'a mut CpuFpuState, ops: &'a mut Ops) -> Result<Self, KernelFpuDenied> {
        let token = state.try_begin()?;
        ops.save_user_state();
        Ok(Self {
            state,
            ops,
            token: Some(token),
        })
    }
}

impl<Ops: KernelFpuOps> Drop for KernelFpuGuard<'_, Ops> {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.ops.zeroize_and_restore_user_state();
            self.state.end(token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockOps {
        saves: u32,
        restores: u32,
    }

    impl KernelFpuOps for MockOps {
        fn save_user_state(&mut self) {
            self.saves += 1;
        }
        fn zeroize_and_restore_user_state(&mut self) {
            self.restores += 1;
        }
    }

    #[test]
    fn guard_raii_lifecycle_and_rejections() {
        let mut state = CpuFpuState::new();
        let mut ops = MockOps::default();

        // Hard IRQ rejected without mutating state or ops.
        state.in_hard_irq = true;
        assert_eq!(
            KernelFpuGuard::try_new(&mut state, &mut ops).err(),
            Some(KernelFpuDenied::InHardIrq)
        );
        assert_eq!(state.preempt_count, 0);
        assert_eq!(ops.saves, 0);
        state.in_hard_irq = false;

        // Normal acquire + RAII drop.
        {
            let guard = KernelFpuGuard::try_new(&mut state, &mut ops).expect("acquire");
            assert_eq!(guard.ops.saves, 1);
            assert_eq!(guard.ops.restores, 0);
        }
        assert!(state.is_clean_for_user_return());
        assert_eq!(state.preempt_count, 0);
        assert_eq!(ops.restores, 1);

        // Nested token rejection directly on state.
        let tok = state.try_begin().expect("first");
        assert_eq!(state.try_begin(), Err(KernelFpuDenied::Nested));
        assert_eq!(state.preempt_count, 1);
        state.end(tok);
        assert!(state.is_clean_for_user_return());
        assert_eq!(state.preempt_count, 0);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    struct CountOps {
        saves: u32,
        restores: u32,
    }

    impl KernelFpuOps for CountOps {
        fn save_user_state(&mut self) {
            self.saves = self.saves.wrapping_add(1);
        }
        fn zeroize_and_restore_user_state(&mut self) {
            self.restores = self.restores.wrapping_add(1);
        }
    }

    #[kani::proof]
    fn kani_fpu_guard_rejects_hard_irq_and_nesting() {
        let init_preempt: u32 = kani::any();
        kani::assume(init_preempt < u32::MAX - 4);

        let mut state = CpuFpuState {
            preempt_count: init_preempt,
            in_hard_irq: true,
            kernel_fpu_active: false,
            user_state_saved: false,
            dirty_simd_regs: false,
        };
        let mut ops = CountOps {
            saves: 0,
            restores: 0,
        };

        assert!(KernelFpuGuard::try_new(&mut state, &mut ops).is_err());
        assert_eq!(state.preempt_count, init_preempt);
        assert_eq!(ops.saves, 0);
        assert!(state.is_clean_for_user_return());

        // Non-nesting check.
        state.in_hard_irq = false;
        let tok = state.try_begin().unwrap();
        assert_eq!(state.try_begin(), Err(KernelFpuDenied::Nested));
        assert_eq!(state.preempt_count, init_preempt + 1);
        state.end(tok);
        assert_eq!(state.preempt_count, init_preempt);
        assert!(state.is_clean_for_user_return());
    }

    #[kani::proof]
    fn kani_fpu_guard_drop_restores_preempt_and_clears_dirty() {
        let init_preempt: u32 = kani::any();
        kani::assume(init_preempt < u32::MAX - 2);

        let mut state = CpuFpuState {
            preempt_count: init_preempt,
            in_hard_irq: false,
            kernel_fpu_active: false,
            user_state_saved: false,
            dirty_simd_regs: false,
        };
        let mut ops = CountOps {
            saves: 0,
            restores: 0,
        };

        {
            let _guard = KernelFpuGuard::try_new(&mut state, &mut ops).unwrap();
        }

        assert_eq!(state.preempt_count, init_preempt);
        assert_eq!(ops.saves, 1);
        assert_eq!(ops.restores, 1);
        assert!(state.is_clean_for_user_return());
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_fpu_guard_repeated_cycles_zero_leak() {
        let cycles: u8 = kani::any();
        kani::assume(cycles <= 4);

        let mut state = CpuFpuState::new();
        let mut ops = CountOps {
            saves: 0,
            restores: 0,
        };

        for _ in 0..cycles {
            let _guard = KernelFpuGuard::try_new(&mut state, &mut ops).unwrap();
        }

        assert_eq!(state.preempt_count, 0);
        assert_eq!(ops.saves, cycles as u32);
        assert_eq!(ops.restores, cycles as u32);
        assert!(state.is_clean_for_user_return());
    }
}
