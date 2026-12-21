//! `Moss-RT` hard-RT determinism lock for asymmetric/firmware-assisted
//! schedulers and governors (`M6.10`, `DAB-535`).
//!
//! Enforces three strict invariants whenever cores are reserved in
//! `rt_isolated_cpu_mask`:
//! 1. **Fixed OPP pinning**: isolated RT cores lock to a single non-zero
//!    frequency (`min_khz == max_khz == pinned_khz`). Any dynamic DVFS / EPP /
//!    CPPC / HWP / SCMI / RPMI OPP change targeting an isolated core is
//!    rejected fail-closed with [`RtAsymLockError::RtCoreLocked`].
//! 2. **HFI / thermal IRQ masking outside RT cores**: hardware feedback
//!    interface (Intel HFI / AMD `amd-hfi`) and thermal notification interrupts
//!    are strictly masked off `rt_isolated_cpu_mask`
//!    (`(irq_mask & rt_isolated_mask) == 0`).
//! 3. **Non-RT migration isolation**: best-effort / asymmetric / EAS task
//!    migrations onto isolated RT cores are rejected fail-closed while locked.
//!
//! General-purpose cores (`online_cpu_mask & !rt_isolated_cpu_mask`) remain
//! completely unrestricted for dynamic scaling and feedback interrupts.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Errors returned by [`RtDeterminismLock`] validation and enforcement gates.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtAsymLockError {
    /// Requested `rt_isolated_mask` is empty when engaging the lock.
    EmptyRtMask,
    /// `rt_isolated_mask` includes a bit not present in `online_cpu_mask`.
    OfflineCoreInRtMask,
    /// CPU index is outside the 64-bit mask width (`>= 64`).
    CoreOutOfRange,
    /// Requested fixed OPP frequency is zero.
    ZeroOppFrequency,
    /// OPP range is inverted (`min_khz > max_khz`).
    InvalidOppRange,
    /// An isolated RT core requires a fixed OPP (`min_khz == max_khz`).
    NotFixedOpp,
    /// Target mask intersects locked `rt_isolated_cpu_mask`.
    RtCoreLocked,
    /// HFI or thermal IRQ target mask intersects `rt_isolated_cpu_mask`.
    RtCoreTargeted,
}

#[cfg(verus_keep_ghost)]
verus! {
    proof fn lemma_mask_outside_rt_disjoint(
        requested_mask: u64,
        rt_isolated_mask: u64,
        online_cpu_mask: u64,
    )
        ensures
            ((requested_mask & online_cpu_mask & !rt_isolated_mask) & rt_isolated_mask) == 0u64,
            ((requested_mask & online_cpu_mask & !rt_isolated_mask) & !online_cpu_mask) == 0u64,
            ((requested_mask & online_cpu_mask) & !online_cpu_mask) == 0u64,
    {
        assert(((requested_mask & online_cpu_mask & !rt_isolated_mask) & rt_isolated_mask) == 0u64) by (bit_vector);
        assert(((requested_mask & online_cpu_mask & !rt_isolated_mask) & !online_cpu_mask) == 0u64) by (bit_vector);
        assert(((requested_mask & online_cpu_mask) & !online_cpu_mask) == 0u64) by (bit_vector);
    }
}

/// Strips `rt_isolated_mask` and offline cores from a requested IRQ mask so
/// hardware feedback/thermal interrupts are delivered strictly outside RT cores.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret == (requested_mask & online_cpu_mask & !rt_isolated_mask),
        (ret & rt_isolated_mask) == 0u64,
        (ret & !online_cpu_mask) == 0u64,
))]
#[must_use]
pub const fn mask_irqs_outside_rt(
    requested_mask: u64,
    rt_isolated_mask: u64,
    online_cpu_mask: u64,
) -> u64 {
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_mask_outside_rt_disjoint(requested_mask, rt_isolated_mask, online_cpu_mask);
    }
    requested_mask & online_cpu_mask & !rt_isolated_mask
}

/// Hard-RT determinism lock state guarding `rt_isolated_cpu_mask`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtDeterminismLock {
    online_cpu_mask: u64,
    rt_isolated_mask: u64,
    pinned_opp_level: u32,
    pinned_khz: u32,
    hfi_irq_mask: u64,
    thermal_irq_mask: u64,
    locked: bool,
}

#[cfg(verus_keep_ghost)]
verus! {
    impl RtDeterminismLock {
        /// Ghost accessor for lock state.
        pub closed spec fn spec_locked(self) -> bool {
            self.locked
        }

        /// Ghost accessor for online CPU bitmask.
        pub closed spec fn spec_online_mask(self) -> u64 {
            self.online_cpu_mask
        }

        /// Ghost accessor for locked RT-isolated CPU bitmask.
        pub closed spec fn spec_rt_mask(self) -> u64 {
            self.rt_isolated_mask
        }

        /// Ghost accessor for pinned OPP level.
        pub closed spec fn spec_pinned_opp_level(self) -> u32 {
            self.pinned_opp_level
        }

        /// Ghost accessor for pinned frequency in kHz.
        pub closed spec fn spec_pinned_khz(self) -> u32 {
            self.pinned_khz
        }

        /// Ghost accessor for active HFI IRQ destination mask.
        pub closed spec fn spec_hfi_mask(self) -> u64 {
            self.hfi_irq_mask
        }

        /// Ghost accessor for active thermal IRQ destination mask.
        pub closed spec fn spec_thermal_mask(self) -> u64 {
            self.thermal_irq_mask
        }

        /// Ghost invariant mirroring [`Self::invariant_holds`].
        pub open spec fn spec_invariant_holds(self) -> bool {
            !self.spec_locked() || (
                self.spec_rt_mask() != 0u64
                    && (self.spec_rt_mask() & !self.spec_online_mask()) == 0u64
                    && self.spec_pinned_khz() > 0u32
                    && (self.spec_hfi_mask() & self.spec_rt_mask()) == 0u64
                    && (self.spec_thermal_mask() & self.spec_rt_mask()) == 0u64
                    && (self.spec_hfi_mask() & !self.spec_online_mask()) == 0u64
                    && (self.spec_thermal_mask() & !self.spec_online_mask()) == 0u64
            )
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl RtDeterminismLock {
    /// Creates an unlocked determinism guard over `online_cpu_mask`.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            !ret.spec_locked(),
            ret.spec_online_mask() == online_cpu_mask,
            ret.spec_rt_mask() == 0u64,
            ret.spec_pinned_opp_level() == 0u32,
            ret.spec_pinned_khz() == 0u32,
            ret.spec_hfi_mask() == 0u64,
            ret.spec_thermal_mask() == 0u64,
    ))]
    #[must_use]
    pub const fn unlocked(online_cpu_mask: u64) -> Self {
        Self {
            online_cpu_mask,
            rt_isolated_mask: 0,
            pinned_opp_level: 0,
            pinned_khz: 0,
            hfi_irq_mask: 0,
            thermal_irq_mask: 0,
            locked: false,
        }
    }

    /// Engages the determinism lock on `rt_isolated_mask` with fixed OPP
    /// `(pinned_opp_level, pinned_khz)` and masks HFI/thermal IRQs outside RT cores.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(s) =>
                    s.spec_locked()
                        && s.spec_online_mask() == online_cpu_mask
                        && s.spec_rt_mask() == rt_isolated_mask
                        && s.spec_rt_mask() != 0u64
                        && (s.spec_rt_mask() & !s.spec_online_mask()) == 0u64
                        && s.spec_pinned_opp_level() == pinned_opp_level
                        && s.spec_pinned_khz() == pinned_khz
                        && s.spec_pinned_khz() > 0u32
                        && (s.spec_hfi_mask() & s.spec_rt_mask()) == 0u64
                        && (s.spec_thermal_mask() & s.spec_rt_mask()) == 0u64
                        && (s.spec_hfi_mask() & !s.spec_online_mask()) == 0u64
                        && (s.spec_thermal_mask() & !s.spec_online_mask()) == 0u64
                        && s.spec_invariant_holds(),
                Err(RtAsymLockError::EmptyRtMask) => rt_isolated_mask == 0u64,
                Err(RtAsymLockError::OfflineCoreInRtMask) =>
                    rt_isolated_mask != 0u64 && (rt_isolated_mask & !online_cpu_mask) != 0u64,
                Err(RtAsymLockError::ZeroOppFrequency) =>
                    rt_isolated_mask != 0u64
                        && (rt_isolated_mask & !online_cpu_mask) == 0u64
                        && pinned_khz == 0u32,
                Err(_) => false,
            }
    ))]
    pub const fn engage(
        online_cpu_mask: u64,
        rt_isolated_mask: u64,
        pinned_opp_level: u32,
        pinned_khz: u32,
        requested_hfi_mask: u64,
        requested_thermal_mask: u64,
    ) -> Result<Self, RtAsymLockError> {
        if rt_isolated_mask == 0 {
            return Err(RtAsymLockError::EmptyRtMask);
        }
        if (rt_isolated_mask & !online_cpu_mask) != 0 {
            return Err(RtAsymLockError::OfflineCoreInRtMask);
        }
        if pinned_khz == 0 {
            return Err(RtAsymLockError::ZeroOppFrequency);
        }
        let hfi_irq_mask =
            mask_irqs_outside_rt(requested_hfi_mask, rt_isolated_mask, online_cpu_mask);
        let thermal_irq_mask =
            mask_irqs_outside_rt(requested_thermal_mask, rt_isolated_mask, online_cpu_mask);
        Ok(Self {
            online_cpu_mask,
            rt_isolated_mask,
            pinned_opp_level,
            pinned_khz,
            hfi_irq_mask,
            thermal_irq_mask,
            locked: true,
        })
    }

    /// Returns `true` when the determinism lock is engaged.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Returns the bitmask of online CPUs known to this guard.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[must_use]
    pub const fn online_cpu_mask(&self) -> u64 {
        self.online_cpu_mask
    }

    /// Returns the locked `rt_isolated_cpu_mask` (zero when unlocked).
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[must_use]
    pub const fn rt_isolated_mask(&self) -> u64 {
        if self.locked {
            self.rt_isolated_mask
        } else {
            0
        }
    }

    /// Returns the pinned `(opp_level, freq_khz)` while locked.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[must_use]
    pub const fn pinned_opp(&self) -> Option<(u32, u32)> {
        if self.locked {
            Some((self.pinned_opp_level, self.pinned_khz))
        } else {
            None
        }
    }

    /// Returns the active HFI IRQ destination mask (always disjoint from RT cores when locked).
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[must_use]
    pub const fn hfi_irq_mask(&self) -> u64 {
        self.hfi_irq_mask
    }

    /// Returns the active thermal IRQ destination mask (always disjoint from RT cores when locked).
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[must_use]
    pub const fn thermal_irq_mask(&self) -> u64 {
        self.thermal_irq_mask
    }

    /// Checks whether the lock's internal isolation invariants hold.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[must_use]
    pub const fn invariant_holds(&self) -> bool {
        if !self.locked {
            true
        } else {
            self.rt_isolated_mask != 0
                && (self.rt_isolated_mask & !self.online_cpu_mask) == 0
                && self.pinned_khz > 0
                && (self.hfi_irq_mask & self.rt_isolated_mask) == 0
                && (self.thermal_irq_mask & self.rt_isolated_mask) == 0
                && (self.hfi_irq_mask & !self.online_cpu_mask) == 0
                && (self.thermal_irq_mask & !self.online_cpu_mask) == 0
        }
    }

    /// Computes the safe HFI IRQ mask for `requested_mask`, stripping RT and offline cores when locked.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            self.spec_locked() ==> (ret & self.spec_rt_mask()) == 0u64,
            (ret & !self.spec_online_mask()) == 0u64,
    ))]
    #[must_use]
    pub const fn effective_hfi_mask(&self, requested_mask: u64) -> u64 {
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_mask_outside_rt_disjoint(requested_mask, self.rt_isolated_mask, self.online_cpu_mask);
        }
        if self.locked {
            mask_irqs_outside_rt(requested_mask, self.rt_isolated_mask, self.online_cpu_mask)
        } else {
            requested_mask & self.online_cpu_mask
        }
    }

    /// Computes the safe thermal IRQ mask for `requested_mask`, stripping RT and offline cores when locked.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            self.spec_locked() ==> (ret & self.spec_rt_mask()) == 0u64,
            (ret & !self.spec_online_mask()) == 0u64,
    ))]
    #[must_use]
    pub const fn effective_thermal_mask(&self, requested_mask: u64) -> u64 {
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_mask_outside_rt_disjoint(requested_mask, self.rt_isolated_mask, self.online_cpu_mask);
        }
        if self.locked {
            mask_irqs_outside_rt(requested_mask, self.rt_isolated_mask, self.online_cpu_mask)
        } else {
            requested_mask & self.online_cpu_mask
        }
    }

    /// Validates an OPP range change `[new_min_khz, new_max_khz]` on `cpu_mask`.
    ///
    /// Rejects inverted ranges globally, and rejects any non-fixed or mutating
    /// request touching a locked RT core. General-purpose cores outside
    /// `rt_isolated_mask` remain unconstrained.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(()) =>
                    new_min_khz <= new_max_khz
                        && (!self.spec_locked() || (cpu_mask & self.spec_rt_mask()) == 0u64),
                Err(RtAsymLockError::InvalidOppRange) => new_min_khz > new_max_khz,
                Err(RtAsymLockError::NotFixedOpp) =>
                    self.spec_locked()
                        && new_min_khz <= new_max_khz
                        && (cpu_mask & self.spec_rt_mask()) != 0u64
                        && new_min_khz != new_max_khz,
                Err(RtAsymLockError::RtCoreLocked) =>
                    self.spec_locked()
                        && new_min_khz <= new_max_khz
                        && (cpu_mask & self.spec_rt_mask()) != 0u64
                        && new_min_khz == new_max_khz,
                Err(_) => false,
            }
    ))]
    pub const fn check_opp_change(
        &self,
        cpu_mask: u64,
        new_min_khz: u32,
        new_max_khz: u32,
    ) -> Result<(), RtAsymLockError> {
        if new_min_khz > new_max_khz {
            return Err(RtAsymLockError::InvalidOppRange);
        }
        if self.locked && (cpu_mask & self.rt_isolated_mask) != 0 {
            if new_min_khz != new_max_khz {
                return Err(RtAsymLockError::NotFixedOpp);
            }
            return Err(RtAsymLockError::RtCoreLocked);
        }
        Ok(())
    }

    /// Validates an observed OPP snapshot `(min_khz, max_khz)` for `cpu`.
    ///
    /// Locked RT cores must observe `min_khz == max_khz == self.pinned_khz`.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(()) =>
                    cpu < 64u32
                        && min_khz <= max_khz
                        && (!self.spec_locked()
                            || ((self.spec_rt_mask() & (1u64 << cpu)) == 0u64)
                            || (min_khz == self.spec_pinned_khz() && max_khz == self.spec_pinned_khz())),
                Err(_) => true,
            }
    ))]
    pub const fn check_core_opp_snapshot(
        &self,
        cpu: u32,
        min_khz: u32,
        max_khz: u32,
    ) -> Result<(), RtAsymLockError> {
        if cpu >= 64 {
            return Err(RtAsymLockError::CoreOutOfRange);
        }
        if min_khz > max_khz {
            return Err(RtAsymLockError::InvalidOppRange);
        }
        if self.locked && (self.rt_isolated_mask & (1u64 << cpu)) != 0 {
            if min_khz != max_khz {
                return Err(RtAsymLockError::NotFixedOpp);
            }
            if min_khz != self.pinned_khz {
                return Err(RtAsymLockError::RtCoreLocked);
            }
        }
        Ok(())
    }

    /// Validates routing an HFI notification IRQ to `target_mask`.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(()) => !self.spec_locked() || (target_mask & self.spec_rt_mask()) == 0u64,
                Err(RtAsymLockError::RtCoreTargeted) =>
                    self.spec_locked() && (target_mask & self.spec_rt_mask()) != 0u64,
                Err(_) => false,
            }
    ))]
    pub const fn check_hfi_irq_route(&self, target_mask: u64) -> Result<(), RtAsymLockError> {
        if self.locked && (target_mask & self.rt_isolated_mask) != 0 {
            return Err(RtAsymLockError::RtCoreTargeted);
        }
        Ok(())
    }

    /// Validates routing a thermal notification IRQ to `target_mask`.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(()) => !self.spec_locked() || (target_mask & self.spec_rt_mask()) == 0u64,
                Err(RtAsymLockError::RtCoreTargeted) =>
                    self.spec_locked() && (target_mask & self.spec_rt_mask()) != 0u64,
                Err(_) => false,
            }
    ))]
    pub const fn check_thermal_irq_route(&self, target_mask: u64) -> Result<(), RtAsymLockError> {
        if self.locked && (target_mask & self.rt_isolated_mask) != 0 {
            return Err(RtAsymLockError::RtCoreTargeted);
        }
        Ok(())
    }

    /// Validates migrating a task onto `dst_cpu`.
    ///
    /// Non-RT tasks (`is_hard_rt_task == false`) may never migrate onto a locked
    /// RT-isolated core.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(()) =>
                    dst_cpu < 64u32
                        && (!self.spec_locked()
                            || is_hard_rt_task
                            || (self.spec_rt_mask() & (1u64 << dst_cpu)) == 0u64),
                Err(RtAsymLockError::CoreOutOfRange) => dst_cpu >= 64u32,
                Err(RtAsymLockError::RtCoreLocked) =>
                    dst_cpu < 64u32
                        && self.spec_locked()
                        && !is_hard_rt_task
                        && (self.spec_rt_mask() & (1u64 << dst_cpu)) != 0u64,
                Err(_) => false,
            }
    ))]
    pub const fn check_task_migration(
        &self,
        dst_cpu: u32,
        is_hard_rt_task: bool,
    ) -> Result<(), RtAsymLockError> {
        if dst_cpu >= 64 {
            return Err(RtAsymLockError::CoreOutOfRange);
        }
        if self.locked && !is_hard_rt_task && (self.rt_isolated_mask & (1u64 << dst_cpu)) != 0 {
            return Err(RtAsymLockError::RtCoreLocked);
        }
        Ok(())
    }

    /// Updates `rt_isolated_mask` atomically while locked, re-masking HFI and
    /// thermal IRQs so isolation disjointness continues to hold.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires
            self.spec_invariant_holds(),
        ensures
            match ret {
                Ok(next) =>
                    next.spec_online_mask() == self.spec_online_mask()
                        && next.spec_locked() == self.spec_locked()
                        && (!next.spec_locked() || (
                            next.spec_rt_mask() == new_rt_mask
                                && next.spec_rt_mask() != 0u64
                                && (next.spec_rt_mask() & !next.spec_online_mask()) == 0u64
                                && next.spec_pinned_opp_level() == self.spec_pinned_opp_level()
                                && next.spec_pinned_khz() == self.spec_pinned_khz()
                                && (next.spec_hfi_mask() & next.spec_rt_mask()) == 0u64
                                && (next.spec_thermal_mask() & next.spec_rt_mask()) == 0u64
                                && (next.spec_hfi_mask() & !next.spec_online_mask()) == 0u64
                                && (next.spec_thermal_mask() & !next.spec_online_mask()) == 0u64
                                && next.spec_invariant_holds()
                        )),
                Err(RtAsymLockError::EmptyRtMask) => new_rt_mask == 0u64,
                Err(RtAsymLockError::OfflineCoreInRtMask) =>
                    new_rt_mask != 0u64 && (new_rt_mask & !self.spec_online_mask()) != 0u64,
                Err(_) => false,
            }
    ))]
    pub const fn with_rt_mask(self, new_rt_mask: u64) -> Result<Self, RtAsymLockError> {
        if new_rt_mask == 0 {
            return Err(RtAsymLockError::EmptyRtMask);
        }
        if (new_rt_mask & !self.online_cpu_mask) != 0 {
            return Err(RtAsymLockError::OfflineCoreInRtMask);
        }
        if !self.locked {
            return Ok(self);
        }
        Ok(Self {
            online_cpu_mask: self.online_cpu_mask,
            rt_isolated_mask: new_rt_mask,
            pinned_opp_level: self.pinned_opp_level,
            pinned_khz: self.pinned_khz,
            hfi_irq_mask: mask_irqs_outside_rt(
                self.hfi_irq_mask,
                new_rt_mask,
                self.online_cpu_mask,
            ),
            thermal_irq_mask: mask_irqs_outside_rt(
                self.thermal_irq_mask,
                new_rt_mask,
                self.online_cpu_mask,
            ),
            locked: true,
        })
    }

    /// Disengages the determinism lock, restoring full GP flexibility.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            !ret.spec_locked(),
            ret.spec_online_mask() == self.spec_online_mask(),
            ret.spec_rt_mask() == 0u64,
            ret.spec_pinned_opp_level() == 0u32,
            ret.spec_pinned_khz() == 0u32,
    ))]
    #[must_use]
    pub const fn disengaged(self) -> Self {
        Self::unlocked(self.online_cpu_mask)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engage_pins_opp_and_masks_hfi_and_thermal_irqs_outside_rt() {
        let online = 0b1111_1111u64;
        let rt_mask = 0b0000_1100u64;
        let lock =
            RtDeterminismLock::engage(online, rt_mask, 7, 4_200_000, 0xFFFF, 0x00FF).unwrap();

        assert!(lock.is_locked());
        assert!(lock.invariant_holds());
        assert_eq!(lock.online_cpu_mask(), online);
        assert_eq!(lock.rt_isolated_mask(), rt_mask);
        assert_eq!(lock.pinned_opp(), Some((7, 4_200_000)));
        assert_eq!(lock.hfi_irq_mask(), 0b1111_0011);
        assert_eq!(lock.thermal_irq_mask(), 0b1111_0011);
        assert_eq!(lock.effective_hfi_mask(0xFFFF), 0b1111_0011);
        assert_eq!(lock.effective_thermal_mask(0x00FF), 0b1111_0011);

        // GP cores outside rt_isolated_mask remain unrestricted.
        assert_eq!(
            lock.check_opp_change(0b0000_0011, 800_000, 5_700_000),
            Ok(())
        );
        assert_eq!(lock.check_hfi_irq_route(0b1111_0011), Ok(()));
        assert_eq!(lock.check_thermal_irq_route(0b0001_0000), Ok(()));
        assert_eq!(lock.check_task_migration(0, false), Ok(()));
        assert_eq!(lock.check_core_opp_snapshot(0, 800_000, 5_700_000), Ok(()));

        // RT cores fail closed on OPP mutation, HFI/thermal IRQs, and non-RT migration.
        assert_eq!(
            lock.check_opp_change(0b0000_0100, 3_000_000, 5_000_000),
            Err(RtAsymLockError::NotFixedOpp)
        );
        assert_eq!(
            lock.check_opp_change(0b0000_1000, 4_200_000, 4_200_000),
            Err(RtAsymLockError::RtCoreLocked)
        );
        assert_eq!(
            lock.check_opp_change(0b0000_0001, 5_000_000, 4_000_000),
            Err(RtAsymLockError::InvalidOppRange)
        );
        assert_eq!(
            lock.check_hfi_irq_route(0b0000_0101),
            Err(RtAsymLockError::RtCoreTargeted)
        );
        assert_eq!(
            lock.check_thermal_irq_route(0b0000_1000),
            Err(RtAsymLockError::RtCoreTargeted)
        );
        assert_eq!(
            lock.check_task_migration(2, false),
            Err(RtAsymLockError::RtCoreLocked)
        );
        assert_eq!(lock.check_task_migration(2, true), Ok(()));
        assert_eq!(
            lock.check_task_migration(64, true),
            Err(RtAsymLockError::CoreOutOfRange)
        );

        // Snapshot validation requires exact pinned frequency on locked RT cores.
        assert_eq!(
            lock.check_core_opp_snapshot(2, 4_200_000, 4_200_000),
            Ok(())
        );
        assert_eq!(
            lock.check_core_opp_snapshot(2, 3_800_000, 4_200_000),
            Err(RtAsymLockError::NotFixedOpp)
        );
        assert_eq!(
            lock.check_core_opp_snapshot(2, 3_800_000, 3_800_000),
            Err(RtAsymLockError::RtCoreLocked)
        );
    }

    #[test]
    fn engage_rejects_invalid_masks_and_zero_opp() {
        assert_eq!(
            RtDeterminismLock::engage(0b1111, 0, 1, 2_000_000, 0b1111, 0b1111),
            Err(RtAsymLockError::EmptyRtMask)
        );
        assert_eq!(
            RtDeterminismLock::engage(0b0011, 0b0100, 1, 2_000_000, 0b0011, 0b0011),
            Err(RtAsymLockError::OfflineCoreInRtMask)
        );
        assert_eq!(
            RtDeterminismLock::engage(0b1111, 0b0010, 1, 0, 0b1111, 0b1111),
            Err(RtAsymLockError::ZeroOppFrequency)
        );
    }

    #[test]
    fn update_mask_remasks_irqs_and_disengage_unlocks() {
        let lock = RtDeterminismLock::engage(0b1111, 0b0010, 5, 3_600_000, 0b1111, 0b1111).unwrap();
        assert_eq!(lock.hfi_irq_mask(), 0b1101);
        assert_eq!(lock.thermal_irq_mask(), 0b1101);

        let updated = lock.with_rt_mask(0b0110).unwrap();
        assert!(updated.invariant_holds());
        assert_eq!(updated.rt_isolated_mask(), 0b0110);
        assert_eq!(updated.hfi_irq_mask(), 0b1001);
        assert_eq!(updated.thermal_irq_mask(), 0b1001);
        assert_eq!(updated.with_rt_mask(0), Err(RtAsymLockError::EmptyRtMask));
        assert_eq!(
            updated.with_rt_mask(0b1_0000),
            Err(RtAsymLockError::OfflineCoreInRtMask)
        );

        let unlocked = updated.disengaged();
        assert!(!unlocked.is_locked());
        assert!(unlocked.invariant_holds());
        assert_eq!(unlocked.rt_isolated_mask(), 0);
        assert_eq!(unlocked.pinned_opp(), None);
        assert_eq!(
            unlocked.check_opp_change(0b0110, 800_000, 5_000_000),
            Ok(())
        );
        assert_eq!(unlocked.check_hfi_irq_route(0b0110), Ok(()));
        assert_eq!(unlocked.check_thermal_irq_route(0b0110), Ok(()));
        assert_eq!(unlocked.check_task_migration(2, false), Ok(()));
    }
}
