//! ARMv8.4 Activity Monitors Unit (AMU) sysreg encodings and FIE scale model.
//!
//! System register encodings match Linux `v7.4` `arch/arm64/include/asm/sysreg.h`.

/// Default scheduler capacity scale (`SCHED_CAPACITY_SCALE = 1 << 10`).
pub const SCHED_CAPACITY_SCALE: u64 = 1024;

/// Packs an AArch64 `MRS`/`MSR` system register coordinate `(op0, op1, CRn, CRm, op2)`.
#[must_use]
pub const fn sys_reg(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
    ((op0 & 0x3) << 19)
        | ((op1 & 0x7) << 16)
        | ((crn & 0xF) << 12)
        | ((crm & 0xF) << 8)
        | ((op2 & 0x7) << 5)
}

/// `SYS_AMCR_EL0` (`sys_reg(3, 3, 13, 2, 0)`).
pub const SYS_AMCR_EL0: u32 = sys_reg(3, 3, 13, 2, 0);
/// `SYS_AMCFGR_EL0` (`sys_reg(3, 3, 13, 2, 1)`).
pub const SYS_AMCFGR_EL0: u32 = sys_reg(3, 3, 13, 2, 1);
/// `SYS_AMCGCR_EL0` (`sys_reg(3, 3, 13, 2, 2)`).
pub const SYS_AMCGCR_EL0: u32 = sys_reg(3, 3, 13, 2, 2);
/// `SYS_AMUSERENR_EL0` (`sys_reg(3, 3, 13, 2, 3)`).
pub const SYS_AMUSERENR_EL0: u32 = sys_reg(3, 3, 13, 2, 3);
/// `SYS_AMCNTENCLR0_EL0` (`sys_reg(3, 3, 13, 2, 4)`).
pub const SYS_AMCNTENCLR0_EL0: u32 = sys_reg(3, 3, 13, 2, 4);
/// `SYS_AMCNTENSET0_EL0` (`sys_reg(3, 3, 13, 2, 5)`).
pub const SYS_AMCNTENSET0_EL0: u32 = sys_reg(3, 3, 13, 2, 5);
/// `SYS_AMEVCNTR0_CORE_EL0` (group 0, counter 0).
pub const SYS_AMEVCNTR0_CORE_EL0: u32 = sys_reg(3, 3, 13, 4, 0);
/// `SYS_AMEVCNTR0_CONST_EL0` (group 0, counter 1).
pub const SYS_AMEVCNTR0_CONST_EL0: u32 = sys_reg(3, 3, 13, 4, 1);
/// `SYS_AMEVCNTR0_INST_RET_EL0` (group 0, counter 2).
pub const SYS_AMEVCNTR0_INST_RET_EL0: u32 = sys_reg(3, 3, 13, 4, 2);
/// `SYS_AMEVCNTR0_MEM_STALL` (group 0, counter 3).
pub const SYS_AMEVCNTR0_MEM_STALL: u32 = sys_reg(3, 3, 13, 4, 3);
/// `SYS_CNTFRQ_EL0` (`sys_reg(3, 3, 14, 0, 0)`).
pub const SYS_CNTFRQ_EL0: u32 = sys_reg(3, 3, 14, 0, 0);

/// Snapshot of fixed architected AMU group-0 counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AmuSample {
    /// Core clock cycles (`AMEVCNTR0_CORE_EL0`).
    pub core_cycles: u64,
    /// Constant reference cycles (`AMEVCNTR0_CONST_EL0`).
    pub const_cycles: u64,
}

/// Frequency Invariance Engine (FIE) state driven by AMU counter deltas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmuFieState {
    prev: AmuSample,
    has_prev: bool,
    /// Precomputed scaling ratio `(SCHED_CAPACITY_SCALE * const_freq_khz) / max_freq_khz`.
    ratio_scale: u64,
    last_freq_scale: u64,
}

impl AmuFieState {
    /// Creates a new AMU FIE tracker for a core with `const_freq_khz` reference
    /// clock and `max_freq_khz` peak frequency. Returns `None` if `max_freq_khz == 0`.
    #[must_use]
    pub const fn new(const_freq_khz: u64, max_freq_khz: u64) -> Option<Self> {
        if const_freq_khz == 0 || max_freq_khz == 0 {
            return None;
        }
        let ratio =
            ((SCHED_CAPACITY_SCALE as u128) * (const_freq_khz as u128)) / (max_freq_khz as u128);
        if ratio == 0 || ratio > u64::MAX as u128 {
            return None;
        }
        Some(Self {
            prev: AmuSample {
                core_cycles: 0,
                const_cycles: 0,
            },
            has_prev: false,
            ratio_scale: ratio as u64,
            last_freq_scale: SCHED_CAPACITY_SCALE,
        })
    }

    /// Returns the most recently computed `arch_freq_scale` in `0..=SCHED_CAPACITY_SCALE`.
    #[must_use]
    pub const fn last_freq_scale(&self) -> u64 {
        self.last_freq_scale
    }

    /// Updates the FIE state with a new [`AmuSample`] and returns the new
    /// normalized frequency scale in `0..=SCHED_CAPACITY_SCALE`.
    pub fn update(&mut self, sample: AmuSample) -> u64 {
        if !self.has_prev {
            self.prev = sample;
            self.has_prev = true;
            return self.last_freq_scale;
        }
        let d_core = sample.core_cycles.wrapping_sub(self.prev.core_cycles);
        let d_const = sample.const_cycles.wrapping_sub(self.prev.const_cycles);
        self.prev = sample;
        if d_core == 0 || d_const == 0 {
            return self.last_freq_scale;
        }
        let raw = ((d_core as u128) * (self.ratio_scale as u128)) / (d_const as u128);
        let clamped = if raw > SCHED_CAPACITY_SCALE as u128 {
            SCHED_CAPACITY_SCALE
        } else {
            raw as u64
        };
        self.last_freq_scale = clamped;
        clamped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amu_sysreg_and_fie_scale() {
        assert_eq!(SYS_AMEVCNTR0_CORE_EL0, sys_reg(3, 3, 13, 4, 0));
        assert_eq!(SYS_AMEVCNTR0_CONST_EL0, sys_reg(3, 3, 13, 4, 1));
        assert_eq!(AmuFieState::new(0, 3_000_000), None);
        // 1 GHz const clock, 2 GHz max core -> ratio_scale = 512.
        let mut fie = AmuFieState::new(1_000_000, 2_000_000).unwrap();
        assert_eq!(
            fie.update(AmuSample {
                core_cycles: 100,
                const_cycles: 100
            }),
            SCHED_CAPACITY_SCALE
        );
        // Core running at 1 GHz (d_core == d_const) -> scale 512 (50%).
        assert_eq!(
            fie.update(AmuSample {
                core_cycles: 1100,
                const_cycles: 1100
            }),
            512
        );
        // Core running at 2 GHz (d_core == 2 * d_const) -> scale 1024 (100%).
        assert_eq!(
            fie.update(AmuSample {
                core_cycles: 3100,
                const_cycles: 2100
            }),
            1024
        );
    }
}
