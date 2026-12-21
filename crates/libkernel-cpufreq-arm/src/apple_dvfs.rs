//! Apple Silicon CPU cluster DVFS register profile.
//!
//! Register offsets, masks, shifts, and timebase match Linux `v7.4`
//! `drivers/cpufreq/apple-soc-cpufreq.c`.

/// DVFS command register offset.
pub const APPLE_DVFS_CMD: usize = 0x20;
/// `APPLE_DVFS_CMD_BUSY` (`BIT(31)`).
pub const APPLE_DVFS_CMD_BUSY: u64 = 1 << 31;
/// `APPLE_DVFS_CMD_SET` (`BIT(25)`).
pub const APPLE_DVFS_CMD_SET: u64 = 1 << 25;
/// `APPLE_DVFS_CMD_PS1_S5L8960X` (`GENMASK(24, 22)`).
pub const APPLE_DVFS_CMD_PS1_S5L8960X_MASK: u64 = 0x7 << 22;
/// `APPLE_DVFS_CMD_PS2` (`GENMASK(15, 12)`).
pub const APPLE_DVFS_CMD_PS2_MASK: u64 = 0xF << 12;
/// `APPLE_DVFS_CMD_PS1` (`GENMASK(4, 0)`).
pub const APPLE_DVFS_CMD_PS1_MASK: u64 = 0x1F;

/// Last frequency change timestamp register (24 MHz timebase).
pub const APPLE_DVFS_LAST_CHG_TIME: usize = 0x38;
/// Apple SoC DVFS reference timebase frequency (24 MHz).
pub const APPLE_DVFS_TIMEBASE_HZ: u64 = 24_000_000;

/// DVFS status register offset.
pub const APPLE_DVFS_STATUS: usize = 0x50;
/// PLL status register offset.
pub const APPLE_DVFS_PLL_STATUS: usize = 0xC0;
/// PLL multiplier/divider register offset.
pub const APPLE_DVFS_PLL_FACTOR: usize = 0xC8;
/// Base clock frequency documented for Apple DVFS PLLs (12 MHz).
pub const APPLE_DVFS_PLL_BASE_KHZ: u64 = 12_000;

/// Supported Apple SoC DVFS register layouts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppleSocVariant {
    /// `apple,s5l8960x-cluster-cpufreq` (`max_pstate = 7`).
    S5l8960x,
    /// `apple,t8103-cluster-cpufreq` (M1, `max_pstate = 15`, `has_ps2 = true`).
    T8103,
    /// `apple,t8112-cluster-cpufreq` (M2+, `max_pstate = 31`).
    T8112,
    /// Fallback layout (`max_pstate = 15`, `cur_pstate_mask = 0`).
    Default,
}

/// Hardware layout descriptor mirroring `struct apple_soc_cpufreq_info`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppleDvfsProfile {
    /// Whether `PS2` field is programmed in `APPLE_DVFS_CMD`.
    pub has_ps2: bool,
    /// Maximum supported P-state index.
    pub max_pstate: u64,
    /// Current P-state mask in `APPLE_DVFS_STATUS` (`0` = fallback).
    pub cur_pstate_mask: u64,
    /// Current P-state bit shift in `APPLE_DVFS_STATUS`.
    pub cur_pstate_shift: u32,
    /// Target P-state mask in `APPLE_DVFS_STATUS`.
    pub tgt_pstate_mask: u64,
    /// `PS1` mask in `APPLE_DVFS_CMD`.
    pub ps1_mask: u64,
    /// `PS1` bit shift in `APPLE_DVFS_CMD`.
    pub ps1_shift: u32,
}

impl AppleDvfsProfile {
    /// Returns the exact profile matching `variant` in Linux `v7.4`.
    #[must_use]
    pub const fn for_variant(variant: AppleSocVariant) -> Self {
        match variant {
            AppleSocVariant::S5l8960x => Self {
                has_ps2: false,
                max_pstate: 7,
                cur_pstate_mask: 0x7 << 3,
                cur_pstate_shift: 3,
                tgt_pstate_mask: 0x7,
                ps1_mask: APPLE_DVFS_CMD_PS1_S5L8960X_MASK,
                ps1_shift: 22,
            },
            AppleSocVariant::T8103 => Self {
                has_ps2: true,
                max_pstate: 15,
                cur_pstate_mask: 0xF << 4,
                cur_pstate_shift: 4,
                tgt_pstate_mask: 0xF,
                ps1_mask: APPLE_DVFS_CMD_PS1_MASK,
                ps1_shift: 0,
            },
            AppleSocVariant::T8112 => Self {
                has_ps2: false,
                max_pstate: 31,
                cur_pstate_mask: 0x1F << 5,
                cur_pstate_shift: 5,
                tgt_pstate_mask: 0x1F,
                ps1_mask: APPLE_DVFS_CMD_PS1_MASK,
                ps1_shift: 0,
            },
            AppleSocVariant::Default => Self {
                has_ps2: false,
                max_pstate: 15,
                cur_pstate_mask: 0,
                cur_pstate_shift: 0,
                tgt_pstate_mask: 0,
                ps1_mask: APPLE_DVFS_CMD_PS1_MASK,
                ps1_shift: 0,
            },
        }
    }

    /// Encodes an `APPLE_DVFS_CMD` write requesting `pstate`, returning `None`
    /// if `pstate > self.max_pstate`.
    #[must_use]
    pub const fn encode_cmd(self, pstate: u64) -> Option<u64> {
        if pstate > self.max_pstate {
            return None;
        }
        let mut cmd = APPLE_DVFS_CMD_SET | ((pstate << self.ps1_shift) & self.ps1_mask);
        if self.has_ps2 {
            cmd |= (pstate << 12) & APPLE_DVFS_CMD_PS2_MASK;
        }
        Some(cmd)
    }

    /// Returns `true` if `APPLE_DVFS_CMD_BUSY` is asserted.
    #[must_use]
    pub const fn is_busy(cmd_reg: u64) -> bool {
        (cmd_reg & APPLE_DVFS_CMD_BUSY) != 0
    }

    /// Decodes current active P-state from `APPLE_DVFS_STATUS`.
    #[must_use]
    pub const fn decode_cur_pstate(self, status_reg: u64) -> Option<u64> {
        if self.cur_pstate_mask == 0 {
            return None;
        }
        Some((status_reg & self.cur_pstate_mask) >> self.cur_pstate_shift)
    }

    /// Decodes target P-state from `APPLE_DVFS_STATUS`.
    #[must_use]
    pub const fn decode_tgt_pstate(self, status_reg: u64) -> Option<u64> {
        if self.tgt_pstate_mask == 0 {
            return None;
        }
        Some(status_reg & self.tgt_pstate_mask)
    }

    /// Decodes `APPLE_DVFS_PLL_FACTOR` (`mult: bits 31..16`, `div: bits 15..0`,
    /// effective divisor `div + 1`) into frequency in kHz.
    #[must_use]
    pub const fn pll_freq_khz(pll_factor: u32) -> u64 {
        let mult = ((pll_factor >> 16) & 0xFFFF) as u64;
        let div = (pll_factor & 0xFFFF) as u64;
        (APPLE_DVFS_PLL_BASE_KHZ * mult) / (div + 1)
    }

    /// Computes elapsed microseconds between two 24 MHz `APPLE_DVFS_LAST_CHG_TIME` samples.
    #[must_use]
    pub const fn elapsed_us(prev_ticks: u64, cur_ticks: u64) -> u64 {
        let dt = cur_ticks.wrapping_sub(prev_ticks);
        dt / (APPLE_DVFS_TIMEBASE_HZ / 1_000_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_dvfs_profiles_and_pll() {
        let t8103 = AppleDvfsProfile::for_variant(AppleSocVariant::T8103);
        let cmd = t8103.encode_cmd(10).unwrap();
        assert_eq!(cmd & APPLE_DVFS_CMD_SET, APPLE_DVFS_CMD_SET);
        assert_eq!(cmd & APPLE_DVFS_CMD_PS1_MASK, 10);
        assert_eq!((cmd & APPLE_DVFS_CMD_PS2_MASK) >> 12, 10);
        assert_eq!(t8103.encode_cmd(16), None);
        assert_eq!(t8103.decode_cur_pstate((10 << 4) | 12), Some(10));
        assert_eq!(t8103.decode_tgt_pstate((10 << 4) | 12), Some(12));

        let t8112 = AppleDvfsProfile::for_variant(AppleSocVariant::T8112);
        let cmd2 = t8112.encode_cmd(25).unwrap();
        assert_eq!(cmd2 & APPLE_DVFS_CMD_PS2_MASK, 0);
        assert_eq!(t8112.decode_cur_pstate((25 << 5) | 20), Some(25));
        assert_eq!(t8112.decode_tgt_pstate((25 << 5) | 20), Some(20));

        // mult=200, div=0 -> 12_000 * 200 / 1 = 2_400_000 kHz.
        assert_eq!(AppleDvfsProfile::pll_freq_khz(200 << 16), 2_400_000);
        assert_eq!(AppleDvfsProfile::elapsed_us(100, 340), 10);
        assert!(AppleDvfsProfile::is_busy(APPLE_DVFS_CMD_BUSY));
    }
}
