//! AMD Energy Performance Preference (EPP) profiles and Linux `v7.4` Zen 6
//! client hybrid per-core-type overrides (`drivers/cpufreq/amd-pstate.c`).

/// Legacy AMD CPPC EPP value for `performance`.
pub const AMD_CPPC_EPP_LEGACY_PERFORMANCE: u8 = 0x00;
/// Legacy AMD CPPC EPP value for `balance_performance`.
pub const AMD_CPPC_EPP_LEGACY_BALANCE_PERFORMANCE: u8 = 0x80;
/// Legacy AMD CPPC EPP value for `balance_power`.
pub const AMD_CPPC_EPP_LEGACY_BALANCE_POWERSAVE: u8 = 0xBF;
/// Legacy AMD CPPC EPP value for `power`.
pub const AMD_CPPC_EPP_LEGACY_POWERSAVE: u8 = 0xFF;

/// Core topology type matching Linux `enum x86_topology_cpu_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdCpuCoreType {
    /// Non-hybrid / uniform CPU core.
    Any,
    /// Performance (P-core / classic Zen).
    Performance,
    /// Efficiency (E-core / dense Zen `c`).
    Efficiency,
    /// Low-power efficiency core (LP-E).
    LowPower,
}

/// Named EPP preference index matching Linux `enum energy_perf_value_index`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdEppIndex {
    /// Firmware/platform default (`0`).
    Default,
    /// Maximum performance (`"performance"`).
    Performance,
    /// Balanced favoring performance (`"balance_performance"`).
    BalancePerformance,
    /// Balanced favoring power saving (`"balance_power"`).
    BalancePower,
    /// Maximum power saving (`"power"`).
    Power,
    /// Explicit numeric EPP (`"custom"`).
    Custom,
    /// Linux `v7.4` dynamic EPP mode (`"dynamic"`).
    Dynamic,
}

impl AmdEppIndex {
    /// Parses a Linux sysfs `energy_performance_preference` string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "default" => Some(Self::Default),
            "performance" => Some(Self::Performance),
            "balance_performance" => Some(Self::BalancePerformance),
            "balance_power" => Some(Self::BalancePower),
            "power" => Some(Self::Power),
            "custom" => Some(Self::Custom),
            "dynamic" => Some(Self::Dynamic),
            _ => None,
        }
    }

    /// Returns the canonical sysfs preference name.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Performance => "performance",
            Self::BalancePerformance => "balance_performance",
            Self::BalancePower => "balance_power",
            Self::Power => "power",
            Self::Custom => "custom",
            Self::Dynamic => "dynamic",
        }
    }
}

/// Numeric EPP values for the four named preferences.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdEppValues {
    /// Value for `"performance"`.
    pub performance: u8,
    /// Value for `"balance_performance"`.
    pub balance_performance: u8,
    /// Value for `"balance_power"`.
    pub balance_power: u8,
    /// Value for `"power"`.
    pub power: u8,
}

impl AmdEppValues {
    /// Resolves a named preference into a raw EPP byte (`None` for `Custom`/`Dynamic`).
    #[inline]
    pub const fn resolve(self, index: AmdEppIndex) -> Option<u8> {
        match index {
            AmdEppIndex::Default => Some(0),
            AmdEppIndex::Performance => Some(self.performance),
            AmdEppIndex::BalancePerformance => Some(self.balance_performance),
            AmdEppIndex::BalancePower => Some(self.balance_power),
            AmdEppIndex::Power => Some(self.power),
            AmdEppIndex::Custom | AmdEppIndex::Dynamic => None,
        }
    }

    /// Returns `true` when values are non-decreasing from performance to power.
    #[inline]
    pub const fn is_monotonic(self) -> bool {
        self.performance <= self.balance_performance
            && self.balance_performance <= self.balance_power
            && self.balance_power <= self.power
    }
}

/// Per-core-type EPP overrides for a hybrid SoC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdEppSoc {
    /// Values for `Performance` cores.
    pub performance_core: AmdEppValues,
    /// Values for `Efficiency` cores.
    pub efficiency_core: AmdEppValues,
    /// Values for `LowPower` cores.
    pub low_power_core: AmdEppValues,
}

/// Legacy EPP defaults used on non-hybrid platforms (including Zen 5 9950X3D).
pub const LEGACY_EPP_VALUES: AmdEppValues = AmdEppValues {
    performance: AMD_CPPC_EPP_LEGACY_PERFORMANCE,
    balance_performance: AMD_CPPC_EPP_LEGACY_BALANCE_PERFORMANCE,
    balance_power: AMD_CPPC_EPP_LEGACY_BALANCE_POWERSAVE,
    power: AMD_CPPC_EPP_LEGACY_POWERSAVE,
};

/// Exact Linux `v7.4` `epp_soc_zen6_client` table (`drivers/cpufreq/amd-pstate.c`).
pub const ZEN6_CLIENT_EPP: AmdEppSoc = AmdEppSoc {
    performance_core: AmdEppValues {
        performance: 25,
        balance_performance: 51,
        balance_power: 64,
        power: 115,
    },
    efficiency_core: AmdEppValues {
        performance: 25,
        balance_performance: 51,
        balance_power: 64,
        power: 115,
    },
    low_power_core: AmdEppValues {
        performance: 25,
        balance_performance: 64,
        balance_power: 64,
        power: 64,
    },
};

/// Returns `true` when `(family, model)` matches Linux `v7.4`'s
/// `amd_pstate_epp_soc_ids[]` Zen 6 client hybrid entries (`Family 0x1A`).
#[inline]
pub const fn is_zen6_client_hybrid(family: u8, model: u8) -> bool {
    family == 0x1A && matches!(model, 0x80 | 0x81 | 0x84 | 0x85 | 0xE0)
}

/// Returns the effective [`AmdEppValues`] row for `(family, model, core_type)`.
#[inline]
pub const fn epp_values_for_soc(family: u8, model: u8, core_type: AmdCpuCoreType) -> AmdEppValues {
    if is_zen6_client_hybrid(family, model) {
        match core_type {
            AmdCpuCoreType::Performance => ZEN6_CLIENT_EPP.performance_core,
            AmdCpuCoreType::Efficiency => ZEN6_CLIENT_EPP.efficiency_core,
            AmdCpuCoreType::LowPower => ZEN6_CLIENT_EPP.low_power_core,
            AmdCpuCoreType::Any => LEGACY_EPP_VALUES,
        }
    } else {
        LEGACY_EPP_VALUES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zen6_client_hybrid_and_legacy_epp_tables() {
        assert!(LEGACY_EPP_VALUES.is_monotonic());
        assert!(ZEN6_CLIENT_EPP.performance_core.is_monotonic());
        assert!(ZEN6_CLIENT_EPP.efficiency_core.is_monotonic());
        assert!(ZEN6_CLIENT_EPP.low_power_core.is_monotonic());

        // Zen 5 desktop (e.g. Ryzen 9 9950X3D, Family 0x1A model 0x44) uses legacy defaults.
        assert!(!is_zen6_client_hybrid(0x1A, 0x44));
        assert_eq!(
            epp_values_for_soc(0x1A, 0x44, AmdCpuCoreType::Performance),
            LEGACY_EPP_VALUES
        );

        // Zen 6 client models match Linux v7.4 `amd_pstate_epp_soc_ids[]`.
        for model in [0x80u8, 0x81, 0x84, 0x85, 0xE0] {
            assert!(is_zen6_client_hybrid(0x1A, model));
        }
        assert_eq!(
            epp_values_for_soc(0x1A, 0x80, AmdCpuCoreType::LowPower).resolve(AmdEppIndex::Power),
            Some(64)
        );
        assert_eq!(
            epp_values_for_soc(0x1A, 0x80, AmdCpuCoreType::Performance)
                .resolve(AmdEppIndex::Dynamic),
            None
        );
        assert_eq!(AmdEppIndex::parse("dynamic"), Some(AmdEppIndex::Dynamic));
        assert_eq!(AmdEppIndex::parse("unknown"), None);
    }
}
