//! `AMDI0101` 3D V-Cache Performance Optimizer, `AMDI0112` PMF ACPI ID, and
//! Collaborative Asymmetric Scheduling (CAS) core ranking.
//!
//! Reference: Linux `v7.4` `drivers/platform/x86/amd/x3d_vcache.c` and
//! `drivers/platform/x86/amd/pmf/core.c`.

/// ACPI HID for AMD 3D V-Cache Performance Optimizer (`AMDI0101`).
pub const AMDI0101_ACPI_HID: &str = "AMDI0101";
/// ACPI HID for Linux `v7.4` AMD Platform Management Framework (`AMDI0112`).
pub const AMDI0112_ACPI_HID: &str = "AMDI0112";

/// `_DSM` revision ID for `AMDI0101`.
pub const X3D_DSM_REVISION_ID: u64 = 0;
/// `_DSM` function index for switching 3D V-Cache mode (`DSM_SET_X3D_MODE`).
pub const X3D_DSM_SET_MODE: u64 = 1;

/// Little-endian GUID bytes for `AMDI0101` `_DSM`:
/// `dff8e55f-bcfd-46fb-ba0a-efd0450f34ee`.
pub const X3D_DSM_GUID_BYTES: [u8; 16] = [
    0x5F, 0xE5, 0xF8, 0xDF, 0xFD, 0xBC, 0xFB, 0x46, 0xBA, 0x0A, 0xEF, 0xD0, 0x45, 0x0F, 0x34, 0xEE,
];

/// Bonus applied in `cas_effective_rank` to the preferred CCD under `AMDI0101`.
pub const CAS_X3D_MODE_BIAS: u16 = 256;

/// Mode exported by `AMDI0101` `amd_x3d_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdX3dMode {
    /// Favor high-frequency CCD (`0`, `"frequency"` — Linux default).
    Frequency = 0,
    /// Favor 3D V-Cache CCD (`1`, `"cache"`).
    Cache = 1,
}

impl AmdX3dMode {
    /// Parses `"frequency"` or `"cache"`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "frequency" => Some(Self::Frequency),
            "cache" => Some(Self::Cache),
            _ => None,
        }
    }

    /// Returns the canonical sysfs string.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Frequency => "frequency",
            Self::Cache => "cache",
        }
    }

    /// Returns the raw integer passed to `_DSM` function `DSM_SET_X3D_MODE`.
    #[inline]
    pub const fn dsm_value(self) -> u64 {
        self as u64
    }
}

/// Per-core metadata consumed by Collaborative Asymmetric Scheduling (CAS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CasCoreInfo {
    /// Logical CPU index.
    pub cpu_id: u16,
    /// Raw preferred-core ranking from `MSR_AMD_CPPC_CAP1.highest_perf`.
    pub prefcore_ranking: u8,
    /// `true` when this core belongs to a CCD equipped with stacked 3D V-Cache.
    pub has_vcache: bool,
    /// `true` when this core is currently online and eligible for scheduling.
    pub online: bool,
}

/// Computes the effective CAS ranking for `core` under `x3d_mode`.
///
/// Offline cores return `0`. Online cores on the mode-preferred CCD receive
/// `CAS_X3D_MODE_BIAS` (`256`), guaranteeing clean CCD separation above the
/// `0..=255` `prefcore_ranking` range while preserving intra-CCD ranking.
#[inline]
pub const fn cas_effective_rank(core: CasCoreInfo, x3d_mode: AmdX3dMode) -> u16 {
    if !core.online {
        return 0;
    }
    let favored = match x3d_mode {
        AmdX3dMode::Cache => core.has_vcache,
        AmdX3dMode::Frequency => !core.has_vcache,
    };
    let bias = if favored { CAS_X3D_MODE_BIAS } else { 0 };
    bias.saturating_add(core.prefcore_ranking as u16)
}

/// Picks the highest-ranked eligible core for `x3d_mode`, breaking ties by
/// lowest `cpu_id` for determinism.
pub fn select_preferred_core(cores: &[CasCoreInfo], x3d_mode: AmdX3dMode) -> Option<u16> {
    let mut best: Option<(u16, u16)> = None; // (cpu_id, rank)
    for &c in cores {
        if !c.online {
            continue;
        }
        let rank = cas_effective_rank(c, x3d_mode);
        let replace = match best {
            None => true,
            Some((best_cpu, best_rank)) => {
                rank > best_rank || (rank == best_rank && c.cpu_id < best_cpu)
            }
        };
        if replace {
            best = Some((c.cpu_id, rank));
        }
    }
    best.map(|(cpu, _)| cpu)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amdi0101_mode_and_9950x3d_cas_selection() {
        assert_eq!(AmdX3dMode::parse("frequency"), Some(AmdX3dMode::Frequency));
        assert_eq!(AmdX3dMode::parse("cache"), Some(AmdX3dMode::Cache));
        assert_eq!(AmdX3dMode::parse("invalid"), None);
        assert_eq!(AmdX3dMode::Frequency.dsm_value(), 0);
        assert_eq!(AmdX3dMode::Cache.dsm_value(), 1);

        // Model Ryzen 9 9950X3D: CCD0 has 3D V-Cache, CCD1 has higher peak frequency.
        let cores = [
            CasCoreInfo {
                cpu_id: 0,
                prefcore_ranking: 185,
                has_vcache: true,
                online: true,
            },
            CasCoreInfo {
                cpu_id: 1,
                prefcore_ranking: 196,
                has_vcache: true,
                online: true,
            },
            CasCoreInfo {
                cpu_id: 8,
                prefcore_ranking: 236,
                has_vcache: false,
                online: true,
            },
            CasCoreInfo {
                cpu_id: 9,
                prefcore_ranking: 240,
                has_vcache: false,
                online: false, // offline core must never be chosen
            },
        ];
        assert_eq!(
            select_preferred_core(&cores, AmdX3dMode::Frequency),
            Some(8)
        );
        assert_eq!(select_preferred_core(&cores, AmdX3dMode::Cache), Some(1));
    }
}
