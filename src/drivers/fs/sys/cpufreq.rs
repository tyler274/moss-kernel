//! Pure-safe sysfs handlers for `/sys/devices/system/cpu/cpuN/cpufreq/*` and
//! `/sys/bus/platform/drivers/amd_x3d_vcache/AMDI0101:00/amd_x3d_mode` (`DAB-533`).

#![forbid(unsafe_code)]

use alloc::{format, string::String, sync::Arc};
use libkernel::error::{KernelError, Result};
use libkernel_fs_sys::SysfsAttrOps;
use libkernel_sched_policy::uclamp::{
    AVAILABLE_EPPS, AVAILABLE_GOVERNORS, AmdX3dMode, CpufreqPolicyState,
};

use crate::{
    arch::{Arch, ArchImpl},
    sync::SpinLock,
};

const DEFAULT_MIN_FREQ_KHZ: u32 = 600_000;
const DEFAULT_MAX_FREQ_KHZ: u32 = 5_700_000;

static X3D_MODE: SpinLock<AmdX3dMode> = SpinLock::new(AmdX3dMode::Frequency);

struct X3dModeAttr;

impl SysfsAttrOps for X3dModeAttr {
    fn mode(&self) -> u16 {
        0o644
    }

    fn read(&self) -> Result<String> {
        let mode = *X3D_MODE.lock_save_irq();
        Ok(format!("{}\n", mode.as_str()))
    }

    fn write(&self, raw: &str) -> Result<()> {
        let mode = AmdX3dMode::parse(raw).map_err(|_| KernelError::InvalidValue)?;
        *X3D_MODE.lock_save_irq() = mode;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum CpufreqAttrKind {
    ScalingGovernor,
    ScalingAvailableGovernors,
    ScalingMinFreq,
    ScalingMaxFreq,
    ScalingCurFreq,
    CpuinfoMinFreq,
    CpuinfoMaxFreq,
    Epp,
    AvailableEpps,
    AffectedCpus,
    RelatedCpus,
}

struct CpufreqAttr {
    cpu: usize,
    policy: Arc<SpinLock<CpufreqPolicyState>>,
    kind: CpufreqAttrKind,
}

impl SysfsAttrOps for CpufreqAttr {
    fn mode(&self) -> u16 {
        match self.kind {
            CpufreqAttrKind::ScalingGovernor
            | CpufreqAttrKind::ScalingMinFreq
            | CpufreqAttrKind::ScalingMaxFreq
            | CpufreqAttrKind::Epp => 0o644,
            _ => 0o444,
        }
    }

    fn read(&self) -> Result<String> {
        let p = self.policy.lock_save_irq();
        Ok(match self.kind {
            CpufreqAttrKind::ScalingGovernor => format!("{}\n", p.governor()),
            CpufreqAttrKind::ScalingAvailableGovernors => format!("{AVAILABLE_GOVERNORS}\n"),
            CpufreqAttrKind::ScalingMinFreq => format!("{}\n", p.scaling_min_freq),
            CpufreqAttrKind::ScalingMaxFreq => format!("{}\n", p.scaling_max_freq),
            CpufreqAttrKind::ScalingCurFreq => format!("{}\n", p.scaling_cur_freq),
            CpufreqAttrKind::CpuinfoMinFreq => format!("{}\n", p.cpuinfo_min_freq),
            CpufreqAttrKind::CpuinfoMaxFreq => format!("{}\n", p.cpuinfo_max_freq),
            CpufreqAttrKind::Epp => format!("{}\n", p.epp()),
            CpufreqAttrKind::AvailableEpps => format!("{AVAILABLE_EPPS}\n"),
            CpufreqAttrKind::AffectedCpus | CpufreqAttrKind::RelatedCpus => {
                format!("{}\n", self.cpu)
            }
        })
    }

    fn write(&self, raw: &str) -> Result<()> {
        let mut p = self.policy.lock_save_irq();
        match self.kind {
            CpufreqAttrKind::ScalingGovernor => {
                p.set_governor(raw).map_err(|_| KernelError::InvalidValue)
            }
            CpufreqAttrKind::ScalingMinFreq => {
                let khz = raw
                    .trim_ascii()
                    .parse::<u32>()
                    .map_err(|_| KernelError::InvalidValue)?;
                p.set_scaling_min_freq(khz)
                    .map_err(|_| KernelError::InvalidValue)
            }
            CpufreqAttrKind::ScalingMaxFreq => {
                let khz = raw
                    .trim_ascii()
                    .parse::<u32>()
                    .map_err(|_| KernelError::InvalidValue)?;
                p.set_scaling_max_freq(khz)
                    .map_err(|_| KernelError::InvalidValue)
            }
            CpufreqAttrKind::Epp => p.set_epp(raw).map_err(|_| KernelError::InvalidValue),
            _ => Err(KernelError::Fs(
                libkernel::error::FsError::ReadOnlyFilesystem,
            )),
        }
    }
}

/// Registers default per-CPU `cpufreq` sysfs attributes and `amd_x3d_mode`.
pub(super) fn register_default_sysfs() {
    let cpu_count = ArchImpl::cpu_count().max(1);
    const ATTRS: &[(&str, CpufreqAttrKind)] = &[
        ("scaling_governor", CpufreqAttrKind::ScalingGovernor),
        (
            "scaling_available_governors",
            CpufreqAttrKind::ScalingAvailableGovernors,
        ),
        ("scaling_min_freq", CpufreqAttrKind::ScalingMinFreq),
        ("scaling_max_freq", CpufreqAttrKind::ScalingMaxFreq),
        ("scaling_cur_freq", CpufreqAttrKind::ScalingCurFreq),
        ("cpuinfo_min_freq", CpufreqAttrKind::CpuinfoMinFreq),
        ("cpuinfo_max_freq", CpufreqAttrKind::CpuinfoMaxFreq),
        ("energy_performance_preference", CpufreqAttrKind::Epp),
        (
            "energy_performance_available_preferences",
            CpufreqAttrKind::AvailableEpps,
        ),
        ("affected_cpus", CpufreqAttrKind::AffectedCpus),
        ("related_cpus", CpufreqAttrKind::RelatedCpus),
    ];

    for cpu in 0..cpu_count {
        let cpu_name = format!("cpu{cpu}");
        let policy = Arc::new(SpinLock::new(CpufreqPolicyState::new(
            DEFAULT_MIN_FREQ_KHZ,
            DEFAULT_MAX_FREQ_KHZ,
        )));
        for &(name, kind) in ATTRS {
            let _ = super::register_device_attr(
                &["system", "cpu", cpu_name.as_str(), "cpufreq", name],
                Arc::new(CpufreqAttr {
                    cpu,
                    policy: Arc::clone(&policy),
                    kind,
                }),
            );
        }
    }

    let _ = super::register_bus_attr(
        &[
            "platform",
            "drivers",
            "amd_x3d_vcache",
            "AMDI0101:00",
            "amd_x3d_mode",
        ],
        Arc::new(X3dModeAttr),
    );
}
