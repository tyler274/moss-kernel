//! Kernel pointer scrubbing (`kptr_restrict`) and x86_64/Zen 5 CPU
//! exploit-mitigation policy decoding.

/// Linux `/proc/sys/kernel/kptr_restrict` policy level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KptrRestrict {
    /// `0`: kernel addresses exposed unfiltered.
    Off = 0,
    /// `1`: kernel addresses zeroed unless caller holds `CAP_SYSLOG`.
    CapSyslogOnly = 1,
    /// `2`: kernel addresses always zeroed regardless of privileges.
    ZeroAlways = 2,
}

impl KptrRestrict {
    /// Decodes a `0..=2` sysctl value.
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Off),
            1 => Some(Self::CapSyslogOnly),
            2 => Some(Self::ZeroAlways),
            _ => None,
        }
    }
}

/// Scrubs a raw kernel virtual pointer `addr` according to `level` and
/// `has_cap_syslog`.
#[inline]
pub const fn scrub_kptr(addr: u64, level: KptrRestrict, has_cap_syslog: bool) -> u64 {
    match level {
        KptrRestrict::Off => addr,
        KptrRestrict::CapSyslogOnly => {
            if has_cap_syslog {
                addr
            } else {
                0
            }
        }
        KptrRestrict::ZeroAlways => 0,
    }
}

/// Hardware security & speculative-execution mitigation capabilities
/// reported by x86_64 / AMD Zen 5 `CPUID` and `IA32_ARCH_CAPABILITIES`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuMitigationCaps {
    /// Supervisor Mode Access Prevention (`CR4.SMAP`).
    pub smap: bool,
    /// Supervisor Mode Execution Prevention (`CR4.SMEP`).
    pub smep: bool,
    /// No-Execute page protection (`EFER.NXE`).
    pub nx: bool,
    /// User-Mode Instruction Prevention (`CR4.UMIP`).
    pub umip: bool,
    /// Protection Keys for Userspace (`CR4.PKE`).
    pub pku: bool,
    /// Indirect Branch Restricted Speculation (`IBRS` / `AUTOIBRS`).
    pub ibrs: bool,
    /// Single Thread Indirect Branch Predictors (`STIBP`).
    pub stibp: bool,
    /// Speculative Store Bypass Disable (`SSBD`).
    pub ssbd: bool,
    /// `VERW` / `MD_CLEAR` microarchitectural buffer flush.
    pub md_clear: bool,
}

/// Enforced kernel CPU mitigation policy derived from [`CpuMitigationCaps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MitigationPolicy {
    /// Decoded hardware capabilities.
    pub caps: CpuMitigationCaps,
    /// Enable `CR4.SMAP`.
    pub enable_smap: bool,
    /// Enable `CR4.SMEP`.
    pub enable_smep: bool,
    /// Enable `EFER.NXE`.
    pub enable_nx: bool,
    /// Enable `CR4.UMIP`.
    pub enable_umip: bool,
    /// Enable `CR4.PKE`.
    pub enable_pku: bool,
    /// Enable `IBRS` / `AUTOIBRS`.
    pub enable_ibrs: bool,
    /// Enable `STIBP`.
    pub enable_stibp: bool,
    /// Enable `SSBD`.
    pub enable_ssbd: bool,
    /// Enable `VERW` on kernel->user/guest boundary.
    pub enable_verw_flush: bool,
}

impl MitigationPolicy {
    /// Derives the maximally hardened policy supported by `caps`.
    #[inline]
    pub const fn from_caps(caps: CpuMitigationCaps) -> Self {
        Self {
            caps,
            enable_smap: caps.smap,
            enable_smep: caps.smep,
            enable_nx: caps.nx,
            enable_umip: caps.umip,
            enable_pku: caps.pku,
            enable_ibrs: caps.ibrs,
            enable_stibp: caps.stibp,
            enable_ssbd: caps.ssbd,
            enable_verw_flush: caps.md_clear,
        }
    }

    /// Returns `true` iff all baseline hardware exploit mitigations are active.
    #[inline]
    pub const fn is_baseline_hardened(&self) -> bool {
        self.enable_smap
            && self.enable_smep
            && self.enable_nx
            && self.enable_umip
            && self.enable_ibrs
            && self.enable_ssbd
    }
}
