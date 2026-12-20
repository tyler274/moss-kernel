//! Kernel pointer scrubbing (`kptr_restrict`), x86_64/Zen 5 CPU
//! exploit-mitigation policy decoding, and `mmap`/`mprotect` protection checks
//! honoring `NX`, `MAP_STACK`, and `mseal(2)`.

use crate::SecurityError;
use crate::pinsyscalls::MAP_STACK;

/// POSIX `PROT_READ` protection bit for `mmap(2)` / `mprotect(2)`.
pub const PROT_READ: u64 = 1;
/// POSIX `PROT_WRITE` protection bit for `mmap(2)` / `mprotect(2)`.
pub const PROT_WRITE: u64 = 2;
/// POSIX `PROT_EXEC` protection bit for `mmap(2)` / `mprotect(2)`.
pub const PROT_EXEC: u64 = 4;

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
    /// Returns a minimal policy with hardware `NX` stack enforcement enabled.
    #[inline]
    pub const fn nx_only() -> Self {
        Self {
            caps: CpuMitigationCaps {
                smap: false,
                smep: false,
                nx: true,
                umip: false,
                pku: false,
                ibrs: false,
                stibp: false,
                ssbd: false,
                md_clear: false,
            },
            enable_smap: false,
            enable_smep: false,
            enable_nx: true,
            enable_umip: false,
            enable_pku: false,
            enable_ibrs: false,
            enable_stibp: false,
            enable_ssbd: false,
            enable_verw_flush: false,
        }
    }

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

    /// Validates `mmap(2)` flags and protection bits under this mitigation policy.
    ///
    /// When `enable_nx` is active, `MAP_STACK` mappings may never request
    /// [`PROT_EXEC`] (fails closed with [`SecurityError::Eperm`]).
    #[inline]
    pub const fn check_mmap_prot(&self, flags: u64, prot: u64) -> Result<(), SecurityError> {
        if self.enable_nx && (flags & MAP_STACK) != 0 && (prot & PROT_EXEC) != 0 {
            return Err(SecurityError::Eperm);
        }
        Ok(())
    }

    /// Validates an `mprotect(2)` protection change under `mseal(2)` and `NX`
    /// stack policy.
    ///
    /// Sealed mappings unconditionally return [`SecurityError::Eperm`] before
    /// any other check. When `enable_nx` is active, stack VMAs may never be
    /// changed to request [`PROT_EXEC`].
    #[inline]
    pub const fn check_mprotect(
        &self,
        prot: u64,
        is_sealed: bool,
        is_stack: bool,
    ) -> Result<(), SecurityError> {
        if is_sealed {
            return Err(SecurityError::Eperm);
        }
        if self.enable_nx && is_stack && (prot & PROT_EXEC) != 0 {
            return Err(SecurityError::Eperm);
        }
        Ok(())
    }
}
