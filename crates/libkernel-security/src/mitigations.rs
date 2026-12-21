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

    /// Validates a `pkey_mprotect(2)` request under `mseal(2)`, `NX` stack
    /// policy, and PKU hardware availability.
    ///
    /// Sealed ranges fail closed with [`SecurityError::Eperm`] before key
    /// validation so sealed memory is never mutated or probed through
    /// `pkey_mprotect(2)`.
    #[inline]
    pub const fn check_pkey_mprotect(
        &self,
        prot: u64,
        pkey: i32,
        is_sealed: bool,
        is_stack: bool,
    ) -> Result<u8, SecurityError> {
        if is_sealed {
            return Err(SecurityError::Eperm);
        }
        let key = match validate_pkey(pkey) {
            Ok(k) => k,
            Err(e) => return Err(e),
        };
        if key != 0 && !self.enable_pku {
            return Err(SecurityError::Einval);
        }
        if self.enable_nx && is_stack && (prot & PROT_EXEC) != 0 {
            return Err(SecurityError::Eperm);
        }
        Ok(key)
    }
}

/// Number of x86_64/Zen 5 userspace protection keys (`0..16`).
pub const PKEY_COUNT: usize = 16;
/// Linux `PKEY_DISABLE_ACCESS` bit.
pub const PKEY_DISABLE_ACCESS: u64 = 0x1;
/// Linux `PKEY_DISABLE_WRITE` bit.
pub const PKEY_DISABLE_WRITE: u64 = 0x2;
/// Mask of all supported `pkey_alloc(2)` access-right bits.
pub const PKEY_ACCESS_MASK: u64 = PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE;

/// Returns `true` when `prot` requests execute-only memory (`XOM`):
/// `PROT_EXEC` without `PROT_READ` or `PROT_WRITE`.
#[inline]
pub const fn is_xom_request(prot: u64) -> bool {
    (prot & (PROT_READ | PROT_WRITE | PROT_EXEC)) == PROT_EXEC
}

/// Validates a `pkey_mprotect(2)` protection key index (`0..16`).
#[inline]
pub const fn validate_pkey(pkey: i32) -> Result<u8, SecurityError> {
    if pkey < 0 || (pkey as usize) >= PKEY_COUNT {
        return Err(SecurityError::Einval);
    }
    Ok(pkey as u8)
}

/// Validates `pkey_alloc(2)` arguments (`flags == 0`, known `init_val` bits).
#[inline]
pub const fn validate_pkey_alloc(flags: u64, init_val: u64) -> Result<u64, SecurityError> {
    if flags != 0 || (init_val & !PKEY_ACCESS_MASK) != 0 {
        return Err(SecurityError::Einval);
    }
    Ok(init_val)
}

/// Linux v7.4 `PR_SHADOW_STACK_ENABLE` bit.
pub const PR_SHADOW_STACK_ENABLE: u64 = 1 << 0;
/// Linux v7.4 `PR_SHADOW_STACK_WRITE` bit.
pub const PR_SHADOW_STACK_WRITE: u64 = 1 << 1;
/// Linux v7.4 `PR_SHADOW_STACK_PUSH` bit.
pub const PR_SHADOW_STACK_PUSH: u64 = 1 << 2;
/// Mask of all valid `PR_SET_SHADOW_STACK_STATUS` / `PR_LOCK_SHADOW_STACK_STATUS` bits.
pub const PR_SHADOW_STACK_MASK: u64 =
    PR_SHADOW_STACK_ENABLE | PR_SHADOW_STACK_WRITE | PR_SHADOW_STACK_PUSH;

/// Per-task CET shadow-stack (`SHSTK`) control state with irreversible locking.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShadowStackControl {
    status: u64,
    locked: u64,
}

impl ShadowStackControl {
    /// Returns the active shadow-stack status bitmask.
    #[inline]
    pub const fn status(self) -> u64 {
        self.status
    }

    /// Returns the irreversibly locked shadow-stack status bitmask.
    #[inline]
    pub const fn locked(self) -> u64 {
        self.locked
    }

    /// Updates shadow-stack status bits, rejecting unknown bits with `Einval`
    /// and attempts to modify locked bits with `Eperm`.
    #[inline]
    pub fn set_status(&mut self, next: u64) -> Result<(), SecurityError> {
        if (next & !PR_SHADOW_STACK_MASK) != 0 {
            return Err(SecurityError::Einval);
        }
        if ((self.status ^ next) & self.locked) != 0 {
            return Err(SecurityError::Eperm);
        }
        self.status = next;
        Ok(())
    }

    /// Irreversibly locks the shadow-stack status bits indicated by `mask`.
    #[inline]
    pub fn lock_status(&mut self, mask: u64) -> Result<(), SecurityError> {
        if (mask & !PR_SHADOW_STACK_MASK) != 0 {
            return Err(SecurityError::Einval);
        }
        self.locked |= mask;
        Ok(())
    }
}

/// Linux v7.4 `PR_PAC_APIAKEY` bit.
pub const PR_PAC_APIAKEY: u64 = 1 << 0;
/// Linux v7.4 `PR_PAC_APIBKEY` bit.
pub const PR_PAC_APIBKEY: u64 = 1 << 1;
/// Linux v7.4 `PR_PAC_APDAKEY` bit.
pub const PR_PAC_APDAKEY: u64 = 1 << 2;
/// Linux v7.4 `PR_PAC_APDBKEY` bit.
pub const PR_PAC_APDBKEY: u64 = 1 << 3;
/// Linux v7.4 `PR_PAC_APGAKEY` bit.
pub const PR_PAC_APGAKEY: u64 = 1 << 4;
/// Mask of all valid `PR_PAC_*` key bits.
pub const PR_PAC_KEYS_MASK: u64 =
    PR_PAC_APIAKEY | PR_PAC_APIBKEY | PR_PAC_APDAKEY | PR_PAC_APDBKEY | PR_PAC_APGAKEY;

/// Linux v7.4 `PR_TAGGED_ADDR_ENABLE` bit.
pub const PR_TAGGED_ADDR_ENABLE: u64 = 1 << 0;
/// Linux v7.4 `PR_MTE_TCF_SYNC` bit.
pub const PR_MTE_TCF_SYNC: u64 = 1 << 1;
/// Linux v7.4 `PR_MTE_TCF_ASYNC` bit.
pub const PR_MTE_TCF_ASYNC: u64 = 1 << 2;
/// Linux v7.4 `PR_MTE_TCF_MASK` bitmask.
pub const PR_MTE_TCF_MASK: u64 = PR_MTE_TCF_SYNC | PR_MTE_TCF_ASYNC;
/// Linux v7.4 `PR_MTE_TAG_MASK` bitmask.
pub const PR_MTE_TAG_MASK: u64 = 0xffffu64 << 3;
/// Linux v7.4 `PR_MTE_STORE_ONLY` bit.
pub const PR_MTE_STORE_ONLY: u64 = 1 << 19;
/// Mask of all accepted ARM64 `PR_SET_TAGGED_ADDR_CTRL` bits.
pub const PR_TAGGED_ADDR_CTRL_MASK: u64 =
    PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_MASK | PR_MTE_TAG_MASK | PR_MTE_STORE_ONLY;

/// Per-task ARM64 PAC/BTI and tagged-address control state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacBtiControl {
    enabled_keys: u64,
    tagged_addr_ctrl: u64,
}

impl PacBtiControl {
    /// Returns the bitmask of enabled PAC keys.
    #[inline]
    pub const fn enabled_keys(self) -> u64 {
        self.enabled_keys
    }

    /// Returns the active tagged-address control word.
    #[inline]
    pub const fn tagged_addr_ctrl(self) -> u64 {
        self.tagged_addr_ctrl
    }

    /// Validates a `PR_PAC_RESET_KEYS` mask (rejecting unknown bits).
    #[inline]
    pub const fn validate_reset_keys(keys: u64) -> Result<(), SecurityError> {
        if (keys & !PR_PAC_KEYS_MASK) != 0 {
            return Err(SecurityError::Einval);
        }
        Ok(())
    }

    /// Updates the enabled PAC keys selected by `mask` to `values`.
    #[inline]
    pub fn set_enabled_keys(&mut self, mask: u64, values: u64) -> Result<(), SecurityError> {
        if (mask & !PR_PAC_KEYS_MASK) != 0 || (values & !mask) != 0 {
            return Err(SecurityError::Einval);
        }
        self.enabled_keys = (self.enabled_keys & !mask) | values;
        Ok(())
    }

    /// Updates `PR_SET_TAGGED_ADDR_CTRL`, rejecting unknown bits with `Einval`.
    #[inline]
    pub fn set_tagged_addr_ctrl(&mut self, ctrl: u64) -> Result<(), SecurityError> {
        if (ctrl & !PR_TAGGED_ADDR_CTRL_MASK) != 0 {
            return Err(SecurityError::Einval);
        }
        self.tagged_addr_ctrl = ctrl;
        Ok(())
    }
}

/// Combined per-process architecture hardening control state (CET `SHSTK` and
/// ARM64 `PAC+BTI` / tagged addressing), inherited across `fork`/`clone`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArchHardeningState {
    /// CET shadow-stack status and lock mask.
    pub shstk: ShadowStackControl,
    /// ARM64 PAC key and tagged-address control state.
    pub pac: PacBtiControl,
}
