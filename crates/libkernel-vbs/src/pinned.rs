//! Pinned control-register (`CR0`, `CR4`, `EFER`) and MSR (`MSR_LSTAR`, `MSR_CSTAR`) guard.
//!
//! Once locked from L0, any `VTL0` (or `VTL1`) write attempting to clear a pinned security
//! bit (`CR0.WP`, `CR4.SMEP`, `CR4.SMAP`, `CR4.CET`, `EFER.NXE`) or alter a pinned syscall
//! entry MSR (`MSR_LSTAR`, `MSR_CSTAR`) is rejected with [`TrapReason::PinnedCrWrite`] or
//! [`TrapReason::PinnedMsrWrite`] while leaving the effective value unchanged.

use crate::backend::{TrapReason, VbsError, VtlId};

/// `CR0.WP` (Write Protect, bit 16).
pub const CR0_WP: u64 = 1 << 16;

/// `CR4.SMEP` (Supervisor Mode Execution Prevention, bit 20).
pub const CR4_SMEP: u64 = 1 << 20;

/// `CR4.SMAP` (Supervisor Mode Access Prevention, bit 21).
pub const CR4_SMAP: u64 = 1 << 21;

/// `CR4.CET` (Control-flow Enforcement Technology, bit 23).
pub const CR4_CET: u64 = 1 << 23;

/// `IA32_EFER.NXE` (No-Execute Enable, bit 11).
pub const EFER_NXE: u64 = 1 << 11;

/// `IA32_EFER` architectural MSR address.
pub const MSR_EFER: u32 = 0xC000_0080;

/// `IA32_LSTAR` architectural MSR address (64-bit `SYSCALL` target).
pub const MSR_LSTAR: u32 = 0xC000_0082;

/// `IA32_CSTAR` architectural MSR address (compatibility-mode `SYSCALL` target).
pub const MSR_CSTAR: u32 = 0xC000_0083;

/// Mandatory security-critical bits pinned in `CR0`.
pub const PINNED_CR0_SECURITY_BITS: u64 = CR0_WP;

/// Mandatory security-critical bits pinned in `CR4`.
pub const PINNED_CR4_SECURITY_BITS: u64 = CR4_SMEP | CR4_SMAP | CR4_CET;

/// Mandatory security-critical bits pinned in `EFER`.
pub const PINNED_EFER_SECURITY_BITS: u64 = EFER_NXE;

/// Control register or extended feature register monitored by [`PinnedRegGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinnedCr {
    /// Architectural `CR0` (`WP` pinned).
    Cr0,
    /// Architectural `CR4` (`SMEP`, `SMAP`, `CET` pinned).
    Cr4,
    /// Architectural `IA32_EFER` (`NXE` pinned).
    Efer,
}

impl PinnedCr {
    /// Returns the mandatory security bitmask pinned for this register.
    #[inline]
    pub const fn pinned_mask(self) -> u64 {
        match self {
            Self::Cr0 => PINNED_CR0_SECURITY_BITS,
            Self::Cr4 => PINNED_CR4_SECURITY_BITS,
            Self::Efer => PINNED_EFER_SECURITY_BITS,
        }
    }
}

/// System-call target MSR monitored by [`PinnedRegGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinnedMsr {
    /// `MSR_LSTAR` (`0xC000_0082`).
    Lstar,
    /// `MSR_CSTAR` (`0xC000_0083`).
    Cstar,
}

impl PinnedMsr {
    /// Returns the architectural MSR index.
    #[inline]
    pub const fn address(self) -> u32 {
        match self {
            Self::Lstar => MSR_LSTAR,
            Self::Cstar => MSR_CSTAR,
        }
    }

    /// Maps an architectural MSR index to a [`PinnedMsr`], if monitored.
    pub const fn from_address(addr: u32) -> Option<Self> {
        match addr {
            MSR_LSTAR => Some(Self::Lstar),
            MSR_CSTAR => Some(Self::Cstar),
            _ => None,
        }
    }
}

/// L0-enforced guard protecting pinned security-critical control registers and MSRs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedRegGuard {
    cr0_effective: u64,
    cr4_effective: u64,
    efer_effective: u64,
    lstar_effective: u64,
    cstar_effective: u64,
    locked: bool,
}

impl Default for PinnedRegGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl PinnedRegGuard {
    /// Creates an unlocked `PinnedRegGuard`.
    ///
    /// While unlocked, guest writes from `VTL0` fail closed until L0 invokes [`Self::lock_from_l0`].
    pub const fn new() -> Self {
        Self {
            cr0_effective: 0,
            cr4_effective: 0,
            efer_effective: 0,
            lstar_effective: 0,
            cstar_effective: 0,
            locked: false,
        }
    }

    /// Returns `true` once L0 has locked the pinned register baseline.
    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Locks the pinned baseline from L0.
    ///
    /// Fails with [`VbsError::AlreadyLocked`] if already locked, or
    /// [`VbsError::IsolationViolation`] if any mandatory security bit
    /// (`CR0.WP`, `CR4.SMEP`, `CR4.SMAP`, `CR4.CET`, `EFER.NXE`) is unset.
    pub fn lock_from_l0(
        &mut self,
        cr0: u64,
        cr4: u64,
        efer: u64,
        lstar: u64,
        cstar: u64,
    ) -> Result<(), VbsError> {
        if self.locked {
            return Err(VbsError::AlreadyLocked);
        }
        if (cr0 & PINNED_CR0_SECURITY_BITS) != PINNED_CR0_SECURITY_BITS
            || (cr4 & PINNED_CR4_SECURITY_BITS) != PINNED_CR4_SECURITY_BITS
            || (efer & PINNED_EFER_SECURITY_BITS) != PINNED_EFER_SECURITY_BITS
        {
            return Err(VbsError::IsolationViolation);
        }
        self.cr0_effective = cr0;
        self.cr4_effective = cr4;
        self.efer_effective = efer;
        self.lstar_effective = lstar;
        self.cstar_effective = cstar;
        self.locked = true;
        Ok(())
    }

    /// Returns the effective value of `reg`.
    #[inline]
    pub const fn read_cr(&self, reg: PinnedCr) -> u64 {
        match reg {
            PinnedCr::Cr0 => self.cr0_effective,
            PinnedCr::Cr4 => self.cr4_effective,
            PinnedCr::Efer => self.efer_effective,
        }
    }

    /// Returns the effective value of `msr`.
    #[inline]
    pub const fn read_msr(&self, msr: PinnedMsr) -> u64 {
        match msr {
            PinnedMsr::Lstar => self.lstar_effective,
            PinnedMsr::Cstar => self.cstar_effective,
        }
    }

    /// Returns `true` if every mandatory pinned security bit is currently set.
    #[inline]
    pub const fn security_bits_intact(&self) -> bool {
        (self.cr0_effective & PINNED_CR0_SECURITY_BITS) == PINNED_CR0_SECURITY_BITS
            && (self.cr4_effective & PINNED_CR4_SECURITY_BITS) == PINNED_CR4_SECURITY_BITS
            && (self.efer_effective & PINNED_EFER_SECURITY_BITS) == PINNED_EFER_SECURITY_BITS
    }

    /// Intercepts a guest write to `CR0`, `CR4`, or `EFER`.
    ///
    /// Rejects writes before lock or any write attempting to clear a pinned security bit
    /// with [`TrapReason::PinnedCrWrite`], leaving the effective value unchanged.
    pub fn write_cr(
        &mut self,
        _vtl: VtlId,
        reg: PinnedCr,
        new_value: u64,
    ) -> Result<u64, TrapReason> {
        if !self.locked {
            return Err(TrapReason::PinnedCrWrite);
        }
        let mask = reg.pinned_mask();
        if (new_value & mask) != mask {
            return Err(TrapReason::PinnedCrWrite);
        }
        match reg {
            PinnedCr::Cr0 => self.cr0_effective = new_value,
            PinnedCr::Cr4 => self.cr4_effective = new_value,
            PinnedCr::Efer => self.efer_effective = new_value,
        }
        Ok(new_value)
    }

    /// Intercepts a guest write to `MSR_LSTAR` or `MSR_CSTAR`.
    ///
    /// Once locked, any write attempting to alter the pinned MSR value is rejected with
    /// [`TrapReason::PinnedMsrWrite`], leaving the effective value unchanged.
    pub fn write_msr(
        &mut self,
        _vtl: VtlId,
        msr: PinnedMsr,
        new_value: u64,
    ) -> Result<u64, TrapReason> {
        if !self.locked {
            return Err(TrapReason::PinnedMsrWrite);
        }
        let current = self.read_msr(msr);
        if new_value != current {
            return Err(TrapReason::PinnedMsrWrite);
        }
        Ok(current)
    }
}
