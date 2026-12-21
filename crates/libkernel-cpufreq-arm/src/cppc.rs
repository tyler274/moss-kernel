//! ACPI CPPC (Collaborative Processor Performance Control) FFH/PCC models.
//!
//! Register indices and structures match Linux `v7.4` `include/acpi/cppc_acpi.h`.

/// ACPI PCC subspace signature (`"PCC\0"` = `0x5043_4300`).
pub const PCC_SIGNATURE_BASE: u32 = 0x5043_4300;
/// PCC status bit: command complete (`BIT(0)`).
pub const PCC_STATUS_CMD_COMPLETE: u16 = 1 << 0;
/// PCC status bit: platform interrupt generated (`BIT(1)`).
pub const PCC_STATUS_SCI_DOORBELL: u16 = 1 << 1;
/// PCC status bit: command failed (`BIT(2)`).
pub const PCC_STATUS_ERROR: u16 = 1 << 2;
/// PCC status bit: platform notification / command update (`BIT(3)`).
pub const PCC_STATUS_CMD_UPDATE: u16 = 1 << 3;

/// ACPI GAS address space IDs used by CPPC descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CppcAddressSpace {
    /// System Memory (`0x00`).
    SystemMemory = 0x00,
    /// Platform Communications Channel (`0x0A`).
    PlatformCommChannel = 0x0A,
    /// Functional Fixed Hardware (`0x7F`, e.g. AMU/architected sysregs).
    FixedFunctionHardware = 0x7F,
}

/// CPPC `_CPC` register indices matching Linux `enum cppc_regs`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CppcRegIdx {
    /// Highest Performance.
    HighestPerf = 0,
    /// Nominal Performance.
    NominalPerf = 1,
    /// Lowest Nonlinear Performance.
    LowNonLinearPerf = 2,
    /// Lowest Performance.
    LowestPerf = 3,
    /// Guaranteed Performance.
    GuaranteedPerf = 4,
    /// Desired Performance.
    DesiredPerf = 5,
    /// Minimum Performance.
    MinPerf = 6,
    /// Maximum Performance.
    MaxPerf = 7,
    /// Performance Reduction Tolerance.
    PerfReducTolerance = 8,
    /// Time Window.
    TimeWindow = 9,
    /// Counter Wraparound Time.
    CtrWrapTime = 10,
    /// Reference Performance Counter.
    ReferenceCtr = 11,
    /// Delivered Performance Counter.
    DeliveredCtr = 12,
    /// Performance Limited status.
    PerfLimited = 13,
    /// CPPC Enable.
    Enable = 14,
    /// Autonomous Selection Enable.
    AutoSelEnable = 15,
    /// Autonomous Activity Window.
    AutoActWindow = 16,
    /// Energy Performance Preference (`0..=255`).
    EnergyPerf = 17,
    /// Reference Performance.
    ReferencePerf = 18,
    /// Lowest Frequency (MHz).
    LowestFreq = 19,
    /// Nominal Frequency (MHz).
    NominalFreq = 20,
    /// OSPM Nominal Performance.
    OspmNominalPerf = 21,
    /// Resource Priority.
    ResourcePriority = 22,
}

/// Errors produced by CPPC validation and conversion helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CppcError {
    /// Inconsistent or zero capability bounds.
    InvalidCaps,
    /// Arithmetic overflow during conversion.
    Overflow,
    /// Invalid PCC subspace signature or truncated buffer.
    InvalidPccHeader,
}

/// Mirror of Linux `struct cppc_perf_caps`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CppcPerfCaps {
    /// Guaranteed performance level.
    pub guaranteed_perf: u32,
    /// Highest achievable performance level.
    pub highest_perf: u32,
    /// Nominal sustained performance level.
    pub nominal_perf: u32,
    /// Reference counter performance level.
    pub reference_perf: u32,
    /// Lowest supported performance level.
    pub lowest_perf: u32,
    /// Lowest nonlinear (efficient) performance level.
    pub lowest_nonlinear_perf: u32,
    /// Lowest frequency in MHz.
    pub lowest_freq_mhz: u32,
    /// Nominal frequency in MHz.
    pub nominal_freq_mhz: u32,
}

impl CppcPerfCaps {
    /// Validates monotonic capability ordering and non-zero reference bounds.
    pub const fn validate(self) -> Result<Self, CppcError> {
        if self.lowest_perf == 0
            || self.lowest_perf > self.lowest_nonlinear_perf
            || self.lowest_nonlinear_perf > self.nominal_perf
            || self.nominal_perf > self.highest_perf
        {
            return Err(CppcError::InvalidCaps);
        }
        if self.lowest_freq_mhz > self.nominal_freq_mhz || self.nominal_freq_mhz == 0 {
            return Err(CppcError::InvalidCaps);
        }
        Ok(self)
    }

    /// Converts an abstract CPPC performance level to frequency in kHz.
    pub const fn perf_to_khz(self, perf: u32) -> Result<u32, CppcError> {
        if self.nominal_perf == 0 || self.nominal_freq_mhz == 0 {
            return Err(CppcError::InvalidCaps);
        }
        let nom_khz = (self.nominal_freq_mhz as u64) * 1000;
        let num = match nom_khz.checked_mul(perf as u64) {
            Some(v) => v,
            None => return Err(CppcError::Overflow),
        };
        let khz = num / (self.nominal_perf as u64);
        if khz > u32::MAX as u64 {
            return Err(CppcError::Overflow);
        }
        Ok(khz as u32)
    }

    /// Converts a frequency in kHz to an abstract CPPC performance level,
    /// clamped into `[lowest_perf, highest_perf]`.
    pub const fn khz_to_perf(self, freq_khz: u32) -> Result<u32, CppcError> {
        if self.nominal_perf == 0
            || self.nominal_freq_mhz == 0
            || self.lowest_perf > self.highest_perf
        {
            return Err(CppcError::InvalidCaps);
        }
        let nom_khz = (self.nominal_freq_mhz as u64) * 1000;
        let num = match (freq_khz as u64).checked_mul(self.nominal_perf as u64) {
            Some(v) => v,
            None => return Err(CppcError::Overflow),
        };
        let raw = num / nom_khz;
        let clamped = if raw < self.lowest_perf as u64 {
            self.lowest_perf
        } else if raw > self.highest_perf as u64 {
            self.highest_perf
        } else {
            raw as u32
        };
        Ok(clamped)
    }
}

/// Mirror of Linux `struct cppc_perf_ctrls`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CppcPerfCtrls {
    /// Maximum allowed performance level.
    pub max_perf: u32,
    /// Minimum allowed performance level.
    pub min_perf: u32,
    /// Desired target performance level.
    pub desired_perf: u32,
    /// Energy Performance Preference (`0` = perf, `255` = power-save).
    pub energy_perf: u8,
    /// Autonomous selection enabled.
    pub auto_sel: bool,
    /// Explicit zero `min_perf` update flag.
    pub min_perf_valid: bool,
}

impl CppcPerfCtrls {
    /// Clamps controls against validated [`CppcPerfCaps`].
    #[must_use]
    pub const fn clamp_to(self, caps: CppcPerfCaps) -> Self {
        let lo = if self.min_perf < caps.lowest_perf {
            caps.lowest_perf
        } else if self.min_perf > caps.highest_perf {
            caps.highest_perf
        } else {
            self.min_perf
        };
        let hi = if self.max_perf > caps.highest_perf {
            caps.highest_perf
        } else if self.max_perf < lo {
            lo
        } else {
            self.max_perf
        };
        let desired = if self.desired_perf < lo {
            lo
        } else if self.desired_perf > hi {
            hi
        } else {
            self.desired_perf
        };
        Self {
            max_perf: hi,
            min_perf: lo,
            desired_perf: desired,
            ..self
        }
    }
}

/// Reference and delivered performance counters for CPPC feedback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CppcFbCounters {
    /// Reference clock counter snapshot.
    pub reference: u64,
    /// Delivered cycles counter snapshot.
    pub delivered: u64,
}

impl CppcFbCounters {
    /// Computes delivered frequency in kHz between two snapshots with
    /// wraparound-safe deltas. Returns `None` if `delta_ref == 0`.
    #[must_use]
    pub const fn delivered_freq_khz(
        prev: Self,
        cur: Self,
        nominal_perf: u32,
        nominal_freq_khz: u32,
    ) -> Option<u64> {
        let delta_ref = cur.reference.wrapping_sub(prev.reference);
        let delta_del = cur.delivered.wrapping_sub(prev.delivered);
        if delta_ref == 0 || nominal_perf == 0 || nominal_freq_khz == 0 {
            return None;
        }
        let num = (delta_del as u128) * (nominal_perf as u128) * (nominal_freq_khz as u128);
        let den = (delta_ref as u128) * (nominal_perf as u128);
        if den == 0 {
            return None;
        }
        let val = num / den;
        if val > u64::MAX as u128 {
            None
        } else {
            Some(val as u64)
        }
    }
}

/// Parsed ACPI PCC shared-memory header (8 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CppcPccHeader {
    /// Signature (`PCC_SIGNATURE_BASE | subspace_id`).
    pub signature: u32,
    /// Command word.
    pub command: u16,
    /// Status word (`PCC_STATUS_*`).
    pub status: u16,
}

impl CppcPccHeader {
    /// Decodes an 8-byte PCC header and verifies the `"PCC\0"` signature prefix.
    pub const fn decode(buf: &[u8]) -> Result<Self, CppcError> {
        if buf.len() < 8 {
            return Err(CppcError::InvalidPccHeader);
        }
        let signature = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if (signature & 0xFFFF_FF00) != PCC_SIGNATURE_BASE {
            return Err(CppcError::InvalidPccHeader);
        }
        Ok(Self {
            signature,
            command: u16::from_le_bytes([buf[4], buf[5]]),
            status: u16::from_le_bytes([buf[6], buf[7]]),
        })
    }

    /// Subspace ID encoded in the low byte of `signature`.
    #[must_use]
    pub const fn subspace_id(self) -> u8 {
        (self.signature & 0xFF) as u8
    }

    /// Returns `true` when the command-complete status bit is set.
    #[must_use]
    pub const fn is_complete(self) -> bool {
        (self.status & PCC_STATUS_CMD_COMPLETE) != 0
    }

    /// Returns `true` when the error status bit is set.
    #[must_use]
    pub const fn has_error(self) -> bool {
        (self.status & PCC_STATUS_ERROR) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cppc_caps_conversion_and_pcc_header() {
        let caps = CppcPerfCaps {
            guaranteed_perf: 100,
            highest_perf: 200,
            nominal_perf: 100,
            reference_perf: 100,
            lowest_perf: 40,
            lowest_nonlinear_perf: 60,
            lowest_freq_mhz: 800,
            nominal_freq_mhz: 2000,
        }
        .validate()
        .unwrap();
        assert_eq!(caps.perf_to_khz(100), Ok(2_000_000));
        assert_eq!(caps.perf_to_khz(200), Ok(4_000_000));
        assert_eq!(caps.khz_to_perf(2_000_000), Ok(100));
        assert_eq!(caps.khz_to_perf(100_000), Ok(40));
        assert_eq!(caps.khz_to_perf(9_000_000), Ok(200));

        let prev = CppcFbCounters {
            reference: u64::MAX - 99,
            delivered: 1000,
        };
        let cur = CppcFbCounters {
            reference: 100,
            delivered: 1300,
        };
        // delta_ref = 200, delta_del = 300 -> 1.5x nominal
        assert_eq!(
            CppcFbCounters::delivered_freq_khz(prev, cur, 100, 2_000_000),
            Some(3_000_000)
        );

        let mut raw = [0u8; 8];
        raw[0..4].copy_from_slice(&(PCC_SIGNATURE_BASE | 2).to_le_bytes());
        raw[4..6].copy_from_slice(&1u16.to_le_bytes());
        raw[6..8].copy_from_slice(&PCC_STATUS_CMD_COMPLETE.to_le_bytes());
        let hdr = CppcPccHeader::decode(&raw).unwrap();
        assert_eq!(hdr.subspace_id(), 2);
        assert!(hdr.is_complete());
        assert!(!hdr.has_error());
    }
}
