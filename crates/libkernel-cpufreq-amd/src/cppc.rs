//! AMD Collaborative Processor Performance Control (CPPC) MSR constants,
//! field codecs, mode selection, and integer-only frequency/performance math.
//!
//! Matches Linux `v7.4` `arch/x86/include/asm/msr-index.h` and
//! `drivers/cpufreq/amd-pstate.{c,h}`.

/// `MSR_AMD_CPPC_CAP1` (`0xC001_02B0`).
pub const MSR_AMD_CPPC_CAP1: u32 = 0xC001_02B0;
/// `MSR_AMD_CPPC_ENABLE` (`0xC001_02B1`).
pub const MSR_AMD_CPPC_ENABLE: u32 = 0xC001_02B1;
/// `MSR_AMD_CPPC_CAP2` (`0xC001_02B2`).
pub const MSR_AMD_CPPC_CAP2: u32 = 0xC001_02B2;
/// `MSR_AMD_CPPC_REQ` (`0xC001_02B3`).
pub const MSR_AMD_CPPC_REQ: u32 = 0xC001_02B3;
/// `MSR_AMD_CPPC_STATUS` (`0xC001_02B4`).
pub const MSR_AMD_CPPC_STATUS: u32 = 0xC001_02B4;
/// `MSR_AMD_CPPC_REQ2` (`0xC001_02B5`, Linux `v7.4` floor performance control).
pub const MSR_AMD_CPPC_REQ2: u32 = 0xC001_02B5;

/// `MSR_AMD_CPPC_CAP1` bits `[7:0]`: lowest performance level.
pub const AMD_CPPC_LOWEST_PERF_MASK: u64 = 0x0000_0000_0000_00FF;
/// `MSR_AMD_CPPC_CAP1` bits `[15:8]`: lowest non-linear performance level.
pub const AMD_CPPC_LOWNONLIN_PERF_MASK: u64 = 0x0000_0000_0000_FF00;
/// `MSR_AMD_CPPC_CAP1` bits `[23:16]`: nominal performance level.
pub const AMD_CPPC_NOMINAL_PERF_MASK: u64 = 0x0000_0000_00FF_0000;
/// `MSR_AMD_CPPC_CAP1` bits `[31:24]`: highest performance / preferred core ranking.
pub const AMD_CPPC_HIGHEST_PERF_MASK: u64 = 0x0000_0000_FF00_0000;
/// `MSR_AMD_CPPC_CAP1` bits `[39:32]`: distinct floor performance level count (`v7.4`).
pub const AMD_CPPC_FLOOR_PERF_CNT_MASK: u64 = 0x0000_00FF_0000_0000;

/// `MSR_AMD_CPPC_REQ` bits `[7:0]`: maximum performance target.
pub const AMD_CPPC_MAX_PERF_MASK: u64 = 0x0000_0000_0000_00FF;
/// `MSR_AMD_CPPC_REQ` bits `[15:8]`: minimum performance target.
pub const AMD_CPPC_MIN_PERF_MASK: u64 = 0x0000_0000_0000_FF00;
/// `MSR_AMD_CPPC_REQ` bits `[23:16]`: desired performance target (`0` in autonomous mode).
pub const AMD_CPPC_DES_PERF_MASK: u64 = 0x0000_0000_00FF_0000;
/// `MSR_AMD_CPPC_REQ` bits `[31:24]`: Energy Performance Preference (`0` = perf, `255` = power).
pub const AMD_CPPC_EPP_PERF_MASK: u64 = 0x0000_0000_FF00_0000;

/// `MSR_AMD_CPPC_REQ2` bits `[7:0]`: floor performance hint (`v7.4`).
pub const AMD_CPPC_FLOOR_PERF_MASK: u64 = 0x0000_0000_0000_00FF;

/// Errors returned by AMD CPPC validation and conversion helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdCppcError {
    /// Capability registers violated ordering (`lowest <= lownonlin <= nominal <= highest`).
    InvalidCapabilities,
    /// Requested `min_perf > max_perf` or value outside capability envelope.
    InvalidRequestBounds,
    /// `nominal_perf` or `nominal_freq` was zero where division is required.
    ZeroNominal,
    /// Unknown `amd_pstate` operating mode string.
    UnknownMode,
}

/// Operating mode matching Linux `amd-pstate` driver modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdPstateMode {
    /// Disabled / not initialized.
    Disable,
    /// OS governor writes `DES_PERF` explicitly (`amd-pstate`).
    Passive,
    /// Hardware autonomous control steered by `EPP` (`amd-pstate-epp`).
    Active,
    /// OS constrains `MIN_PERF`/`MAX_PERF` while hardware picks frequency (`guided`).
    Guided,
}

impl AmdPstateMode {
    /// Parses a Linux `amd_pstate=` mode string.
    pub fn parse(raw: &str) -> Result<Self, AmdCppcError> {
        match raw.trim() {
            "disable" => Ok(Self::Disable),
            "passive" => Ok(Self::Passive),
            "active" => Ok(Self::Active),
            "guided" => Ok(Self::Guided),
            _ => Err(AmdCppcError::UnknownMode),
        }
    }

    /// Returns the canonical sysfs/cmdline name.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Passive => "passive",
            Self::Active => "active",
            Self::Guided => "guided",
        }
    }
}

/// Decoded `MSR_AMD_CPPC_CAP1` capabilities for one logical CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdCppcCap1 {
    /// Lowest supported performance level.
    pub lowest_perf: u8,
    /// Lowest non-linear (efficiency knee) performance level.
    pub lowest_nonlinear_perf: u8,
    /// Maximum sustained (nominal) performance level.
    pub nominal_perf: u8,
    /// Highest boost performance level (also encodes raw `prefcore` ranking).
    pub highest_perf: u8,
    /// Number of distinct floor performance levels (`0` when unsupported).
    pub floor_perf_cnt: u8,
}

impl AmdCppcCap1 {
    /// Decodes a raw `MSR_AMD_CPPC_CAP1` register value.
    #[inline]
    pub const fn decode(raw: u64) -> Self {
        Self {
            lowest_perf: (raw & AMD_CPPC_LOWEST_PERF_MASK) as u8,
            lowest_nonlinear_perf: ((raw & AMD_CPPC_LOWNONLIN_PERF_MASK) >> 8) as u8,
            nominal_perf: ((raw & AMD_CPPC_NOMINAL_PERF_MASK) >> 16) as u8,
            highest_perf: ((raw & AMD_CPPC_HIGHEST_PERF_MASK) >> 24) as u8,
            floor_perf_cnt: ((raw & AMD_CPPC_FLOOR_PERF_CNT_MASK) >> 32) as u8,
        }
    }

    /// Encodes this capability structure back into `MSR_AMD_CPPC_CAP1` bit layout.
    #[inline]
    pub const fn encode(self) -> u64 {
        (self.lowest_perf as u64)
            | ((self.lowest_nonlinear_perf as u64) << 8)
            | ((self.nominal_perf as u64) << 16)
            | ((self.highest_perf as u64) << 24)
            | ((self.floor_perf_cnt as u64) << 32)
    }

    /// Validates monotonicity (`lowest <= lownonlin <= nominal <= highest`) and
    /// non-zero `nominal_perf`/`highest_perf`.
    pub const fn validate(self) -> Result<(), AmdCppcError> {
        if self.nominal_perf == 0 || self.highest_perf == 0 {
            return Err(AmdCppcError::InvalidCapabilities);
        }
        if self.lowest_perf > self.lowest_nonlinear_perf
            || self.lowest_nonlinear_perf > self.nominal_perf
            || self.nominal_perf > self.highest_perf
        {
            return Err(AmdCppcError::InvalidCapabilities);
        }
        Ok(())
    }

    /// Returns the preferred-core ranking (`CAP1.highest_perf`).
    #[inline]
    pub const fn prefcore_ranking(self) -> u8 {
        self.highest_perf
    }

    /// Returns `true` when firmware advertises `MSR_AMD_CPPC_REQ2` floor perf levels.
    #[inline]
    pub const fn supports_floor_perf(self) -> bool {
        self.floor_perf_cnt > 0
    }
}

/// Decoded `MSR_AMD_CPPC_REQ` request register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdCppcReq {
    /// Maximum allowed performance level.
    pub max_perf: u8,
    /// Minimum allowed performance level.
    pub min_perf: u8,
    /// Desired performance level (`0` in `Active` EPP mode).
    pub des_perf: u8,
    /// Energy Performance Preference (`0` = max perf, `255` = max power saving).
    pub epp: u8,
}

impl AmdCppcReq {
    /// Decodes a raw `MSR_AMD_CPPC_REQ` value.
    #[inline]
    pub const fn decode(raw: u64) -> Self {
        Self {
            max_perf: (raw & AMD_CPPC_MAX_PERF_MASK) as u8,
            min_perf: ((raw & AMD_CPPC_MIN_PERF_MASK) >> 8) as u8,
            des_perf: ((raw & AMD_CPPC_DES_PERF_MASK) >> 16) as u8,
            epp: ((raw & AMD_CPPC_EPP_PERF_MASK) >> 24) as u8,
        }
    }

    /// Encodes this request into `MSR_AMD_CPPC_REQ` bit layout.
    #[inline]
    pub const fn encode(self) -> u64 {
        (self.max_perf as u64)
            | ((self.min_perf as u64) << 8)
            | ((self.des_perf as u64) << 16)
            | ((self.epp as u64) << 24)
    }

    /// Validates `min_perf <= max_perf`, and when `des_perf != 0`, checks
    /// `min_perf <= des_perf <= max_perf` against `cap`.
    pub const fn validate_against(self, cap: AmdCppcCap1) -> Result<(), AmdCppcError> {
        if let Err(e) = cap.validate() {
            return Err(e);
        }
        if self.min_perf > self.max_perf
            || self.min_perf < cap.lowest_perf
            || self.max_perf > cap.highest_perf
        {
            return Err(AmdCppcError::InvalidRequestBounds);
        }
        if self.des_perf != 0 && (self.des_perf < self.min_perf || self.des_perf > self.max_perf) {
            return Err(AmdCppcError::InvalidRequestBounds);
        }
        Ok(())
    }

    /// Clamps `min_perf`, `max_perf`, and non-zero `des_perf` into `cap` bounds.
    pub const fn clamp_to(self, cap: AmdCppcCap1) -> Self {
        let mut min_p = self.min_perf;
        if min_p < cap.lowest_perf {
            min_p = cap.lowest_perf;
        }
        if min_p > cap.highest_perf {
            min_p = cap.highest_perf;
        }
        let mut max_p = self.max_perf;
        if max_p > cap.highest_perf {
            max_p = cap.highest_perf;
        }
        if max_p < min_p {
            max_p = min_p;
        }
        let des_p = if self.des_perf == 0 {
            0
        } else if self.des_perf < min_p {
            min_p
        } else if self.des_perf > max_p {
            max_p
        } else {
            self.des_perf
        };
        Self {
            max_perf: max_p,
            min_perf: min_p,
            des_perf: des_p,
            epp: self.epp,
        }
    }
}

/// Decoded `MSR_AMD_CPPC_REQ2` register (Linux `v7.4` floor performance hint).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdCppcReq2 {
    /// Minimum floor performance hint (`bits [7:0]`).
    pub floor_perf: u8,
}

impl AmdCppcReq2 {
    /// Decodes a raw `MSR_AMD_CPPC_REQ2` register value.
    #[inline]
    pub const fn decode(raw: u64) -> Self {
        Self {
            floor_perf: (raw & AMD_CPPC_FLOOR_PERF_MASK) as u8,
        }
    }

    /// Encodes `floor_perf` preserving reserved bits in `prev_raw`.
    #[inline]
    pub const fn encode_with_prev(self, prev_raw: u64) -> u64 {
        (prev_raw & !AMD_CPPC_FLOOR_PERF_MASK) | (self.floor_perf as u64)
    }

    /// Validates `floor_perf` against `cap` (`0` disables floor hint).
    pub const fn validate_against(self, cap: AmdCppcCap1) -> Result<(), AmdCppcError> {
        if let Err(e) = cap.validate() {
            return Err(e);
        }
        if self.floor_perf != 0 && self.floor_perf > cap.highest_perf {
            return Err(AmdCppcError::InvalidRequestBounds);
        }
        Ok(())
    }
}

/// Converts a target frequency (`freq_khz`) to a CPPC performance level using
/// integer arithmetic, matching `freq_to_perf()` in Linux `amd-pstate.h`.
pub fn freq_to_perf(
    cap: AmdCppcCap1,
    nominal_freq_khz: u32,
    freq_khz: u32,
) -> Result<u8, AmdCppcError> {
    cap.validate()?;
    if nominal_freq_khz == 0 {
        return Err(AmdCppcError::ZeroNominal);
    }
    let numerator = (cap.nominal_perf as u64) * (freq_khz as u64);
    let raw = numerator / (nominal_freq_khz as u64);
    let clamped = raw.clamp(cap.lowest_perf as u64, cap.highest_perf as u64);
    Ok(clamped as u8)
}

/// Converts a CPPC performance level back to frequency in kHz using integer math.
pub fn perf_to_freq(
    cap: AmdCppcCap1,
    nominal_freq_khz: u32,
    perf: u8,
) -> Result<u32, AmdCppcError> {
    cap.validate()?;
    if nominal_freq_khz == 0 {
        return Err(AmdCppcError::ZeroNominal);
    }
    let bounded = perf.clamp(cap.lowest_perf, cap.highest_perf) as u64;
    let freq = (bounded * (nominal_freq_khz as u64)) / (cap.nominal_perf as u64);
    Ok(freq.min(u32::MAX as u64) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap1_req_and_req2_roundtrip_and_bounds() {
        let cap = AmdCppcCap1 {
            lowest_perf: 16,
            lowest_nonlinear_perf: 48,
            nominal_perf: 166,
            highest_perf: 236,
            floor_perf_cnt: 4,
        };
        assert_eq!(cap.validate(), Ok(()));
        assert!(cap.supports_floor_perf());
        assert_eq!(AmdCppcCap1::decode(cap.encode()), cap);

        let bad_cap = AmdCppcCap1 {
            nominal_perf: 240,
            ..cap
        };
        assert_eq!(bad_cap.validate(), Err(AmdCppcError::InvalidCapabilities));

        let req = AmdCppcReq {
            max_perf: 236,
            min_perf: 16,
            des_perf: 0,
            epp: 0x80,
        };
        assert_eq!(req.validate_against(cap), Ok(()));
        assert_eq!(AmdCppcReq::decode(req.encode()), req);

        let clamped = (AmdCppcReq {
            max_perf: 255,
            min_perf: 4,
            des_perf: 250,
            epp: 0x40,
        })
        .clamp_to(cap);
        assert_eq!(clamped.validate_against(cap), Ok(()));
        assert_eq!(clamped.min_perf, 16);
        assert_eq!(clamped.max_perf, 236);
        assert_eq!(clamped.des_perf, 236);

        let req2 = AmdCppcReq2 { floor_perf: 64 };
        let raw2 = req2.encode_with_prev(0xABCD_0000_0000_00FF);
        assert_eq!(AmdCppcReq2::decode(raw2), req2);
        assert_eq!(raw2 >> 8, 0x00AB_CD00_0000_0000);
        assert_eq!(req2.validate_against(cap), Ok(()));
        assert_eq!(
            (AmdCppcReq2 { floor_perf: 250 }).validate_against(cap),
            Err(AmdCppcError::InvalidRequestBounds)
        );
    }

    #[test]
    fn freq_perf_math_and_mode_parsing() {
        let cap = AmdCppcCap1 {
            lowest_perf: 16,
            lowest_nonlinear_perf: 48,
            nominal_perf: 166,
            highest_perf: 236,
            floor_perf_cnt: 0,
        };
        assert_eq!(freq_to_perf(cap, 4_300_000, 4_300_000), Ok(166));
        assert_eq!(perf_to_freq(cap, 4_300_000, 166), Ok(4_300_000));
        assert_eq!(freq_to_perf(cap, 4_300_000, 9_000_000), Ok(236));
        assert_eq!(freq_to_perf(cap, 4_300_000, 100_000), Ok(16));
        assert_eq!(
            freq_to_perf(cap, 0, 3_000_000),
            Err(AmdCppcError::ZeroNominal)
        );
        assert_eq!(AmdPstateMode::parse("active"), Ok(AmdPstateMode::Active));
        assert_eq!(AmdPstateMode::parse("guided"), Ok(AmdPstateMode::Guided));
        assert_eq!(
            AmdPstateMode::parse("bogus"),
            Err(AmdCppcError::UnknownMode)
        );
    }
}
