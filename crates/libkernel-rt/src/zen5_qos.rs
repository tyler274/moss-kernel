//! Pure-safe AMD Zen 5 L3 CAT/CDP and MBA register encoders and validators.
//!
//! MSR addresses and bitfields match Linux `v7.4`
//! (`arch/x86/include/asm/msr-index.h`, `include/linux/resctrl.h`,
//! `arch/x86/kernel/cpu/resctrl/internal.h`):
//! - `MSR_IA32_L3_QOS_CFG` (`0x0000_0C81`): bit `0` = `L3_QOS_CDP_ENABLE`
//! - `MSR_IA32_QM_EVTSEL` (`0x0000_0C8D`): monitoring event + `RMID`
//! - `MSR_IA32_QM_CTR` (`0x0000_0C8E`): bit `63` = error, bit `62` = unavailable
//! - `MSR_IA32_PQR_ASSOC` (`0x0000_0C8F`): `CLOSID[63:32]` | `RMID[31:0]`
//! - `MSR_IA32_L3_CBM_BASE` (`0x0000_0C90`): unified `base + clos`;
//!   with CDP enabled `DATA = base + 2*clos`, `CODE = base + 2*clos + 1`
//! - `MSR_IA32_MBA_THRTL_BASE` (`0x0000_0D50`): Intel delay-percent throttle
//! - `MSR_IA32_MBA_BW_BASE` (`0xC000_0200`): AMD Zen 5 bandwidth cap (MiB/s)
//!
//! Nothing here executes `wrmsr`/`rdmsr`; this module only validates and encodes
//! [`MsrWriteOp`] plans for the kernel TCB.

use crate::RtError;
use crate::cache_partition::{CatCapabilities, CatPlan, WayMask};

/// `MSR_IA32_L3_QOS_CFG`: L3 QoS global configuration (`CDP_EN` = bit `0`).
pub const MSR_IA32_L3_QOS_CFG: u32 = 0x0000_0C81;
/// `L3_QOS_CDP_ENABLE` bit inside [`MSR_IA32_L3_QOS_CFG`].
pub const L3_QOS_CDP_ENABLE: u64 = 0x01;
/// `MSR_IA32_QM_EVTSEL`: QoS Monitoring event selector.
pub const MSR_IA32_QM_EVTSEL: u32 = 0x0000_0C8D;
/// `MSR_IA32_QM_CTR`: QoS Monitoring counter readout.
pub const MSR_IA32_QM_CTR: u32 = 0x0000_0C8E;
/// Error flag in [`MSR_IA32_QM_CTR`] (bit `63`).
pub const QM_CTR_ERROR: u64 = 1u64 << 63;
/// Unavailable flag in [`MSR_IA32_QM_CTR`] (bit `62`).
pub const QM_CTR_UNAVAILABLE: u64 = 1u64 << 62;
/// Data value mask in [`MSR_IA32_QM_CTR`] (bits `61:0`).
pub const QM_CTR_VALUE_MASK: u64 = (1u64 << 62) - 1;
/// `MSR_IA32_PQR_ASSOC`: active per-CPU `CLOSID` (high 32 bits) and `RMID` (low 32 bits).
pub const MSR_IA32_PQR_ASSOC: u32 = 0x0000_0C8F;
/// `MSR_IA32_L3_CBM_BASE`: L3 Cache Allocation Technology CBM register array base.
pub const MSR_IA32_L3_CBM_BASE: u32 = 0x0000_0C90;
/// `MSR_IA32_MBA_THRTL_BASE`: Intel Memory Bandwidth Allocation delay-throttle MSR base.
pub const MSR_IA32_MBA_THRTL_BASE: u32 = 0x0000_0D50;
/// `MSR_IA32_MBA_BW_BASE`: AMD Zen 5 Memory Bandwidth Allocation limit MSR base.
pub const MSR_IA32_MBA_BW_BASE: u32 = 0xC000_0200;

/// Event ID for L3 cache occupancy monitoring (`QOS_L3_OCCUP_EVENT_ID`).
pub const QOS_L3_OCCUP_EVENT_ID: u8 = 0x01;
/// Event ID for total local memory bandwidth monitoring (`QOS_L3_MBM_TOTAL_EVENT_ID`).
pub const QOS_L3_MBM_TOTAL_EVENT_ID: u8 = 0x02;
/// Event ID for local memory bandwidth monitoring (`QOS_L3_MBM_LOCAL_EVENT_ID`).
pub const QOS_L3_MBM_LOCAL_EVENT_ID: u8 = 0x03;

/// Pure-safe description of a single validated architectural MSR write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsrWriteOp {
    /// MSR index to write.
    pub msr: u32,
    /// Validated 64-bit register value.
    pub value: u64,
}

/// Reason a [`MSR_IA32_QM_CTR`] readout did not yield a valid counter value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QmReadError {
    /// Hardware set the `ERROR` bit (`bit 63`).
    HardwareError,
    /// Hardware set the `UNAVAILABLE` bit (`bit 62`).
    Unavailable,
}

/// Hardware QoS capabilities covering L3 CAT/CDP, MBA, and PQM/RMID limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zen5QosCaps {
    /// L3 CAT capabilities (CBM width, total CLOS count, contiguity, CDP support).
    pub cat: CatCapabilities,
    /// Maximum supported `RMID` (inclusive), or `0` if monitoring is unavailable.
    pub max_rmid: u32,
    /// Whether AMD-style bandwidth-limit MBA (`0xC000_0200`) is supported.
    pub amd_mba_bw: bool,
    /// Whether Intel-style delay-percent MBA (`0x0000_0D50`) is supported.
    pub intel_mba_thrtl: bool,
    /// Number of MBA CLOS entries (including `CLOS 0`).
    pub mba_num_clos: u16,
    /// Maximum MBA bandwidth limit (MiB/s) or maximum delay percentage (`0..=100`).
    pub mba_max_value: u32,
}

impl Zen5QosCaps {
    /// Effective number of addressable L3 CAT CLOS entries given `cdp_enabled`.
    ///
    /// When CDP is enabled, each logical CLOS consumes two adjacent CBM MSRs
    /// (`DATA` at `2 * clos` and `CODE` at `2 * clos + 1`), halving `num_clos`.
    #[inline]
    pub const fn effective_cat_clos(self, cdp_enabled: bool) -> u16 {
        if cdp_enabled {
            (self.cat.num_clos as u16) / 2
        } else {
            self.cat.num_clos as u16
        }
    }

    /// Valid full CBM bitmask (`(1 << cbm_len) - 1`, or `u32::MAX` for 32 ways).
    #[inline]
    pub const fn full_cbm_mask(self) -> Option<u32> {
        if self.cat.cbm_len == 0 || self.cat.cbm_len > 32 {
            None
        } else if self.cat.cbm_len == 32 {
            Some(u32::MAX)
        } else {
            Some((1u32 << self.cat.cbm_len) - 1)
        }
    }
}

/// Computes the resctrl config index matching Linux `v7.4` `resctrl_get_config_index`.
#[inline]
pub const fn l3_cbm_msr_index(clos_id: u16, cdp_enabled: bool, is_code: bool) -> Option<u32> {
    let offset = if cdp_enabled {
        let Some(doubled) = (clos_id as u32).checked_mul(2) else {
            return None;
        };
        if is_code {
            match doubled.checked_add(1) {
                Some(v) => v,
                None => return None,
            }
        } else {
            doubled
        }
    } else if is_code {
        return None;
    } else {
        clos_id as u32
    };
    MSR_IA32_L3_CBM_BASE.checked_add(offset)
}

fn validate_cbm(mask: u32, caps: Zen5QosCaps) -> Result<(), RtError> {
    let full = caps.full_cbm_mask().ok_or(RtError::InvalidCachePlan)?;
    if mask == 0 || mask & !full != 0 {
        return Err(RtError::InvalidCachePlan);
    }
    if caps.cat.contiguous_cbm {
        let shifted = mask >> mask.trailing_zeros();
        if shifted & shifted.wrapping_add(1) != 0 {
            return Err(RtError::InvalidCachePlan);
        }
    }
    Ok(())
}

/// Encodes `MSR_IA32_L3_QOS_CFG` enabling or disabling L3 CDP.
pub const fn encode_l3_qos_cfg(
    cdp_enabled: bool,
    caps: Zen5QosCaps,
) -> Result<MsrWriteOp, RtError> {
    if cdp_enabled && !caps.cat.cdp {
        return Err(RtError::CacheIsolationUnenforceable);
    }
    Ok(MsrWriteOp {
        msr: MSR_IA32_L3_QOS_CFG,
        value: if cdp_enabled { L3_QOS_CDP_ENABLE } else { 0 },
    })
}

/// Encodes `MSR_IA32_PQR_ASSOC` packing `clos_id` into bits `63:32` and `rmid` into `31:0`.
pub const fn encode_pqr_assoc(
    clos_id: u16,
    rmid: u32,
    cdp_enabled: bool,
    caps: Zen5QosCaps,
) -> Result<MsrWriteOp, RtError> {
    if cdp_enabled && !caps.cat.cdp {
        return Err(RtError::CacheIsolationUnenforceable);
    }
    let max_clos = caps.effective_cat_clos(cdp_enabled);
    if max_clos == 0 || clos_id >= max_clos {
        return Err(RtError::InvalidCachePlan);
    }
    if rmid > caps.max_rmid {
        return Err(RtError::InvalidCachePlan);
    }
    let value = ((clos_id as u64) << 32) | (rmid as u64);
    Ok(MsrWriteOp {
        msr: MSR_IA32_PQR_ASSOC,
        value,
    })
}

/// Decodes a `MSR_IA32_PQR_ASSOC` register value back into `(clos_id, rmid)`.
#[inline]
pub const fn decode_pqr_assoc(raw: u64) -> (u32, u32) {
    ((raw >> 32) as u32, raw as u32)
}

/// Encodes one (`Unified`) or two (`Split` under CDP) `MSR_IA32_L3_CBM_BASE` writes.
///
/// Under CDP (`cdp_enabled == true`), slot `0` is `DATA` (`base + 2*clos`) and
/// slot `1` is `CODE` (`base + 2*clos + 1`), matching Linux `v7.4`.
pub fn encode_l3_cat_mask(
    clos_id: u16,
    ways: WayMask,
    cdp_enabled: bool,
    caps: Zen5QosCaps,
) -> Result<[Option<MsrWriteOp>; 2], RtError> {
    if cdp_enabled && !caps.cat.cdp {
        return Err(RtError::CacheIsolationUnenforceable);
    }
    let max_clos = caps.effective_cat_clos(cdp_enabled);
    if max_clos == 0 || clos_id >= max_clos {
        return Err(RtError::InvalidCachePlan);
    }
    match (cdp_enabled, ways) {
        (false, WayMask::Unified(mask)) => {
            validate_cbm(mask, caps)?;
            let msr = l3_cbm_msr_index(clos_id, false, false).ok_or(RtError::InvalidCachePlan)?;
            Ok([
                Some(MsrWriteOp {
                    msr,
                    value: u64::from(mask),
                }),
                None,
            ])
        }
        (false, WayMask::Split { .. }) => Err(RtError::CacheIsolationUnenforceable),
        (true, WayMask::Unified(mask)) => {
            validate_cbm(mask, caps)?;
            let data_msr =
                l3_cbm_msr_index(clos_id, true, false).ok_or(RtError::InvalidCachePlan)?;
            let code_msr =
                l3_cbm_msr_index(clos_id, true, true).ok_or(RtError::InvalidCachePlan)?;
            Ok([
                Some(MsrWriteOp {
                    msr: data_msr,
                    value: u64::from(mask),
                }),
                Some(MsrWriteOp {
                    msr: code_msr,
                    value: u64::from(mask),
                }),
            ])
        }
        (true, WayMask::Split { code, data }) => {
            validate_cbm(code, caps)?;
            validate_cbm(data, caps)?;
            let data_msr =
                l3_cbm_msr_index(clos_id, true, false).ok_or(RtError::InvalidCachePlan)?;
            let code_msr =
                l3_cbm_msr_index(clos_id, true, true).ok_or(RtError::InvalidCachePlan)?;
            Ok([
                Some(MsrWriteOp {
                    msr: data_msr,
                    value: u64::from(data),
                }),
                Some(MsrWriteOp {
                    msr: code_msr,
                    value: u64::from(code),
                }),
            ])
        }
    }
}

/// Encodes an AMD Zen 5 `MSR_IA32_MBA_BW_BASE + clos_id` bandwidth limit (MiB/s).
pub const fn encode_amd_mba_bw(
    clos_id: u16,
    limit_mbps: u32,
    caps: Zen5QosCaps,
) -> Result<MsrWriteOp, RtError> {
    if !caps.amd_mba_bw {
        return Err(RtError::MemGuardUnavailable);
    }
    if clos_id >= caps.mba_num_clos || limit_mbps == 0 || limit_mbps > caps.mba_max_value {
        return Err(RtError::InvalidCachePlan);
    }
    let Some(msr) = MSR_IA32_MBA_BW_BASE.checked_add(clos_id as u32) else {
        return Err(RtError::InvalidCachePlan);
    };
    Ok(MsrWriteOp {
        msr,
        value: limit_mbps as u64,
    })
}

/// Encodes an Intel `MSR_IA32_MBA_THRTL_BASE + clos_id` delay-percent throttle.
pub const fn encode_intel_mba_delay(
    clos_id: u16,
    delay_pct: u32,
    caps: Zen5QosCaps,
) -> Result<MsrWriteOp, RtError> {
    if !caps.intel_mba_thrtl {
        return Err(RtError::MemGuardUnavailable);
    }
    if clos_id >= caps.mba_num_clos || delay_pct > caps.mba_max_value || delay_pct > 100 {
        return Err(RtError::InvalidCachePlan);
    }
    let Some(msr) = MSR_IA32_MBA_THRTL_BASE.checked_add(clos_id as u32) else {
        return Err(RtError::InvalidCachePlan);
    };
    Ok(MsrWriteOp {
        msr,
        value: delay_pct as u64,
    })
}

/// Encodes `MSR_IA32_QM_EVTSEL` for reading occupancy or bandwidth for `rmid`.
pub const fn encode_qm_evtsel(
    event_id: u8,
    rmid: u32,
    caps: Zen5QosCaps,
) -> Result<MsrWriteOp, RtError> {
    if !matches!(
        event_id,
        QOS_L3_OCCUP_EVENT_ID | QOS_L3_MBM_TOTAL_EVENT_ID | QOS_L3_MBM_LOCAL_EVENT_ID
    ) {
        return Err(RtError::InvalidCachePlan);
    }
    if caps.max_rmid == 0 || rmid > caps.max_rmid {
        return Err(RtError::InvalidCachePlan);
    }
    Ok(MsrWriteOp {
        msr: MSR_IA32_QM_EVTSEL,
        value: ((rmid as u64) << 32) | (event_id as u64),
    })
}

/// Decodes a raw `MSR_IA32_QM_CTR` value, rejecting hardware `ERROR` and `UNAVAILABLE`.
#[inline]
pub const fn decode_qm_ctr(raw: u64) -> Result<u64, QmReadError> {
    if raw & QM_CTR_ERROR != 0 {
        Err(QmReadError::HardwareError)
    } else if raw & QM_CTR_UNAVAILABLE != 0 {
        Err(QmReadError::Unavailable)
    } else {
        Ok(raw & QM_CTR_VALUE_MASK)
    }
}

/// Compiles a validated [`CatPlan`] into an ordered sequence of [`MsrWriteOp`] writes:
/// `MSR_IA32_L3_QOS_CFG` first, then each partition's `CLOS i + 1` CBM mask register(s).
///
/// Returns the number of writes stored into `out`.
pub fn compile_cat_plan_msrs(
    plan: &CatPlan,
    caps: Zen5QosCaps,
    cdp_enabled: bool,
    out: &mut [MsrWriteOp],
) -> Result<usize, RtError> {
    if cdp_enabled && !caps.cat.cdp {
        return Err(RtError::CacheIsolationUnenforceable);
    }
    let mut written = 0usize;
    let push = |out: &mut [MsrWriteOp], idx: &mut usize, op: MsrWriteOp| -> Result<(), RtError> {
        let slot = out.get_mut(*idx).ok_or(RtError::CapacityExceeded)?;
        *slot = op;
        *idx += 1;
        Ok(())
    };

    push(out, &mut written, encode_l3_qos_cfg(cdp_enabled, caps)?)?;
    for (i, entry) in plan.entries().iter().enumerate() {
        let clos_id = u16::try_from(i + 1).map_err(|_| RtError::CapacityExceeded)?;
        let ops = encode_l3_cat_mask(clos_id, entry.ways, cdp_enabled, caps)?;
        for op in ops.into_iter().flatten() {
            push(out, &mut written, op)?;
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache_partition::{CatRequest, Criticality};
    use crate::partition::PartitionId;

    const ZEN5_CAPS: Zen5QosCaps = Zen5QosCaps {
        cat: CatCapabilities {
            cbm_len: 16,
            num_clos: 16,
            contiguous_cbm: false,
            cdp: true,
        },
        max_rmid: 255,
        amd_mba_bw: true,
        intel_mba_thrtl: false,
        mba_num_clos: 16,
        mba_max_value: 204_800,
    };

    #[test]
    fn zen5_cat_cdp_and_pqr_assoc_match_linux_v74_layout() {
        assert_eq!(
            encode_l3_qos_cfg(true, ZEN5_CAPS),
            Ok(MsrWriteOp {
                msr: 0x0C81,
                value: 1,
            })
        );
        let pqr = encode_pqr_assoc(3, 42, true, ZEN5_CAPS).unwrap();
        assert_eq!(pqr.msr, 0x0C8F);
        assert_eq!(decode_pqr_assoc(pqr.value), (3, 42));
        // CDP halves effective CLOS: 16 / 2 = 8 (0..=7 valid, 8 rejected).
        assert_eq!(
            encode_pqr_assoc(8, 0, true, ZEN5_CAPS),
            Err(RtError::InvalidCachePlan)
        );
        assert_eq!(
            encode_pqr_assoc(0, 256, true, ZEN5_CAPS),
            Err(RtError::InvalidCachePlan)
        );

        let split = encode_l3_cat_mask(
            2,
            WayMask::Split {
                code: 0x00F0,
                data: 0x000F,
            },
            true,
            ZEN5_CAPS,
        )
        .unwrap();
        assert_eq!(
            split,
            [
                Some(MsrWriteOp {
                    msr: 0x0C90 + 4, // DATA = 2 * clos
                    value: 0x000F,
                }),
                Some(MsrWriteOp {
                    msr: 0x0C90 + 5, // CODE = 2 * clos + 1
                    value: 0x00F0,
                }),
            ]
        );
        assert_eq!(
            encode_l3_cat_mask(
                1,
                WayMask::Split {
                    code: 0x0F,
                    data: 0xF0
                },
                false,
                ZEN5_CAPS
            ),
            Err(RtError::CacheIsolationUnenforceable)
        );
    }

    #[test]
    fn amd_mba_bw_intel_delay_and_qm_ctr_validation() {
        assert_eq!(
            encode_amd_mba_bw(2, 12_800, ZEN5_CAPS),
            Ok(MsrWriteOp {
                msr: 0xC000_0202,
                value: 12_800,
            })
        );
        assert_eq!(
            encode_amd_mba_bw(2, 0, ZEN5_CAPS),
            Err(RtError::InvalidCachePlan)
        );
        assert_eq!(
            encode_intel_mba_delay(1, 50, ZEN5_CAPS),
            Err(RtError::MemGuardUnavailable)
        );
        let ev = encode_qm_evtsel(QOS_L3_OCCUP_EVENT_ID, 7, ZEN5_CAPS).unwrap();
        assert_eq!(ev.msr, 0x0C8D);
        assert_eq!(ev.value, (7u64 << 32) | 1);
        assert_eq!(
            decode_qm_ctr(QM_CTR_ERROR | 123),
            Err(QmReadError::HardwareError)
        );
        assert_eq!(
            decode_qm_ctr(QM_CTR_UNAVAILABLE | 123),
            Err(QmReadError::Unavailable)
        );
        assert_eq!(decode_qm_ctr(0x1234), Ok(0x1234));
    }

    #[test]
    fn compile_cat_plan_emits_cfg_and_per_clos_masks() {
        let plan = CatPlan::new(
            ZEN5_CAPS.cat,
            &[
                CatRequest {
                    partition: PartitionId(1),
                    criticality: Criticality::Safety,
                    ways: WayMask::Split {
                        code: 0x0003,
                        data: 0x000C,
                    },
                },
                CatRequest {
                    partition: PartitionId(2),
                    criticality: Criticality::BestEffort,
                    ways: WayMask::Unified(0xFFF0),
                },
            ],
        )
        .unwrap();
        let mut ops = [MsrWriteOp { msr: 0, value: 0 }; 8];
        let n = compile_cat_plan_msrs(&plan, ZEN5_CAPS, true, &mut ops).unwrap();
        assert_eq!(n, 5); // 1 cfg + 2 for CLOS 1 + 2 for CLOS 2
        assert_eq!(ops[0].msr, MSR_IA32_L3_QOS_CFG);
        assert_eq!(ops[1].msr, MSR_IA32_L3_CBM_BASE + 2);
        assert_eq!(ops[2].msr, MSR_IA32_L3_CBM_BASE + 3);
        assert_eq!(ops[3].msr, MSR_IA32_L3_CBM_BASE + 4);
        assert_eq!(ops[4].msr, MSR_IA32_L3_CBM_BASE + 5);
        assert_eq!(
            compile_cat_plan_msrs(&plan, ZEN5_CAPS, true, &mut ops[..2]),
            Err(RtError::CapacityExceeded)
        );
    }
}
