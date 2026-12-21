//! Bounded Kani CBMC harnesses for `libkernel-cpufreq-amd`.
//!
//! Written with zero `kani::assume` / `kani::any_where` escapes.

use crate::cppc::{AmdCppcCap1, AmdCppcReq, AmdCppcReq2, freq_to_perf, perf_to_freq};
use crate::epp::{AmdCpuCoreType, epp_values_for_soc};
use crate::hfi::{
    AMD_HETERO_RANKING_TABLE_MAX_VER, AMD_HETERO_RANKING_TABLE_MIN_VER, hfi_apic_enabled,
    parse_amd_hfi_class_cap, parse_amd_hfi_header,
};
use crate::x3d_cas::{AmdX3dMode, CAS_X3D_MODE_BIAS, CasCoreInfo, cas_effective_rank};

#[kani::proof]
fn amd_cppc_cap1_and_req_roundtrip() {
    let raw_cap: u64 = kani::any();
    let cap = AmdCppcCap1::decode(raw_cap);
    assert!(AmdCppcCap1::decode(cap.encode()) == cap);
    if cap.validate().is_ok() {
        assert!(cap.lowest_perf <= cap.lowest_nonlinear_perf);
        assert!(cap.lowest_nonlinear_perf <= cap.nominal_perf);
        assert!(cap.nominal_perf <= cap.highest_perf);
        assert!(cap.nominal_perf > 0 && cap.highest_perf > 0);
    }

    let raw_req: u64 = kani::any();
    let req = AmdCppcReq::decode(raw_req);
    assert!(AmdCppcReq::decode(req.encode()) == req);
    if cap.validate().is_ok() {
        let clamped = req.clamp_to(cap);
        assert!(clamped.validate_against(cap).is_ok());
    }
}

#[kani::proof]
fn amd_cppc_req2_floor_perf_roundtrip() {
    let prev: u64 = kani::any();
    let floor: u8 = kani::any();
    let encoded = (AmdCppcReq2 { floor_perf: floor }).encode_with_prev(prev);
    assert!(AmdCppcReq2::decode(encoded).floor_perf == floor);
    assert!((encoded & !0xFFu64) == (prev & !0xFFu64));
}

#[kani::proof]
fn amd_freq_perf_conversion_bounded_and_no_panic() {
    let cap = AmdCppcCap1::decode(kani::any());
    let nom_freq: u32 = kani::any();
    let target: u32 = kani::any();
    if let Ok(perf) = freq_to_perf(cap, nom_freq, target) {
        assert!(perf >= cap.lowest_perf && perf <= cap.highest_perf);
        assert!(perf_to_freq(cap, nom_freq, perf).is_ok());
    }
}

#[kani::proof]
fn amd_zen6_epp_lookup_bounded_and_monotonic() {
    let family: u8 = kani::any();
    let model: u8 = kani::any();
    let core_type = match kani::any::<u8>() % 4 {
        0 => AmdCpuCoreType::Any,
        1 => AmdCpuCoreType::Performance,
        2 => AmdCpuCoreType::Efficiency,
        _ => AmdCpuCoreType::LowPower,
    };
    let row = epp_values_for_soc(family, model, core_type);
    assert!(row.is_monotonic());
}

#[kani::proof]
fn amd_x3d_mode_and_cas_rank_no_overflow() {
    let core = CasCoreInfo {
        cpu_id: kani::any(),
        prefcore_ranking: kani::any(),
        has_vcache: kani::any(),
        online: kani::any(),
    };
    let mode = if kani::any::<bool>() {
        AmdX3dMode::Cache
    } else {
        AmdX3dMode::Frequency
    };
    let rank = cas_effective_rank(core, mode);
    if !core.online {
        assert!(rank == 0);
    } else {
        assert!(rank <= CAS_X3D_MODE_BIAS + u8::MAX as u16);
    }
}

#[kani::proof]
fn amd_hfi_header_and_bitmap_fail_closed() {
    let buf: [u8; 32] = kani::any();
    if let Ok(hdr) = parse_amd_hfi_header(&buf) {
        assert!(hdr.version_number >= AMD_HETERO_RANKING_TABLE_MIN_VER);
        assert!(hdr.version_number <= AMD_HETERO_RANKING_TABLE_MAX_VER);
        let _ = hfi_apic_enabled(&buf, hdr, kani::any::<u8>() as u32);
        let _ = parse_amd_hfi_class_cap(
            &buf,
            hdr,
            kani::any::<u8>() as usize,
            kani::any::<u8>() as usize,
        );
    }
}
