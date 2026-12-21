//! Zero-`kani::assume` Kani verification harnesses for `libkernel-cpufreq-intel`.

use crate::hfi::{HfiFeatures, encode_hw_feedback_ptr, parse_hfi_cpu_entry};
use crate::hwp::{HWP_ACTIVITY_WINDOW_MASK, HwpCapabilities, HwpRequest, encode_epb};
use crate::itmt::{ItmtCoreEntry, ItmtCoreInput, rank_itmt_cores};
use crate::thermal::{PackageThermInterrupt, PackageThermStatus, ThermalLvtEntry};

#[kani::proof]
fn kani_hwp_request_roundtrip_and_bounds() {
    let caps = HwpCapabilities::from_msr(kani::any());
    assert_eq!(HwpCapabilities::from_msr(caps.to_msr()), caps);

    let req = HwpRequest {
        min_perf: kani::any(),
        max_perf: kani::any(),
        desired_perf: kani::any(),
        epp: kani::any(),
        activity_window: kani::any(),
        package_control: kani::any(),
    };
    if let Ok(raw) = req.try_to_msr() {
        assert!(req.activity_window <= HWP_ACTIVITY_WINDOW_MASK);
        assert_eq!(HwpRequest::from_msr(raw), req);
    } else {
        assert!(req.activity_window > HWP_ACTIVITY_WINDOW_MASK);
    }

    if req.validate_against(caps).is_ok() {
        assert!(req.min_perf <= req.max_perf);
        assert!(req.min_perf >= caps.lowest);
        assert!(req.max_perf <= caps.highest);
        if req.desired_perf != 0 {
            assert!(req.desired_perf >= req.min_perf);
            assert!(req.desired_perf <= req.max_perf);
        }
    }

    let epb: u8 = kani::any();
    assert_eq!(encode_epb(epb).is_ok(), epb <= 15);
}

#[kani::proof]
fn kani_hfi_features_and_table_parse_bounds_safe() {
    let edx: u32 = kani::any();
    let table: [u8; 40] = kani::any();
    let cpu_index: i16 = kani::any();

    if let Ok(feats) = HfiFeatures::from_cpuid6_edx(edx) {
        assert!(feats.perf_supported);
        assert!(feats.nr_table_pages >= 1 && feats.nr_table_pages <= 16);
        assert!(feats.hdr_size >= 8 && feats.cpu_stride >= 8);
        if let Ok((_, data)) = parse_hfi_cpu_entry(&table, &feats, cpu_index) {
            assert!(cpu_index >= 0);
            assert!(data.scale_perf_1024() <= 1020);
            assert!(data.scale_ee_1024() <= 1020);
        }
    }

    let pa: u64 = kani::any();
    let valid: bool = kani::any();
    if let Ok(encoded) = encode_hw_feedback_ptr(pa, valid) {
        assert!(pa != 0);
        assert_eq!(pa & 0x0FFF, 0);
        assert_eq!((encoded & 1) != 0, valid);
    }
}

#[kani::proof]
fn kani_thermal_lvt_and_pkg_status_roundtrip() {
    let lvt = ThermalLvtEntry {
        vector: kani::any(),
        delivery_mode: kani::any::<u8>() & 0b111,
        masked: kani::any(),
    };
    assert_eq!(ThermalLvtEntry::from_raw(lvt.to_raw()), lvt);
    assert!(lvt.enforce_rt_isolation(true).masked);

    let status_raw: u64 = kani::any();
    let status = PackageThermStatus::from_msr(status_raw);
    assert_eq!(PackageThermStatus::from_msr(status.to_msr()), status);

    let int_raw: u64 = kani::any();
    let irq = PackageThermInterrupt::from_msr(int_raw);
    assert_eq!(PackageThermInterrupt::from_msr(irq.to_msr()), irq);
}

#[kani::proof]
fn kani_itmt_rank_preserves_monotonic_order_and_bounds() {
    let inputs = [
        ItmtCoreInput {
            cpu_id: 0,
            highest_perf: kani::any(),
        },
        ItmtCoreInput {
            cpu_id: 1,
            highest_perf: kani::any(),
        },
        ItmtCoreInput {
            cpu_id: 2,
            highest_perf: kani::any(),
        },
        ItmtCoreInput {
            cpu_id: 3,
            highest_perf: kani::any(),
        },
    ];
    let mut out = [ItmtCoreEntry::default(); 4];
    let capable = rank_itmt_cores(&inputs, &mut out);

    let mut i = 0;
    while i < 4 {
        assert!(out[i].priority <= 1024);
        if i > 0 {
            assert!(
                out[i - 1].highest_perf > out[i].highest_perf
                    || (out[i - 1].highest_perf == out[i].highest_perf
                        && out[i - 1].cpu_id < out[i].cpu_id)
            );
        }
        if !capable {
            assert!(!out[i].is_favored);
        }
        i += 1;
    }
}
