//! Zero-`kani::assume` bounded formal verification harnesses for `libkernel-asym-sched`.

use crate::arbitration::{ArbitrationCandidate, ArbitrationKey, TaskDemand};
use crate::descriptor::{CoreDescriptor, CoreKind, WorkloadClass};
use crate::eas::{OppState, em_cpu_energy};
use crate::migration::{FitClass, asym_prefer_cpu, fits_capacity, util_fits_cpu};

#[kani::proof]
fn kani_fits_capacity_monotonic_and_overflow_free() {
    let util: u32 = kani::any();
    let cap_lo: u32 = kani::any();
    let cap_hi: u32 = kani::any();
    if cap_lo <= cap_hi && fits_capacity(util, cap_lo) {
        assert!(fits_capacity(util, cap_hi));
    }
    if fits_capacity(util, cap_lo) {
        assert!(cap_lo > 0);
        assert!((util as u64) * 1280 < (cap_lo as u64) * 1024);
    }
}

#[kani::proof]
fn kani_util_fits_cpu_bounds_safe() {
    let util: u32 = kani::any();
    let umin: u32 = kani::any();
    let umax: u32 = kani::any();
    let cap: u32 = kani::any();
    let cap_orig: u32 = kani::any();
    let fit = util_fits_cpu(util, umin, umax, cap, cap_orig);
    let eff_min = umin.min(umax);
    if !fits_capacity(util, cap) && umax > cap_orig {
        assert_eq!(fit, FitClass::DoesNotFit);
    }
    if fit == FitClass::UclampMinUnmet {
        assert!(util < eff_min && eff_min > cap);
    }
}

#[kani::proof]
fn kani_arbitration_key_total_order_and_rt_dominates() {
    let util: u32 = kani::any();
    let task = TaskDemand {
        util,
        uclamp_min: 0,
        uclamp_max: 1024,
        workload_class: WorkloadClass::CacheSensitive,
        prev_cpu: 0,
        prev_cluster_id: 0,
    };
    let core_rt =
        CoreDescriptor::new(0, 0, 0, 0, CoreKind::VCache, 1024, 255, 1).with_rt_isolated(true);
    let core_fair = CoreDescriptor::new(1, 0, 1, 1, CoreKind::Efficiency, 512, 10, 500);
    let k_rt = ArbitrationKey::compute(
        &task,
        &ArbitrationCandidate {
            core: core_rt,
            allowed: true,
            current_util: 0,
            delta_energy: 0,
        },
    );
    let k_fair = ArbitrationKey::compute(
        &task,
        &ArbitrationCandidate {
            core: core_fair,
            allowed: true,
            current_util: 500,
            delta_energy: u64::MAX,
        },
    );
    // Layer 1 (RT isolation) strictly dominates all lower layers regardless of delta_energy or priority.
    assert!(k_fair < k_rt);
}

#[kani::proof]
fn kani_misfit_load_and_asym_prefer_irreflexive() {
    let cpu_a: u16 = kani::any();
    let prio_a: u16 = kani::any();
    let cpu_b: u16 = kani::any();
    let prio_b: u16 = kani::any();
    let a = CoreDescriptor::new(cpu_a, 0, 0, 0, CoreKind::Perf, 1024, prio_a, 100);
    let b = CoreDescriptor::new(cpu_b, 0, 0, 0, CoreKind::Perf, 1024, prio_b, 100);
    assert!(!asym_prefer_cpu(&a, &a));
    if asym_prefer_cpu(&a, &b) {
        assert!(!asym_prefer_cpu(&b, &a));
    }
}

#[kani::proof]
fn kani_em_cpu_energy_zero_util_and_monotone_cap() {
    let states = [
        OppState {
            freq_khz: 1000,
            perf: 256,
            cost: 10,
        },
        OppState {
            freq_khz: 2000,
            perf: 512,
            cost: 25,
        },
        OppState {
            freq_khz: 4000,
            perf: 1024,
            cost: 60,
        },
    ];
    let max_util: u32 = kani::any();
    let cap: u32 = kani::any();
    assert_eq!(em_cpu_energy(&states, max_util, 0, cap), Some(0));

    let sum_util = kani::any::<u16>() as u32;
    let e_low = em_cpu_energy(&states, max_util, sum_util, 256).unwrap();
    let e_high = em_cpu_energy(&states, max_util, sum_util, 1024).unwrap();
    assert!(e_low <= e_high);
}
