//! Pure-safe `#![no_std]` firmware-assisted asymmetric scheduler arbitration.
//!
//! Provides topology descriptors ([`CoreDescriptor`], [`CoreKind`]), firmware
//! workload class ratings ([`ClassRating`], [`CpuClassTable`]), the 5-layer
//! strict lexicographic arbitration lattice ([`ArbitrationKey`],
//! [`arbitrate_candidates`]), Linux `v7.4` misfit migration and `asym_packing`
//! helpers, and integer Energy-Aware Scheduling (EAS) `delta-E` evaluation.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod arbitration;
pub mod descriptor;
pub mod eas;
pub mod migration;

#[cfg(kani)]
mod kani_proofs;

pub use arbitration::{
    ArbitrationCandidate, ArbitrationDecision, ArbitrationKey, ArbitrationLayer, TaskDemand,
    arbitrate_candidates,
};
pub use descriptor::{
    ClassRating, CoreDescriptor, CoreKind, CpuClassTable, MAX_WORKLOAD_CLASSES,
    SCHED_CAPACITY_SCALE, WorkloadClass,
};
pub use eas::{
    EasConfig, EasDelta, OppState, PdCpuLoad, efficient_opp_state, em_cpu_energy,
    evaluate_pd_delta_e, select_energy_efficient_cpu, validate_opp_table,
};
pub use migration::{
    CAPACITY_MARGIN_DEN, CAPACITY_MARGIN_NUM, FitClass, PackingCandidate, asym_prefer_cpu,
    fits_capacity, misfit_task_load, pick_asym_packing_target, should_asym_pull,
    should_migrate_misfit, util_fits_cpu,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn cyrene_9950x3d_sample() -> [CoreDescriptor; 4] {
        let mut vcache_table = CpuClassTable::empty();
        vcache_table.set(ClassRating::new(
            WorkloadClass::CacheSensitive,
            1024,
            900,
            true,
        ));
        vcache_table.set(ClassRating::new(WorkloadClass::Scalar, 960, 880, true));
        vcache_table.set(ClassRating::new(WorkloadClass::Background, 640, 950, true));

        let mut freq_table = CpuClassTable::empty();
        freq_table.set(ClassRating::new(
            WorkloadClass::CacheSensitive,
            860,
            800,
            true,
        ));
        freq_table.set(ClassRating::new(WorkloadClass::Scalar, 1024, 820, true));
        freq_table.set(ClassRating::new(WorkloadClass::Background, 620, 850, true));

        [
            CoreDescriptor::new(0, 0, 0, 0, CoreKind::VCache, 992, 180, 110)
                .with_class_table(vcache_table),
            CoreDescriptor::new(1, 0, 0, 0, CoreKind::VCache, 992, 175, 110)
                .with_class_table(vcache_table),
            CoreDescriptor::new(8, 0, 1, 1, CoreKind::Frequency, 1024, 240, 130)
                .with_class_table(freq_table),
            CoreDescriptor::new(9, 0, 1, 1, CoreKind::Frequency, 1024, 230, 130)
                .with_class_table(freq_table),
        ]
    }

    #[test]
    fn five_layer_lattice_enforces_rt_isolation_and_class_affinity() {
        let cores = cyrene_9950x3d_sample();
        // Mark CPU 0 (V-Cache, highest match) as RT-isolated; fair placement must skip it.
        let cands = [
            ArbitrationCandidate {
                core: cores[0].with_rt_isolated(true),
                allowed: true,
                current_util: 0,
                delta_energy: 0,
            },
            ArbitrationCandidate {
                core: cores[1],
                allowed: true,
                current_util: 100,
                delta_energy: 50,
            },
            ArbitrationCandidate {
                core: cores[2],
                allowed: true,
                current_util: 0,
                delta_energy: 10,
            },
        ];

        let cache_task = TaskDemand {
            util: 300,
            uclamp_min: 0,
            uclamp_max: 1024,
            workload_class: WorkloadClass::CacheSensitive,
            prev_cpu: 8,
            prev_cluster_id: 1,
        };
        let dec = arbitrate_candidates(&cache_task, &cands).unwrap();
        assert_eq!(dec.cpu_id, 1);
        assert_eq!(dec.decided_by, ArbitrationLayer::ClassAndTopology);

        // Scalar task prefers Frequency CCD (CPU 8) over V-Cache (CPU 1) via class rating.
        let scalar_task = TaskDemand {
            util: 300,
            uclamp_min: 0,
            uclamp_max: 1024,
            workload_class: WorkloadClass::Scalar,
            prev_cpu: 1,
            prev_cluster_id: 0,
        };
        let dec_scalar = arbitrate_candidates(&scalar_task, &cands).unwrap();
        assert_eq!(dec_scalar.cpu_id, 8);
        assert_eq!(dec_scalar.decided_by, ArbitrationLayer::ClassAndTopology);

        // When every candidate is RT-isolated or disallowed, fail closed with None.
        let none_cands = [
            ArbitrationCandidate {
                core: cores[0].with_rt_isolated(true),
                allowed: true,
                current_util: 0,
                delta_energy: 0,
            },
            ArbitrationCandidate {
                core: cores[2],
                allowed: false,
                current_util: 0,
                delta_energy: 0,
            },
        ];
        assert!(arbitrate_candidates(&cache_task, &none_cands).is_none());
    }

    #[test]
    fn energy_layer_breaks_equal_class_ties_and_locality_breaks_equal_energy() {
        let e1 = CoreDescriptor::new(0, 0, 0, 0, CoreKind::Efficiency, 512, 50, 40);
        let e2 = CoreDescriptor::new(1, 0, 1, 1, CoreKind::Efficiency, 512, 80, 40);
        let task = TaskDemand {
            util: 100,
            uclamp_min: 0,
            uclamp_max: 1024,
            workload_class: WorkloadClass::Scalar,
            prev_cpu: 0,
            prev_cluster_id: 0,
        };

        // Lower delta_energy on CPU 1 beats locality on CPU 0 (Layer 4 > Layer 5).
        let by_energy = [
            ArbitrationCandidate {
                core: e1,
                allowed: true,
                current_util: 50,
                delta_energy: 120,
            },
            ArbitrationCandidate {
                core: e2,
                allowed: true,
                current_util: 50,
                delta_energy: 80,
            },
        ];
        let dec = arbitrate_candidates(&task, &by_energy).unwrap();
        assert_eq!(dec.cpu_id, 1);
        assert_eq!(dec.decided_by, ArbitrationLayer::EnergyEfficiency);

        // Equal energy and spare capacity -> prev_cpu locality wins (Layer 5).
        let by_locality = [
            ArbitrationCandidate {
                core: e1,
                allowed: true,
                current_util: 50,
                delta_energy: 80,
            },
            ArbitrationCandidate {
                core: e2,
                allowed: true,
                current_util: 50,
                delta_energy: 80,
            },
        ];
        let dec_loc = arbitrate_candidates(&task, &by_locality).unwrap();
        assert_eq!(dec_loc.cpu_id, 0);
        assert_eq!(dec_loc.decided_by, ArbitrationLayer::LocalityAndPacking);
    }

    #[test]
    fn misfit_migration_and_fits_capacity_margin() {
        let little = CoreDescriptor::new(0, 0, 0, 0, CoreKind::Little, 400, 20, 30);
        let big = CoreDescriptor::new(4, 0, 1, 1, CoreKind::Big, 1024, 100, 120);
        let big_rt = big.with_rt_isolated(true);

        // 400 * 1024 / 1280 = 320 -> 319 fits, 320 does not.
        assert!(fits_capacity(319, 400));
        assert!(!fits_capacity(320, 400));
        assert_eq!(misfit_task_load(319, 0, 0, 1024, &little), 0);
        assert_eq!(misfit_task_load(320, 0, 0, 1024, &little), 1);
        assert_eq!(misfit_task_load(500, 2048, 0, 1024, &little), 2048);

        assert!(should_migrate_misfit(&little, &big, true, 500, 0, 1024));
        assert!(!should_migrate_misfit(&little, &big_rt, true, 500, 0, 1024));
        assert!(!should_migrate_misfit(&little, &big, false, 500, 0, 1024));
        assert!(!should_migrate_misfit(&little, &big, true, 100, 0, 1024));

        // Linux v7.4 util_fits_cpu edge cases:
        // 1) uclamp_max <= capacity_orig forces fit even when real util > capacity.
        assert_eq!(util_fits_cpu(500, 0, 400, 400, 400), FitClass::Fits);
        // 2) capacity_orig == uclamp_max == 1024 does NOT mask saturation.
        assert_eq!(
            util_fits_cpu(900, 0, 1024, 1024, 1024),
            FitClass::DoesNotFit
        );
        // 3) Boosted task with uclamp_min > actual capacity returns UclampMinUnmet (-1).
        assert_eq!(
            util_fits_cpu(100, 600, 1024, 400, 400),
            FitClass::UclampMinUnmet
        );
    }

    #[test]
    fn asym_packing_selects_highest_priority_idle_eligible_core() {
        let low = CoreDescriptor::new(2, 0, 0, 0, CoreKind::Efficiency, 512, 40, 40);
        let mid = CoreDescriptor::new(1, 0, 0, 0, CoreKind::Perf, 1024, 100, 100);
        let high_busy = CoreDescriptor::new(0, 0, 0, 0, CoreKind::Perf, 1024, 200, 100);
        let highest_rt =
            CoreDescriptor::new(3, 0, 0, 0, CoreKind::Perf, 1024, 250, 100).with_rt_isolated(true);

        let src = PackingCandidate {
            core: low,
            is_idle: false,
            allowed: true,
            nr_running: 2,
        };
        let cands = [
            src,
            PackingCandidate {
                core: mid,
                is_idle: true,
                allowed: true,
                nr_running: 0,
            },
            PackingCandidate {
                core: high_busy,
                is_idle: false,
                allowed: true,
                nr_running: 1,
            },
            PackingCandidate {
                core: highest_rt,
                is_idle: true,
                allowed: true,
                nr_running: 0,
            },
        ];

        assert_eq!(pick_asym_packing_target(&low, &cands), Some(1));
        assert!(should_asym_pull(&cands[1], &src));
        assert!(!should_asym_pull(&cands[2], &src));
        assert!(!should_asym_pull(&cands[3], &src));
    }

    #[test]
    fn eas_delta_energy_prefers_efficient_little_cluster_until_overutilized() {
        let little_opps = [
            OppState {
                freq_khz: 800_000,
                perf: 200,
                cost: 5,
            },
            OppState {
                freq_khz: 1_800_000,
                perf: 450,
                cost: 12,
            },
        ];
        let big_opps = [
            OppState {
                freq_khz: 1_200_000,
                perf: 512,
                cost: 40,
            },
            OppState {
                freq_khz: 3_200_000,
                perf: 1024,
                cost: 90,
            },
        ];
        let little_cpus = [PdCpuLoad {
            cpu_id: 0,
            util: 50,
            capacity: 450,
            capacity_orig: 450,
            rt_isolated: false,
            allowed: true,
        }];
        let big_cpus = [PdCpuLoad {
            cpu_id: 4,
            util: 50,
            capacity: 1024,
            capacity_orig: 1024,
            rt_isolated: false,
            allowed: true,
        }];
        let domains = [
            (&little_opps[..], 450u32, &little_cpus[..]),
            (&big_opps[..], 1024u32, &big_cpus[..]),
        ];

        // Light task (util = 100) fits LITTLE and uses far less energy -> picks CPU 0.
        assert_eq!(
            select_energy_efficient_cpu(&domains, 4, 100, 0, 1024, EasConfig::linux_v74()),
            0
        );
        // Heavy task (util = 420) overflows LITTLE (420 * 1280 >= 450 * 1024) -> picks big CPU 4.
        assert_eq!(
            select_energy_efficient_cpu(&domains, 0, 420, 0, 1024, EasConfig::linux_v74()),
            4
        );
        // Thermal cap clamps effective OPP selection.
        assert_eq!(em_cpu_energy(&big_opps, 900, 100, 512), Some(4_000));
        assert_eq!(em_cpu_energy(&big_opps, 900, 0, 512), Some(0));
    }

    #[test]
    fn eas_rejects_invalid_opp_tables_and_respects_hysteresis() {
        let bad_opps = [
            OppState {
                freq_khz: 2000,
                perf: 512,
                cost: 20,
            },
            OppState {
                freq_khz: 1000,
                perf: 256,
                cost: 10,
            },
        ];
        assert!(!validate_opp_table(&bad_opps));
        assert!(!validate_opp_table(&[]));

        let opps = [
            OppState {
                freq_khz: 1000,
                perf: 512,
                cost: 10,
            },
            OppState {
                freq_khz: 2000,
                perf: 1024,
                cost: 20,
            },
        ];
        let cpus = [
            PdCpuLoad {
                cpu_id: 0,
                util: 600,
                capacity: 1024,
                capacity_orig: 1024,
                rt_isolated: false,
                allowed: true,
            },
            PdCpuLoad {
                cpu_id: 1,
                util: 100,
                capacity: 1024,
                capacity_orig: 1024,
                rt_isolated: false,
                allowed: true,
            },
        ];
        let d0 = evaluate_pd_delta_e(&opps, 1024, &cpus, 100, 0).unwrap();
        let d1 = evaluate_pd_delta_e(&opps, 1024, &cpus, 100, 1).unwrap();
        assert_eq!(d0.delta_energy, 2_000);
        assert_eq!(d1.delta_energy, 2_000);
        assert!(evaluate_pd_delta_e(&opps, 1024, &cpus, 100, 99).is_none());

        // Strict v7.4 keeps prev_cpu on equal delta.
        let domains = [(&opps[..], 1024u32, &cpus[..])];
        assert_eq!(
            select_energy_efficient_cpu(&domains, 0, 100, 0, 1024, EasConfig::linux_v74()),
            0
        );
    }
}
