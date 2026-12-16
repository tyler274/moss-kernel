use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

use crate::vcpu_sync::{NestedTlbCoordinator, VcpuRunCoordinator, VcpuState};

#[test]
fn loom_vcpu_concurrent_enter_exclusion() {
    loom::model(|| {
        let coord = Arc::new(VcpuRunCoordinator::new());
        let winners = Arc::new(AtomicUsize::new(0));

        let c1 = Arc::clone(&coord);
        let w1 = Arc::clone(&winners);
        let t1 = thread::spawn(move || {
            if let Some(g) = c1.try_enter_guest() {
                w1.fetch_add(1, Ordering::AcqRel);
                c1.exit_guest(false, g);
                true
            } else {
                false
            }
        });

        let c2 = Arc::clone(&coord);
        let w2 = Arc::clone(&winners);
        let t2 = thread::spawn(move || {
            if let Some(g) = c2.try_enter_guest() {
                w2.fetch_add(1, Ordering::AcqRel);
                c2.exit_guest(false, g);
                true
            } else {
                false
            }
        });

        let a = t1.join().unwrap();
        let b = t2.join().unwrap();
        assert!(a || b);
        assert!(winners.load(Ordering::Acquire) >= 1);
        assert_eq!(coord.state(), VcpuState::Idle);
    });
}

#[test]
fn loom_vcpu_halt_vs_npt_kick_no_lost_wakeup() {
    loom::model(|| {
        let coord = Arc::new(VcpuRunCoordinator::new());
        let observed_gen = coord.try_enter_guest().unwrap();
        assert_eq!(observed_gen, 1);

        let c_vcpu = Arc::clone(&coord);
        let vcpu = thread::spawn(move || {
            c_vcpu.exit_guest(true, observed_gen);
        });

        let c_kick = Arc::clone(&coord);
        let kicker = thread::spawn(move || c_kick.bump_npt_and_kick());

        vcpu.join().unwrap();
        let new_gen = kicker.join().unwrap();
        assert_eq!(new_gen, 2);
        assert_eq!(coord.npt_generation(), 2);
        // Atomic (state, npt_gen) CAS ensures a concurrent NPT kick NEVER leaves
        // the vCPU stranded in `Halted`.
        assert_eq!(coord.state(), VcpuState::Idle);
    });
}

#[test]
fn loom_nested_l0_invalidation_vs_l2_entry_never_missed() {
    loom::model(|| {
        let coord = Arc::new(NestedTlbCoordinator::new());

        let c_vcpu = Arc::clone(&coord);
        let t_vcpu = thread::spawn(move || {
            let (observed_epoch, saw_flush) = c_vcpu.try_enter_l2().unwrap();
            let stale_on_exit = c_vcpu.exit_l2(observed_epoch);
            (observed_epoch, saw_flush, stale_on_exit)
        });

        let c_inv = Arc::clone(&coord);
        let t_inv = thread::spawn(move || c_inv.invalidate_l0_mapping());

        let (observed_epoch, saw_flush, stale_on_exit) = t_vcpu.join().unwrap();
        let new_epoch = t_inv.join().unwrap();

        assert_eq!(new_epoch, 2);
        assert_eq!(coord.l0_epoch(), 2);
        assert!(!coord.l2_active());
        // Either try_enter_l2 observed the invalidation (saw_flush && observed_epoch == 2),
        // OR invalidation happened while L2 was active/exited so exit_l2 saw stale OR
        // pending_flush remains true for the next L2 VMRUN!
        if observed_epoch == 2 {
            assert!(saw_flush);
            assert!(!stale_on_exit);
        } else {
            assert!(stale_on_exit || coord.pending_flush());
        }
    });
}
