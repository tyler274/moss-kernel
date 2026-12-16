use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

use crate::vcpu_sync::{VcpuRunCoordinator, VcpuState};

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
