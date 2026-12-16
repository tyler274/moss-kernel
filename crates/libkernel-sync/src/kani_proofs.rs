//! Bounded Kani formal verification proofs for `libkernel-sync` (`RT-M1` / `M9`).

use crate::smp_cores::{KmsgRing, PiMutex};
use crate::spinlock::{SpinLockIrq, SpinLockIrqGuard};
use libkernel_core::CpuOps;

struct KaniCpuOps;

impl CpuOps for KaniCpuOps {
    type InterruptFlags = usize;
    fn id() -> usize {
        0
    }
    fn disable_interrupts() -> usize {
        0
    }
    fn restore_interrupt_state(_flags: usize) {}
    fn enable_interrupts() {}
    fn halt() -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_pi_mutex_boost_and_handoff_preserves_max_prio() {
    let p_owner: u8 = kani::any();
    let p_w1: u8 = kani::any();
    let p_w2: u8 = kani::any();
    kani::assume(p_owner > 0 && p_w1 > 0 && p_w2 > 0);

    let mu = PiMutex::<KaniCpuOps>::new();
    assert!(mu.try_lock_or_donate(1, p_owner));
    assert_eq!(mu.owner_effective_prio(), p_owner);

    assert!(!mu.try_lock_or_donate(2, p_w1));
    assert_eq!(mu.owner_effective_prio(), p_owner.max(p_w1));

    assert!(!mu.try_lock_or_donate(3, p_w2));
    assert_eq!(mu.owner_effective_prio(), p_owner.max(p_w1).max(p_w2));

    let handoff = mu.unlock_and_handoff().unwrap();
    if p_w1 >= p_w2 {
        assert_eq!(handoff.0, 2);
        assert_eq!(handoff.1, p_w1.max(p_w2));
    } else {
        assert_eq!(handoff.0, 3);
        assert_eq!(handoff.1, p_w2);
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_kmsg_ring_wrap_around_preserves_fifo_and_bounds() {
    let v1: u16 = kani::any();
    let v2: u16 = kani::any();
    let v3: u16 = kani::any();
    let ring = KmsgRing::<2>::new();

    ring.push(v1);
    ring.push(v2);
    // Ring capacity is 2: pushing v3 overwrites v1 (wrap-around).
    ring.push(v3);

    assert_eq!(ring.try_pop(), Some(v2));
    assert_eq!(ring.try_pop(), Some(v3));
    assert!(ring.is_empty());
    assert_eq!(ring.try_pop(), None);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_pi_mutex_multi_lock_and_duplicate_waiter_drain() {
    let p_owner: u8 = kani::any();
    let p_w1a: u8 = kani::any();
    let p_w1b: u8 = kani::any();
    let p_w2: u8 = kani::any();
    kani::assume(p_owner > 0 && p_w1a > 0 && p_w1b > 0 && p_w2 > 0);

    let m1 = PiMutex::<KaniCpuOps>::new();
    let m2 = PiMutex::<KaniCpuOps>::new();
    assert!(m1.try_lock_or_donate(1, p_owner));
    assert!(m2.try_lock_or_donate(1, p_owner));

    // Duplicate waiter (task 2) donating twice to m1 keeps max priority without duplicating entry.
    assert!(!m1.try_lock_or_donate(2, p_w1a));
    assert!(!m1.try_lock_or_donate(2, p_w1b));
    assert!(!m2.try_lock_or_donate(3, p_w2));

    let expected_m1 = p_owner.max(p_w1a).max(p_w1b);
    let expected_m2 = p_owner.max(p_w2);
    assert_eq!(m1.owner_effective_prio(), expected_m1);
    assert_eq!(m2.owner_effective_prio(), expected_m2);

    // Unlocking m1 hands off to task 2 (without duplicate entry) and leaves m2's boost intact.
    let handoff = m1.unlock_and_handoff().unwrap();
    assert_eq!(handoff.0, 2);
    assert_eq!(handoff.1, p_w1a);
    assert_eq!(m2.owner_effective_prio(), expected_m2);

    // Draining m1 leaves owner_effective_prio == 0; m2 still unaffected.
    assert_eq!(m1.unlock_and_handoff(), None);
    assert_eq!(m1.owner_effective_prio(), 0);
    assert_eq!(m2.owner_effective_prio(), expected_m2);
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_spinlock_irq_guard_map_and_into_inner() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let c: u32 = kani::any();
    let lock = SpinLockIrq::<(u32, u32), KaniCpuOps>::new((a, b));

    {
        let mut g = lock.lock_save_irq();
        g.0 = c;
        let mut mapped = SpinLockIrqGuard::map(g, |pair| &mut pair.1);
        *mapped = a;
    }

    {
        let g2 = lock.lock_save_irq();
        let mapped =
            SpinLockIrqGuard::try_map(
                g2,
                |pair| {
                    if pair.0 == c { Some(&mut pair.1) } else { None }
                },
            );
        assert!(mapped.is_ok());
        if let Ok(m) = mapped {
            assert_eq!(*m, a);
        }
    }

    assert_eq!(lock.into_inner(), (c, a));
}
