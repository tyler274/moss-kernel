//! Bounded Kani formal verification proofs for `libkernel-bpf` (`M7.12a`).

use crate::tnum::{RegBounds, Tnum};
use crate::verifier::consume_timed_may_goto_budget;

#[kani::proof]
fn kani_tnum_range_contains_all_in_interval() {
    let min: u64 = kani::any();
    let max: u64 = kani::any();
    let x: u64 = kani::any();
    if !(min <= max && min <= x && x <= max) {
        return;
    }
    let t = Tnum::range(min, max);
    assert!(t.is_well_formed());
    assert!(t.contains(x));
}

#[kani::proof]
fn kani_tnum_bitwise_sound() {
    let av: u64 = kani::any();
    let am: u64 = kani::any();
    let bv: u64 = kani::any();
    let bm: u64 = kani::any();
    let Some(a) = Tnum::new_checked(av, am) else {
        return;
    };
    let Some(b) = Tnum::new_checked(bv, bm) else {
        return;
    };
    let x: u64 = kani::any();
    let y: u64 = kani::any();
    if !(a.contains(x) && b.contains(y)) {
        return;
    }

    let t_and = a.and(b);
    assert!(t_and.is_well_formed());
    assert!(t_and.contains(x & y));

    let t_or = a.or(b);
    assert!(t_or.is_well_formed());
    assert!(t_or.contains(x | y));

    let t_xor = a.xor(b);
    assert!(t_xor.is_well_formed());
    assert!(t_xor.contains(x ^ y));
}

#[kani::proof]
fn kani_tnum_add_sub_sound() {
    let av: u64 = kani::any();
    let am: u64 = kani::any();
    let bv: u64 = kani::any();
    let bm: u64 = kani::any();
    let Some(a) = Tnum::new_checked(av, am) else {
        return;
    };
    let Some(b) = Tnum::new_checked(bv, bm) else {
        return;
    };
    let x: u64 = kani::any();
    let y: u64 = kani::any();
    if !(a.contains(x) && b.contains(y)) {
        return;
    }

    let t_add = a.add(b);
    assert!(t_add.is_well_formed());
    assert!(t_add.contains(x.wrapping_add(y)));

    let t_sub = a.sub(b);
    assert!(t_sub.is_well_formed());
    assert!(t_sub.contains(x.wrapping_sub(y)));
}

#[kani::proof]
fn kani_tnum_shift_and_zext_sound() {
    let v: u64 = kani::any();
    let m: u64 = kani::any();
    let Some(a) = Tnum::new_checked(v, m) else {
        return;
    };
    let x: u64 = kani::any();
    let sh: u32 = kani::any();
    if !(a.contains(x) && sh < 64) {
        return;
    }

    let l = a.lsh(sh);
    assert!(l.is_well_formed() && l.contains(x << sh));

    let r = a.rsh(sh);
    assert!(r.is_well_formed() && r.contains(x >> sh));

    let ar = a.arsh(sh);
    assert!(ar.is_well_formed() && ar.contains(((x as i64) >> sh) as u64));

    let z = a.zext32();
    assert!(z.is_well_formed() && z.contains(x & 0xFFFF_FFFF));

    let s8 = a.movsx(8);
    assert!(s8.is_well_formed() && s8.contains((x as i8) as i64 as u64));

    let s16 = a.movsx(16);
    assert!(s16.is_well_formed() && s16.contains((x as i16) as i64 as u64));

    let s32 = a.movsx(32);
    assert!(s32.is_well_formed() && s32.contains((x as i32) as i64 as u64));
}

#[kani::proof]
fn kani_reg_bounds_join_sound() {
    let a = RegBounds {
        var_off: match Tnum::new_checked(kani::any(), kani::any()) {
            Some(t) => t,
            None => return,
        },
        umin_value: kani::any(),
        umax_value: kani::any(),
        smin_value: kani::any(),
        smax_value: kani::any(),
        u32_min_value: kani::any(),
        u32_max_value: kani::any(),
        s32_min_value: kani::any(),
        s32_max_value: kani::any(),
    };
    let b = RegBounds {
        var_off: match Tnum::new_checked(kani::any(), kani::any()) {
            Some(t) => t,
            None => return,
        },
        umin_value: kani::any(),
        umax_value: kani::any(),
        smin_value: kani::any(),
        smax_value: kani::any(),
        u32_min_value: kani::any(),
        u32_max_value: kani::any(),
        s32_min_value: kani::any(),
        s32_max_value: kani::any(),
    };
    let x: u64 = kani::any();
    let y: u64 = kani::any();
    if !(a.is_well_formed() && b.is_well_formed() && a.contains(x) && b.contains(y)) {
        return;
    }

    let j = a.join(&b);
    assert!(j.is_well_formed());
    assert!(j.contains(x));
    assert!(j.contains(y));
    assert!(a.is_subsumed_by(&j));
    assert!(b.is_subsumed_by(&j));
}

#[kani::proof]
fn kani_timed_may_goto_strictly_decreases() {
    let budget: u32 = kani::any();
    let cost_hint: i32 = kani::any();
    match consume_timed_may_goto_budget(budget, cost_hint) {
        None => assert_eq!(budget, 0),
        Some(next) => {
            assert!(budget > 0);
            assert!(next < budget);
        }
    }
}
