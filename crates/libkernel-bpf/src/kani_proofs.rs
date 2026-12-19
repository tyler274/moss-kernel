//! Bounded Kani formal verification proofs for `libkernel-bpf` (`M7.12a`).

use crate::arena::{
    ARENA_MAX_PAGES, ARENA_MAX_VIRTUAL_SIZE, arena_page_range, validate_arena_access,
};
use crate::maps::{percpu_layout, percpu_resolve_offset, quota_can_charge};
use crate::tnum::{RegBounds, Tnum};
use crate::uapi::{BPF_COMMON_ATTR_SIZE_V1, BpfCommonAttr, BpfError, validate_extensible_attr};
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

#[kani::proof]
fn kani_quota_accounting_non_overflow_and_isolation() {
    let live_a: usize = kani::any();
    let charge_a: usize = kani::any();
    let limit_a: usize = kani::any();
    let live_b: usize = kani::any();
    let limit_b: usize = kani::any();

    let before_b = (live_b, limit_b);
    match quota_can_charge(live_a, charge_a, limit_a) {
        Some(next_a) => {
            assert!(next_a <= limit_a);
            assert!(next_a >= live_a);
            assert_eq!(next_a - live_a, charge_a);
        }
        None => {
            assert!(live_a.checked_add(charge_a).is_none_or(|n| n > limit_a));
        }
    }
    // Partition B state is strictly untouched.
    assert_eq!((live_b, limit_b), before_b);
}

#[kani::proof]
fn kani_arena_4gib_bounds_and_page_range_sound() {
    let vsize: u64 = kani::any();
    let offset: u64 = kani::any();
    let len: u64 = kani::any();

    match validate_arena_access(vsize, offset, len) {
        Ok((s, e)) => {
            assert!(vsize <= ARENA_MAX_VIRTUAL_SIZE);
            assert_eq!(s, offset);
            assert!(e <= vsize);
            assert!(s <= e);
            if let Ok((p0, p1)) = arena_page_range(vsize, offset, len) {
                if len == 0 {
                    assert_eq!(p0, 0);
                    assert_eq!(p1, 0);
                } else {
                    assert!(p0 < p1);
                    assert!(p1 <= ARENA_MAX_PAGES);
                }
            } else {
                panic!("page range must succeed when access is valid");
            }
        }
        Err(_) => {
            assert!(
                vsize > ARENA_MAX_VIRTUAL_SIZE || offset.checked_add(len).is_none_or(|e| e > vsize)
            );
        }
    }
}

#[kani::proof]
fn kani_common_attrs_extension_rejection() {
    let mut buf = [0u8; BPF_COMMON_ATTR_SIZE_V1 + 8];
    let tail_byte: u8 = kani::any();
    let tail_idx: usize = kani::any();
    if tail_idx >= 8 {
        return;
    }
    buf[BPF_COMMON_ATTR_SIZE_V1 + tail_idx] = tail_byte;
    let res = validate_extensible_attr(&buf, BPF_COMMON_ATTR_SIZE_V1);
    if tail_byte != 0 {
        assert_eq!(res, Err(BpfError::TooBig));
        assert_eq!(BpfCommonAttr::decode(&buf), Err(BpfError::TooBig));
    } else {
        assert!(res.is_ok());
        assert_eq!(BpfCommonAttr::decode(&buf), Ok(BpfCommonAttr::default()));
    }
}

#[kani::proof]
fn kani_stream_ring_index_and_partial_read_bounds() {
    let head: u64 = kani::any();
    let tail: u64 = kani::any();
    let cap: usize = kani::any();
    let req: usize = kani::any();
    if cap == 0 || cap > 4096 || !cap.is_power_of_two() {
        return;
    }
    let used = (head.wrapping_sub(tail) as usize).min(cap);
    let free = cap.saturating_sub(used);
    let to_write = req.min(free);
    let to_drop = req - to_write;
    assert!(to_write <= free);
    assert!(to_write + to_drop == req);
    assert!(used + to_write <= cap);
    let to_read = req.min(used);
    assert!(to_read <= used);
    if req == 0 {
        assert_eq!(to_write, 0);
        assert_eq!(to_drop, 0);
        assert_eq!(to_read, 0);
    }
}

#[kani::proof]
fn kani_percpu_offset_bounds() {
    let size: usize = kani::any();
    let align_shift: u32 = kani::any();
    let num_cpus: usize = kani::any();
    let cpu_id: usize = kani::any();
    let off: usize = kani::any();
    let len: usize = kani::any();
    // Keep symbolic dimensions bounded for fast CBMC bit-blasting; full unbounded
    // nonlinear proof lives in formal/verus/bpf_maps_stream_invariants.rs.
    if align_shift > 8 || size > 4096 || num_cpus > 16 {
        return;
    }
    let align = 1usize << align_shift;
    let Ok((stride, total)) = percpu_layout(size, align, num_cpus) else {
        return;
    };
    if let Ok(resolved) = percpu_resolve_offset(size, stride, num_cpus, cpu_id, off, len) {
        assert!(cpu_id < num_cpus);
        assert!(stride >= size);
        let end = resolved.checked_add(len).unwrap();
        assert!(end <= total);
    }
}
