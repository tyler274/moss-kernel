use vstd::prelude::*;

verus! {

pub spec const DEFAULT_MAX_PRIVATE_STACK_SIZE: nat = 65536;
pub spec const DEFAULT_ARENA_SIZE: nat = 65536;

/// Tristate bit-tracking abstract value (`value & mask == 0`).
pub struct SpecTnum {
    pub value: u64,
    pub mask: u64,
}

pub open spec fn spec_tnum_wf(t: SpecTnum) -> bool {
    (t.value & t.mask) == 0u64
}

pub open spec fn spec_tnum_contains(t: SpecTnum, x: u64) -> bool {
    (x & !t.mask) == t.value
}

pub open spec fn spec_tnum_and(a: SpecTnum, b: SpecTnum) -> SpecTnum {
    let alpha = a.value | a.mask;
    let beta = b.value | b.mask;
    let v = a.value & b.value;
    SpecTnum { value: v, mask: alpha & beta & !v }
}

pub open spec fn spec_tnum_or(a: SpecTnum, b: SpecTnum) -> SpecTnum {
    let v = a.value | b.value;
    let mu = a.mask | b.mask;
    SpecTnum { value: v, mask: mu & !v }
}

pub open spec fn spec_tnum_xor(a: SpecTnum, b: SpecTnum) -> SpecTnum {
    let v = a.value ^ b.value;
    let mu = a.mask | b.mask;
    SpecTnum { value: v & !mu, mask: mu }
}

pub open spec fn spec_tnum_union(a: SpecTnum, b: SpecTnum) -> SpecTnum {
    let diff = a.value ^ b.value;
    let mu = a.mask | b.mask | diff;
    SpecTnum { value: a.value & !mu, mask: mu }
}

proof fn bv_tnum_and_sound(av: u64, am: u64, bv: u64, bm: u64, x: u64, y: u64)
    by (bit_vector)
    requires
        (av & am) == 0u64,
        (bv & bm) == 0u64,
        (x & !am) == av,
        (y & !bm) == bv,
    ensures
        ({
            let alpha = av | am;
            let beta = bv | bm;
            let v = av & bv;
            let m = alpha & beta & !v;
            (v & m) == 0u64 && ((x & y) & !m) == v
        }),
{
}

proof fn bv_tnum_or_sound(av: u64, am: u64, bv: u64, bm: u64, x: u64, y: u64)
    by (bit_vector)
    requires
        (av & am) == 0u64,
        (bv & bm) == 0u64,
        (x & !am) == av,
        (y & !bm) == bv,
    ensures
        ({
            let v = av | bv;
            let m = (am | bm) & !v;
            (v & m) == 0u64 && ((x | y) & !m) == v
        }),
{
}

proof fn bv_tnum_xor_sound(av: u64, am: u64, bv: u64, bm: u64, x: u64, y: u64)
    by (bit_vector)
    requires
        (av & am) == 0u64,
        (bv & bm) == 0u64,
        (x & !am) == av,
        (y & !bm) == bv,
    ensures
        ({
            let m = am | bm;
            let v = (av ^ bv) & !m;
            (v & m) == 0u64 && ((x ^ y) & !m) == v
        }),
{
}

proof fn bv_tnum_union_sound(av: u64, am: u64, bv: u64, bm: u64, x: u64, y: u64)
    by (bit_vector)
    requires
        (av & am) == 0u64,
        (bv & bm) == 0u64,
        (x & !am) == av,
        (y & !bm) == bv,
    ensures
        ({
            let m = am | bm | (av ^ bv);
            let v = av & !m;
            (v & m) == 0u64 && (x & !m) == v && (y & !m) == v
        }),
{
}

pub proof fn lemma_tnum_and_sound(a: SpecTnum, b: SpecTnum, x: u64, y: u64)
    requires
        spec_tnum_wf(a),
        spec_tnum_wf(b),
        spec_tnum_contains(a, x),
        spec_tnum_contains(b, y),
    ensures
        spec_tnum_wf(spec_tnum_and(a, b)),
        spec_tnum_contains(spec_tnum_and(a, b), x & y),
{
    bv_tnum_and_sound(a.value, a.mask, b.value, b.mask, x, y);
}

pub proof fn lemma_tnum_or_sound(a: SpecTnum, b: SpecTnum, x: u64, y: u64)
    requires
        spec_tnum_wf(a),
        spec_tnum_wf(b),
        spec_tnum_contains(a, x),
        spec_tnum_contains(b, y),
    ensures
        spec_tnum_wf(spec_tnum_or(a, b)),
        spec_tnum_contains(spec_tnum_or(a, b), x | y),
{
    bv_tnum_or_sound(a.value, a.mask, b.value, b.mask, x, y);
}

pub proof fn lemma_tnum_xor_sound(a: SpecTnum, b: SpecTnum, x: u64, y: u64)
    requires
        spec_tnum_wf(a),
        spec_tnum_wf(b),
        spec_tnum_contains(a, x),
        spec_tnum_contains(b, y),
    ensures
        spec_tnum_wf(spec_tnum_xor(a, b)),
        spec_tnum_contains(spec_tnum_xor(a, b), x ^ y),
{
    bv_tnum_xor_sound(a.value, a.mask, b.value, b.mask, x, y);
}

pub proof fn lemma_tnum_union_sound(a: SpecTnum, b: SpecTnum, x: u64, y: u64)
    requires
        spec_tnum_wf(a),
        spec_tnum_wf(b),
        spec_tnum_contains(a, x),
        spec_tnum_contains(b, y),
    ensures
        spec_tnum_wf(spec_tnum_union(a, b)),
        spec_tnum_contains(spec_tnum_union(a, b), x),
        spec_tnum_contains(spec_tnum_union(a, b), y),
{
    bv_tnum_union_sound(a.value, a.mask, b.value, b.mask, x, y);
}

/// Unsigned 64-bit interval bounds.
pub struct SpecU64Bounds {
    pub min: u64,
    pub max: u64,
}

pub open spec fn spec_bounds_wf(b: SpecU64Bounds) -> bool {
    b.min <= b.max
}

pub open spec fn spec_bounds_contains(b: SpecU64Bounds, x: u64) -> bool {
    b.min <= x && x <= b.max
}

pub open spec fn spec_bounds_join(a: SpecU64Bounds, b: SpecU64Bounds) -> SpecU64Bounds {
    SpecU64Bounds {
        min: if a.min < b.min { a.min } else { b.min },
        max: if a.max > b.max { a.max } else { b.max },
    }
}

pub proof fn lemma_bounds_join_sound(a: SpecU64Bounds, b: SpecU64Bounds, x: u64, y: u64)
    requires
        spec_bounds_wf(a),
        spec_bounds_wf(b),
        spec_bounds_contains(a, x),
        spec_bounds_contains(b, y),
    ensures
        spec_bounds_wf(spec_bounds_join(a, b)),
        spec_bounds_contains(spec_bounds_join(a, b), x),
        spec_bounds_contains(spec_bounds_join(a, b), y),
{
}

pub proof fn lemma_bounds_add_no_overflow_sound(
    a: SpecU64Bounds,
    b: SpecU64Bounds,
    x: u64,
    y: u64,
)
    requires
        spec_bounds_contains(a, x),
        spec_bounds_contains(b, y),
        a.max + b.max <= u64::MAX,
    ensures
        a.min + b.min <= x + y,
        x + y <= a.max + b.max,
{
}

/// `timed_may_goto` budget transition: matches `consume_timed_may_goto_budget`.
pub open spec fn spec_consume_timed_may_goto(budget: u32, cost_hint: i32) -> Option<u32> {
    if budget == 0u32 {
        None
    } else {
        let cost: u32 = if cost_hint <= 0i32 { 1u32 } else { cost_hint as u32 };
        if cost >= budget {
            Some(0u32)
        } else {
            Some((budget - cost) as u32)
        }
    }
}

pub proof fn lemma_timed_may_goto_monotone(budget: u32, cost_hint: i32)
    ensures
        spec_consume_timed_may_goto(budget, cost_hint).is_none() <==> budget == 0u32,
        match spec_consume_timed_may_goto(budget, cost_hint) {
            Some(next) => next < budget,
            None => budget == 0u32,
        },
{
}

/// Private stack bounds safety predicate (`[-max_stack, 0)` relative to `R10`).
pub open spec fn spec_valid_stack_access(off: int, size: nat, max_stack: nat) -> bool {
    size > 0 && off < 0 && off + (size as int) <= 0 && off >= -(max_stack as int)
}

pub proof fn lemma_stack_access_in_bounds(off: int, size: nat, max_stack: nat)
    requires
        spec_valid_stack_access(off, size, max_stack),
    ensures
        (max_stack as int) + off >= 0,
        (max_stack as int) + off + (size as int) <= (max_stack as int),
{
}

/// `__arena` / `__arena__nullable` bounds safety predicate.
pub open spec fn spec_valid_arena_access(
    nullable: bool,
    smin: int,
    umax: nat,
    size: nat,
    arena_size: nat,
) -> bool {
    !nullable && smin >= 0 && umax + size <= arena_size
}

pub proof fn lemma_arena_access_safe(
    nullable: bool,
    smin: int,
    umax: nat,
    size: nat,
    arena_size: nat,
    concrete_off: nat,
)
    requires
        spec_valid_arena_access(nullable, smin, umax, size, arena_size),
        concrete_off <= umax,
    ensures
        !nullable,
        concrete_off + size <= arena_size,
{
}

/// Exception unwind (`bpf_throw`) and normal `EXIT` leak-freedom invariant.
pub open spec fn spec_can_exit_or_throw(held_resources: nat) -> bool {
    held_resources == 0
}

pub proof fn lemma_exit_or_throw_zero_leaks(held_resources: nat)
    requires
        spec_can_exit_or_throw(held_resources),
    ensures
        held_resources == 0,
{
}

} // verus!
