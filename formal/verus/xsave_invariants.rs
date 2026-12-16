use vstd::prelude::*;

verus! {

pub spec const XCR0_X87: u64 = 1;
pub spec const XCR0_SSE: u64 = 2;
pub spec const XCR0_AVX: u64 = 4;
pub spec const XCR0_OPMASK: u64 = 32;
pub spec const XCR0_ZMM_HI256: u64 = 64;
pub spec const XCR0_HI16_ZMM: u64 = 128;
pub spec const XCR0_PKRU: u64 = 512;

pub spec const XCR0_SSE_MASK: u64 = XCR0_X87 | XCR0_SSE;
pub spec const XCR0_AVX_MASK: u64 = XCR0_SSE_MASK | XCR0_AVX;
pub spec const XCR0_AVX512_COMPONENTS: u64 = XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM;
pub spec const XCR0_AVX512_MASK: u64 = XCR0_AVX_MASK | XCR0_AVX512_COMPONENTS;

pub spec const XSAVE_HEADER_END: nat = 576;
pub spec const MOSS_MAX_XSAVE_BYTES: nat = 3072;
pub spec const NS_PER_SEC: nat = 1_000_000_000;

pub open spec fn spec_valid_xcr0(req: u64, hw_xcr0: u64, hw_xss: u64) -> bool {
    (req & XCR0_X87) != 0
        && (req & hw_xss) == 0
        && (req & !hw_xcr0) == 0
        && ((req & XCR0_AVX) == 0 || (req & XCR0_SSE_MASK) == XCR0_SSE_MASK)
        && ((req & XCR0_AVX512_COMPONENTS) == 0
            || ((req & XCR0_AVX512_COMPONENTS) == XCR0_AVX512_COMPONENTS
                && (req & XCR0_AVX) != 0))
}

pub proof fn lemma_valid_xcr0_enforces_avx_and_avx512_hierarchy(
    req: u64,
    hw_xcr0: u64,
    hw_xss: u64,
)
    requires
        spec_valid_xcr0(req, hw_xcr0, hw_xss),
    ensures
        (req & XCR0_X87) != 0,
        (req & hw_xss) == 0,
        (req & XCR0_AVX) == 0 || (req & XCR0_AVX_MASK) == XCR0_AVX_MASK,
        (req & XCR0_AVX512_COMPONENTS) == 0 || (req & XCR0_AVX512_MASK) == XCR0_AVX512_MASK,
{
    assert((req & XCR0_AVX) == 0 || (req & XCR0_AVX_MASK) == XCR0_AVX_MASK) by (bit_vector)
        requires
            (req & XCR0_AVX) == 0 || (req & XCR0_SSE_MASK) == XCR0_SSE_MASK,
    ;
    assert((req & XCR0_AVX512_COMPONENTS) == 0 || (req & XCR0_AVX512_MASK) == XCR0_AVX512_MASK)
        by (bit_vector)
        requires
            (req & XCR0_AVX) == 0 || (req & XCR0_SSE_MASK) == XCR0_SSE_MASK,
            (req & XCR0_AVX512_COMPONENTS) == 0 || ((req & XCR0_AVX512_COMPONENTS)
                == XCR0_AVX512_COMPONENTS && (req & XCR0_AVX) != 0),
    ;
}

pub open spec fn spec_sanitize_user_xstate_bv(raw_bv: u64, active_xcr0: u64) -> u64 {
    raw_bv & active_xcr0 & !0x8000_0000_0000_0000u64
}

pub proof fn lemma_sanitize_user_xstate_bv_never_sets_unsupported_bits(
    raw_bv: u64,
    active_xcr0: u64,
)
    ensures
        (spec_sanitize_user_xstate_bv(raw_bv, active_xcr0) & !active_xcr0) == 0,
        (spec_sanitize_user_xstate_bv(raw_bv, active_xcr0) & 0x8000_0000_0000_0000u64) == 0,
{
    assert((spec_sanitize_user_xstate_bv(raw_bv, active_xcr0) & !active_xcr0) == 0) by (bit_vector);
    assert((spec_sanitize_user_xstate_bv(raw_bv, active_xcr0) & 0x8000_0000_0000_0000u64) == 0)
        by (bit_vector);
}

pub open spec fn spec_compacted_user_xcomp_bv_valid(
    xcomp_bv: u64,
    active_xcr0: u64,
    active_xss: u64,
) -> bool {
    let slots = xcomp_bv & !0x8000_0000_0000_0000u64;
    (slots & !active_xcr0) == 0 && (slots & active_xss) == 0
}

pub proof fn lemma_compacted_sanitize_masks_down_preserving_slots(
    raw_bv: u64,
    xcomp_bv: u64,
    active_xcr0: u64,
    active_xss: u64,
)
    requires
        spec_compacted_user_xcomp_bv_valid(xcomp_bv, active_xcr0, active_xss),
    ensures
        ({
            let slots = xcomp_bv & !0x8000_0000_0000_0000u64;
            let clean = spec_sanitize_user_xstate_bv(raw_bv, active_xcr0) & slots;
            (clean & !slots) == 0 && (clean & !active_xcr0) == 0 && (clean & active_xss) == 0
        }),
{
    let slots = xcomp_bv & !0x8000_0000_0000_0000u64;
    let clean = spec_sanitize_user_xstate_bv(raw_bv, active_xcr0) & slots;
    assert((clean & !slots) == 0 && (clean & !active_xcr0) == 0 && (clean & active_xss) == 0)
        by (bit_vector)
        requires
            slots == (xcomp_bv & !0x8000_0000_0000_0000u64),
            clean == ((raw_bv & active_xcr0 & !0x8000_0000_0000_0000u64) & slots),
            (slots & !active_xcr0) == 0,
            (slots & active_xss) == 0,
    ;
}

pub open spec fn spec_zen5_compacted_size(
    has_avx: bool,
    has_avx512: bool,
    has_pku: bool,
) -> nat {
    let s1 = XSAVE_HEADER_END + (if has_avx { 256nat } else { 0nat });
    let s2 = if has_avx && has_avx512 {
        // OPMASK (64B) brings cursor from 832 -> 896 (64-byte aligned), then 512 + 1024.
        s1 + 64 + 512 + 1024
    } else {
        s1
    };
    s2 + (if has_pku { 8nat } else { 0nat })
}

pub proof fn lemma_zen5_compacted_size_bounded(
    has_avx: bool,
    has_avx512: bool,
    has_pku: bool,
)
    ensures
        spec_zen5_compacted_size(has_avx, has_avx512, has_pku) >= XSAVE_HEADER_END,
        spec_zen5_compacted_size(has_avx, has_avx512, has_pku) <= MOSS_MAX_XSAVE_BYTES,
{
    assert(XSAVE_HEADER_END + 256 + 64 + 512 + 1024 + 8 == 2440);
}

pub open spec fn spec_cycles_to_ns(cycles: nat, freq_hz: nat) -> nat {
    (cycles * NS_PER_SEC) / freq_hz
}

pub proof fn lemma_cycles_to_ns_no_u128_overflow_and_monotone(
    c1: u64,
    c2: u64,
    freq_hz: u64,
)
    requires
        freq_hz > 0,
        c1 <= c2,
    ensures
        (c1 as nat) * NS_PER_SEC <= u128::MAX as nat,
        (c2 as nat) * NS_PER_SEC <= u128::MAX as nat,
        spec_cycles_to_ns(c1 as nat, freq_hz as nat)
            <= spec_cycles_to_ns(c2 as nat, freq_hz as nat),
{
    let n1 = (c1 as nat) * NS_PER_SEC;
    let n2 = (c2 as nat) * NS_PER_SEC;
    assert(n1 <= n2) by (nonlinear_arith)
        requires
            c1 <= c2,
            n1 == (c1 as nat) * NS_PER_SEC,
            n2 == (c2 as nat) * NS_PER_SEC,
    ;
    assert(n2 <= (u64::MAX as nat) * NS_PER_SEC) by (nonlinear_arith)
        requires
            c2 <= u64::MAX,
            n2 == (c2 as nat) * NS_PER_SEC,
    ;
    assert((n1 / (freq_hz as nat)) <= (n2 / (freq_hz as nat))) by (nonlinear_arith)
        requires
            freq_hz > 0,
            n1 <= n2,
    ;
}

pub open spec fn spec_clamp_monotonic(candidate: nat, prev: nat) -> nat {
    if candidate > prev { candidate } else { prev }
}

pub proof fn lemma_clamp_monotonic_never_regresses(candidate: nat, prev: nat)
    ensures
        spec_clamp_monotonic(candidate, prev) >= prev,
        spec_clamp_monotonic(candidate, prev) >= candidate,
{
}

} // verus!
