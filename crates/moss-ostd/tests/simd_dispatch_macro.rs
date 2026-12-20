use moss_ostd::simd_dispatch;

fn double_scalar(x: u32) -> u32 {
    x.wrapping_mul(2)
}

fn double_simd(x: u32) -> u32 {
    x.wrapping_shl(1)
}

simd_dispatch! {
    /// Doubles `x` using SIMD when enabled.
    pub fn double_val(use_simd: bool, x: u32) -> u32 {
        scalar: double_scalar,
        simd: [
            use_simd => double_simd,
        ],
        args: (x),
        twin_check: true,
    }
}

simd_dispatch! {
    /// Simple form passing all parameters to both scalar and SIMD functions.
    pub fn direct_double(x: u32) -> u32 {
        scalar: double_scalar,
        simd: [
            true => double_simd,
        ],
    }
}

#[test]
fn macro_expands_outside_crate() {
    assert_eq!(double_val(false, 21), 42);
    assert_eq!(double_val_check_twin(true, 21), 42);
    assert_eq!(direct_double(21), 42);
}
