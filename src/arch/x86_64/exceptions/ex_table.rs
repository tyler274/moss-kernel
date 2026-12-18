//! Ring-0 exception fixups for x86_64 (`RT-M6.1`).
//!
//! The `.__moss_ex_table` section and the fault-tolerant probes live in
//! [`moss_ostd::extable`]; this module connects them to the exception frame
//! and runs the boot-time self-test.

use moss_ostd::extable;

use super::X86_64ExceptionFrame;

/// Redirects a faulting Ring-0 exception frame to its `.__moss_ex_table`
/// landing pad.
///
/// Returns `false` if `frame.rip` is not a registered probe, so the fault is
/// a genuine kernel fault (fail-closed).
pub fn fixup_exception(frame: &mut X86_64ExceptionFrame) -> bool {
    match extable::fixup(frame.rip) {
        Some(fixup_rip) => {
            frame.rip = fixup_rip;
            true
        }
        None => false,
    }
}

/// Boot-time self-test of `.__moss_ex_table` and [`fixup_exception`]: a valid
/// read, a non-canonical `#GP` and an unmapped `#PF` must all return.
pub fn run_boot_self_test() {
    let sentinel: u64 = 0x5A3C_96A5_1357_2468;
    assert_eq!(
        extable::peek_u64((&raw const sentinel).addr()),
        Some(sentinel),
        "ex_table peek_u64 failed on valid stack address"
    );
    assert_eq!(
        extable::peek_u64(0xDEAD_BEEF_DEAD_BEEF),
        None,
        "ex_table peek_u64 failed to recover from non-canonical #GP"
    );
    assert_eq!(
        extable::peek_u64(0x1000),
        None,
        "ex_table peek_u64 failed to recover from unmapped #PF"
    );
    assert!(
        !extable::entries().is_empty(),
        "__moss_ex_table section unexpectedly empty"
    );
    log::info!(
        "x86_64 __moss_ex_table self-test PASSED: {} entry(ies) (valid read, #GP non-canonical, #PF unmapped recovered)",
        extable::entries().len()
    );
}
