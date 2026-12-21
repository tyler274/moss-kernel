//! Zero-`kani::assume` bounded formal verification proofs for `libkernel-zcp`.

use crate::limits::{
    ZCP_MAX_CALL_DEPTH, ZCP_MAX_INSTRLIMIT, ZCP_MAX_MEMLIMIT, ZcpError, ZcpLimits,
    ZcpTxDisposition, ZcpUsage, decide_tx_disposition,
};

#[kani::proof]
fn kani_zcp_limits_validate_sound() {
    let limits = ZcpLimits {
        instr_limit: kani::any(),
        mem_limit: kani::any(),
        max_call_depth: kani::any(),
        read_only: kani::any(),
    };
    match limits.validate() {
        Ok(()) => {
            assert!(limits.instr_limit > 0 && limits.instr_limit <= ZCP_MAX_INSTRLIMIT);
            assert!(limits.mem_limit > 0 && limits.mem_limit <= ZCP_MAX_MEMLIMIT);
            assert!(limits.max_call_depth > 0 && limits.max_call_depth <= ZCP_MAX_CALL_DEPTH);
        }
        Err(ZcpError::InvalidLimit) => {
            assert!(
                limits.instr_limit == 0
                    || limits.instr_limit > ZCP_MAX_INSTRLIMIT
                    || limits.mem_limit == 0
                    || limits.mem_limit > ZCP_MAX_MEMLIMIT
                    || limits.max_call_depth == 0
                    || limits.max_call_depth > ZCP_MAX_CALL_DEPTH
            );
        }
        Err(_) => panic!("unexpected error from ZcpLimits::validate"),
    }
}

#[kani::proof]
fn kani_zcp_usage_instr_monotonic_and_bounded() {
    let initial: u64 = kani::any();
    let limit: u64 = kani::any();
    let mut usage = ZcpUsage {
        instrs_used: initial,
        mem_used: 0,
        mem_peak: 0,
    };
    match usage.consume_instr(limit) {
        Ok(()) => {
            assert_eq!(usage.instrs_used, initial + 1);
            assert!(usage.instrs_used > initial);
            assert!(usage.instrs_used <= limit);
        }
        Err(ZcpError::InstrLimitExceeded) => {
            assert!(initial == u64::MAX || initial >= limit);
            assert_eq!(usage.instrs_used, initial);
        }
        Err(_) => panic!("unexpected error from consume_instr"),
    }
}

#[kani::proof]
fn kani_zcp_usage_mem_accounting_exact() {
    let initial: usize = kani::any();
    let peak: usize = kani::any();
    let alloc_bytes: usize = kani::any();
    let release_bytes: usize = kani::any();
    let limit: usize = kani::any();

    let mut usage = ZcpUsage {
        instrs_used: 0,
        mem_used: initial,
        mem_peak: peak,
    };
    match usage.try_alloc(alloc_bytes, limit) {
        Ok(()) => {
            let expected = initial.checked_add(alloc_bytes).unwrap();
            assert_eq!(usage.mem_used, expected);
            assert!(usage.mem_used <= limit);
            assert!(usage.mem_peak >= usage.mem_used);
            assert!(usage.mem_peak >= peak);
        }
        Err(ZcpError::MemLimitExceeded) => {
            assert!(
                initial.checked_add(alloc_bytes).is_none()
                    || initial.checked_add(alloc_bytes).unwrap() > limit
            );
            assert_eq!(usage.mem_used, initial);
            assert_eq!(usage.mem_peak, peak);
        }
        Err(_) => panic!("unexpected error from try_alloc"),
    }

    let before_rel = usage.mem_used;
    usage.release(release_bytes);
    assert!(usage.mem_used <= before_rel);
    assert_eq!(usage.mem_used, before_rel.saturating_sub(release_bytes));
}

#[kani::proof]
fn kani_zcp_dry_run_tx_never_commits() {
    let read_only: bool = kani::any();
    let succeeded: bool = kani::any();
    let disp = decide_tx_disposition(read_only, succeeded);
    if read_only || !succeeded {
        assert_eq!(disp, ZcpTxDisposition::Rollback);
    } else {
        assert_eq!(disp, ZcpTxDisposition::Commit);
    }
}

#[kani::proof]
fn kani_zcp_error_errno_strictly_negative() {
    let err = match kani::any::<u8>() {
        0 => ZcpError::InvalidLimit,
        1 => ZcpError::ProgramTooLarge,
        2 => ZcpError::TypeError("t"),
        3 => ZcpError::DivByZero,
        4 => ZcpError::InstrLimitExceeded,
        5 => ZcpError::MemLimitExceeded,
        6 => ZcpError::CallDepthExceeded,
        7 => ZcpError::ReadOnlyViolation,
        8 => ZcpError::PermissionDenied,
        9 => ZcpError::NotFound,
        10 => ZcpError::AlreadyExists,
        11 => ZcpError::Busy,
        12 => ZcpError::NameTooLong,
        _ => ZcpError::InvalidArg,
    };
    assert!(err.to_errno() < 0);
    assert!(err.to_lua_errno() > 0);
    assert_eq!(err.to_lua_errno(), -(err.to_errno() as i64));
}
