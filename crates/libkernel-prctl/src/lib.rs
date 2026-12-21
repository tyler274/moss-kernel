//! Pure-safe Linux `prctl(2)` and `PR_MOSS_*` option constants, operation
//! decoding, and scalar argument validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Set parent-death signal.
pub const PR_SET_PDEATHSIG: i32 = 1;
/// Get parent-death signal.
pub const PR_GET_PDEATHSIG: i32 = 2;
/// Get dumpable flag.
pub const PR_GET_DUMPABLE: i32 = 3;
/// Set dumpable flag.
pub const PR_SET_DUMPABLE: i32 = 4;
/// Set calling thread name.
pub const PR_SET_NAME: i32 = 15;
/// Get calling thread name.
pub const PR_GET_NAME: i32 = 16;
/// Get seccomp mode.
pub const PR_GET_SECCOMP: i32 = 21;
/// Set seccomp mode.
pub const PR_SET_SECCOMP: i32 = 22;
/// Read capability bounding set bit.
pub const PR_CAPBSET_READ: i32 = 23;
/// Drop capability bounding set bit.
pub const PR_CAPBSET_DROP: i32 = 24;
/// Get securebits flags.
pub const PR_GET_SECUREBITS: i32 = 27;
/// Set `no_new_privs` attribute.
pub const PR_SET_NO_NEW_PRIVS: i32 = 38;
/// Get `no_new_privs` attribute.
pub const PR_GET_NO_NEW_PRIVS: i32 = 39;
/// Manipulate ambient capability set.
pub const PR_CAP_AMBIENT: i32 = 47;
/// Reset arm64 pointer authentication keys.
pub const PR_PAC_RESET_KEYS: i32 = 54;
/// Set arm64/RISC-V tagged user address controls.
pub const PR_SET_TAGGED_ADDR_CTRL: i32 = 55;
/// Get arm64/RISC-V tagged user address controls.
pub const PR_GET_TAGGED_ADDR_CTRL: i32 = 56;
/// Set enabled arm64 pointer authentication keys.
pub const PR_PAC_SET_ENABLED_KEYS: i32 = 60;
/// Get enabled arm64 pointer authentication keys.
pub const PR_PAC_GET_ENABLED_KEYS: i32 = 61;
/// Get CET shadow-stack status (Linux v7.4).
pub const PR_GET_SHADOW_STACK_STATUS: i32 = 74;
/// Set CET shadow-stack status (Linux v7.4).
pub const PR_SET_SHADOW_STACK_STATUS: i32 = 75;
/// Irreversibly lock CET shadow-stack status bits (Linux v7.4).
pub const PR_LOCK_SHADOW_STACK_STATUS: i32 = 76;

/// Moss: configure fault recovery policy.
pub const PR_MOSS_SET_FAULT_POLICY: i32 = 0x4d4f_5353;
/// Moss: query fault recovery policy.
pub const PR_MOSS_GET_FAULT_POLICY: i32 = 0x4d4f_5354;
/// Moss: arm task recovery checkpoint.
pub const PR_MOSS_SET_CHECKPOINT: i32 = 0x4d4f_5355;
/// Moss: configure partition QoS CLOS/RMID/CBM/MBA.
pub const PR_MOSS_SET_PARTITION_QOS: i32 = 0x4d4f_5356;
/// Moss: partition ACL operation.
pub const PR_MOSS_PARTITION_ACL: i32 = 0x4d4f_5357;
/// Moss: configure partition CBS budget.
pub const PR_MOSS_SET_CBS_BUDGET: i32 = 0x4d4f_5358;
/// Moss: toggle cache-exclusive partition mode.
pub const PR_MOSS_SET_CACHE_EXCLUSIVE: i32 = 0x4d4f_5359;
/// Moss: enter Capsicum capability mode.
pub const PR_MOSS_CAP_ENTER: i32 = 0x4d4f_5360;
/// Moss: query Capsicum capability mode.
pub const PR_MOSS_CAP_GETMODE: i32 = 0x4d4f_5361;
/// Moss: restrict capability rights on an fd.
pub const PR_MOSS_CAP_RIGHTS_LIMIT: i32 = 0x4d4f_5362;
/// Moss: restrict allowed ioctl commands on an fd.
pub const PR_MOSS_CAP_IOCTLS_LIMIT: i32 = 0x4d4f_5363;
/// Moss: query capability rights on an fd.
pub const PR_MOSS_CAP_RIGHTS_GET: i32 = 0x4d4f_5364;
/// Moss: configure per-core MemGuard bandwidth cap.
pub const PR_MOSS_SET_MEMGUARD: i32 = 0x4d4f_5365;

/// Maximum Linux signal number accepted by `PR_SET_PDEATHSIG`.
pub const MAX_PDEATHSIG: u64 = 64;

/// Validation error mapped to `EINVAL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrctlError {
    /// Invalid option or argument value.
    InvalidValue,
}

/// Sub-operation for `PR_CAP_AMBIENT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum AmbientCapOp {
    /// `PR_CAP_AMBIENT_IS_SET` (1).
    IsSet = 1,
    /// `PR_CAP_AMBIENT_RAISE` (2).
    Raise = 2,
    /// `PR_CAP_AMBIENT_LOWER` (3).
    Lower = 3,
    /// `PR_CAP_AMBIENT_CLEAR_ALL` (4).
    ClearAll = 4,
}

impl TryFrom<u64> for AmbientCapOp {
    type Error = PrctlError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(AmbientCapOp::IsSet),
            2 => Ok(AmbientCapOp::Raise),
            3 => Ok(AmbientCapOp::Lower),
            4 => Ok(AmbientCapOp::ClearAll),
            _ => Err(PrctlError::InvalidValue),
        }
    }
}

/// Converts a Linux capability index into its single-bit mask without shifting
/// past 63 bits.
pub const fn capability_bit_mask(bit: u64) -> Result<u64, PrctlError> {
    if bit >= 64 {
        return Err(PrctlError::InvalidValue);
    }
    Ok(1u64 << bit)
}

/// Validates the signal argument for `PR_SET_PDEATHSIG`.
pub const fn validate_pdeathsig(sig: u64) -> Result<(), PrctlError> {
    if sig > MAX_PDEATHSIG {
        return Err(PrctlError::InvalidValue);
    }
    Ok(())
}

/// Validates `PR_SET_DUMPABLE` input (`0` or `1`).
pub const fn validate_dumpable(arg1: u64) -> Result<u32, PrctlError> {
    if arg1 > 1 {
        return Err(PrctlError::InvalidValue);
    }
    Ok(arg1 as u32)
}

/// Validates `PR_SET_NO_NEW_PRIVS` arguments (`arg1 == 1`, `arg2 == 0`).
pub const fn validate_no_new_privs(arg1: u64, arg2: u64) -> Result<(), PrctlError> {
    if arg1 != 1 || arg2 != 0 {
        return Err(PrctlError::InvalidValue);
    }
    Ok(())
}

/// Validates `PR_MOSS_SET_CACHE_EXCLUSIVE` arguments and returns the boolean mode.
pub const fn validate_cache_exclusive(
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> Result<bool, PrctlError> {
    if (arg2 | arg3 | arg4) != 0 {
        return Err(PrctlError::InvalidValue);
    }
    match arg1 {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(PrctlError::InvalidValue),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambient_op_decoding() {
        assert_eq!(AmbientCapOp::try_from(1), Ok(AmbientCapOp::IsSet));
        assert_eq!(AmbientCapOp::try_from(2), Ok(AmbientCapOp::Raise));
        assert_eq!(AmbientCapOp::try_from(3), Ok(AmbientCapOp::Lower));
        assert_eq!(AmbientCapOp::try_from(4), Ok(AmbientCapOp::ClearAll));
        assert_eq!(AmbientCapOp::try_from(0), Err(PrctlError::InvalidValue));
        assert_eq!(AmbientCapOp::try_from(5), Err(PrctlError::InvalidValue));
    }

    #[test]
    fn validators_match_linux_semantics() {
        assert_eq!(capability_bit_mask(0), Ok(1));
        assert_eq!(capability_bit_mask(63), Ok(1u64 << 63));
        assert_eq!(capability_bit_mask(64), Err(PrctlError::InvalidValue));

        assert_eq!(validate_pdeathsig(0), Ok(()));
        assert_eq!(validate_pdeathsig(64), Ok(()));
        assert_eq!(validate_pdeathsig(65), Err(PrctlError::InvalidValue));

        assert_eq!(validate_dumpable(0), Ok(0));
        assert_eq!(validate_dumpable(1), Ok(1));
        assert_eq!(validate_dumpable(2), Err(PrctlError::InvalidValue));

        assert_eq!(validate_no_new_privs(1, 0), Ok(()));
        assert_eq!(validate_no_new_privs(0, 0), Err(PrctlError::InvalidValue));
        assert_eq!(validate_no_new_privs(1, 1), Err(PrctlError::InvalidValue));

        assert_eq!(validate_cache_exclusive(0, 0, 0, 0), Ok(false));
        assert_eq!(validate_cache_exclusive(1, 0, 0, 0), Ok(true));
        assert_eq!(
            validate_cache_exclusive(2, 0, 0, 0),
            Err(PrctlError::InvalidValue)
        );
        assert_eq!(
            validate_cache_exclusive(1, 1, 0, 0),
            Err(PrctlError::InvalidValue)
        );
    }
}
