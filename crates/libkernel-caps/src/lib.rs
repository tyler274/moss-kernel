//! Pure-safe POSIX capability syscall ABI constants, version decoding,
//! and 64-bit capability word split/join helpers (`capget(2)` / `capset(2)`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Linux capability ABI version 1 (32-bit single-word data payload).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const LINUX_CAPABILITY_VERSION_1: u32 = 0x1998_0330;
/// Linux capability ABI version 3 (64-bit two-word data payload).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// Decoded capability ABI version.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapVersion {
    /// Version 1 (`[u32; 1]` per set).
    V1,
    /// Version 3 (`[u32; 2]` per set, low word first).
    V3,
}

/// Decodes a raw `cap_user_header_t.version` word.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        match ret {
            Some(CapVersion::V1) => version == LINUX_CAPABILITY_VERSION_1,
            Some(CapVersion::V3) => version == LINUX_CAPABILITY_VERSION_3,
            None => version != LINUX_CAPABILITY_VERSION_1 && version != LINUX_CAPABILITY_VERSION_3,
        }
))]
#[must_use]
pub const fn decode_cap_version(version: u32) -> Option<CapVersion> {
    if version == LINUX_CAPABILITY_VERSION_1 {
        Some(CapVersion::V1)
    } else if version == LINUX_CAPABILITY_VERSION_3 {
        Some(CapVersion::V3)
    } else {
        None
    }
}

/// Splits a 64-bit capability mask into `(low_u32, high_u32)`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret.0 == bits as u32,
        ret.1 == (bits >> 32) as u32,
))]
#[must_use]
pub const fn split_caps_u64(bits: u64) -> (u32, u32) {
    (bits as u32, (bits >> 32) as u32)
}

/// Joins `(low_u32, high_u32)` back into a 64-bit capability mask.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret == (((high as u64) << 32) | (low as u64)),
))]
#[must_use]
pub const fn join_caps_u64(low: u32, high: u32) -> u64 {
    ((high as u64) << 32) | (low as u64)
}

/// Returns `true` if `pid == 0` (meaning the calling thread/process itself).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret => ensures ret == (pid == 0)))]
#[must_use]
pub const fn is_self_cap_target(pid: i32) -> bool {
    pid == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_supported_versions_only() {
        assert_eq!(
            decode_cap_version(LINUX_CAPABILITY_VERSION_1),
            Some(CapVersion::V1)
        );
        assert_eq!(
            decode_cap_version(LINUX_CAPABILITY_VERSION_3),
            Some(CapVersion::V3)
        );
        assert_eq!(decode_cap_version(0), None);
        assert_eq!(decode_cap_version(0x2007_1026), None);
    }

    #[test]
    fn split_and_join_round_trip() {
        for val in [
            0u64,
            1,
            u32::MAX as u64,
            1u64 << 32,
            0x0123_4567_89ab_cdef,
            u64::MAX,
        ] {
            let (lo, hi) = split_caps_u64(val);
            assert_eq!(join_caps_u64(lo, hi), val);
        }
    }

    #[test]
    fn low_word_preserves_v1_bits() {
        let (lo, hi) = split_caps_u64(0x0000_0005_0000_00ff);
        assert_eq!(lo, 0x0000_00ff);
        assert_eq!(hi, 0x0000_0005);
    }

    #[test]
    fn self_target_matches_zero_pid() {
        assert!(is_self_cap_target(0));
        assert!(!is_self_cap_target(1));
        assert!(!is_self_cap_target(-1));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_caps_split_join_bijection() {
        let bits: u64 = kani::any();
        let (lo, hi) = split_caps_u64(bits);
        assert_eq!(join_caps_u64(lo, hi), bits);
        let ver: u32 = kani::any();
        match decode_cap_version(ver) {
            Some(CapVersion::V1) => assert_eq!(ver, LINUX_CAPABILITY_VERSION_1),
            Some(CapVersion::V3) => assert_eq!(ver, LINUX_CAPABILITY_VERSION_3),
            None => {
                assert_ne!(ver, LINUX_CAPABILITY_VERSION_1);
                assert_ne!(ver, LINUX_CAPABILITY_VERSION_3);
            }
        }
    }
}
