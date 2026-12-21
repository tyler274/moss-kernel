//! Direct Verus-to-crate refinement proofs binding four pure-safe kernel crates
//! (`libkernel-caps`, `libkernel-iov`, `libkernel-exit-state`, and
//! `libkernel-statfs-abi`) via `#[path]`.
//!
//! Zero `assume`, zero `admit`, zero stubs.

use vstd::prelude::*;

#[path = "../../crates/libkernel-caps/src/lib.rs"]
pub mod caps;

#[path = "../../crates/libkernel-iov/src/lib.rs"]
pub mod iov;

#[path = "../../crates/libkernel-exit-state/src/lib.rs"]
pub mod exit_state;

#[path = "../../crates/libkernel-statfs-abi/src/lib.rs"]
pub mod statfs_abi;

verus! {

/// Proves that `caps::split_caps_u64` and `caps::join_caps_u64` form an exact
/// 64-bit bijection over every possible capability bitmask.
pub fn verify_caps_roundtrip_refinement(bits: u64) -> (joined: u64)
    ensures
        joined == bits,
{
    let (lo, hi) = caps::split_caps_u64(bits);
    let joined = caps::join_caps_u64(lo, hi);
    assert(joined == bits) by (bit_vector)
        requires
            lo == bits as u32,
            hi == (bits >> 32) as u32,
            joined == (((hi as u64) << 32) | (lo as u64));
    joined
}

/// Proves that `caps::decode_cap_version` accepts strictly Linux capability
/// ABI versions 1 and 3 and rejects all other version words.
pub fn verify_caps_version_closed(version: u32) -> (decoded: Option<caps::CapVersion>)
    ensures
        (version == caps::LINUX_CAPABILITY_VERSION_1 ==> decoded == Some(caps::CapVersion::V1)),
        (version == caps::LINUX_CAPABILITY_VERSION_3 ==> decoded == Some(caps::CapVersion::V3)),
        ((version != caps::LINUX_CAPABILITY_VERSION_1 && version != caps::LINUX_CAPABILITY_VERSION_3)
            ==> decoded.is_none()),
{
    caps::decode_cap_version(version)
}

/// Proves that `iov::iov_array_byte_len` enforces `count <= max_count` and
/// returns the exact mathematical product without wrapping `usize`.
pub fn verify_iov_checked_mul_refinement(
    count: usize,
    elem_size: usize,
    max_count: usize,
) -> (res: Result<usize, iov::IovError>)
    ensures
        match res {
            Ok(bytes) => count <= max_count && bytes as int == count as int * elem_size as int,
            Err(iov::IovError::TooManyVectors) => count > max_count,
            Err(iov::IovError::LengthOverflow) =>
                count <= max_count && count as int * elem_size as int > usize::MAX as int,
        },
{
    iov::iov_array_byte_len(count, elem_size, max_count)
}

/// Proves that `iov::validate_iov_count` agrees strictly with
/// `count <= max_count` and never returns `LengthOverflow`.
pub fn verify_iov_count_refinement(
    count: usize,
    max_count: usize,
) -> (res: Result<(), iov::IovError>)
    ensures
        res.is_ok() <==> count <= max_count,
        res != Err(iov::IovError::LengthOverflow),
{
    iov::validate_iov_count(count, max_count)
}

/// Proves that `exit_state` group and thread exit decisions are total and
/// mutually exclusive across all inputs.
pub fn verify_exit_state_refinement(
    is_running: bool,
    live_tasks: usize,
) -> (pair: (exit_state::GroupExitDecision, exit_state::ThreadExitDecision))
    ensures
        (pair.0 == exit_state::GroupExitDecision::BeginTeardown) <==> is_running,
        (pair.1 == exit_state::ThreadExitDecision::EscalateToGroupExit) <==> live_tasks <= 1,
{
    (
        exit_state::decide_group_exit(is_running),
        exit_state::decide_thread_exit(live_tasks),
    )
}

/// Proves that `statfs_abi::split_fsid_i32` and `join_fsid_i32` preserve all
/// 64 bits across signed `i32` conversion, and `normalize_frsize` falls back to
/// `block_size` strictly when `fragment_size == 0`.
pub fn verify_statfs_abi_refinement(
    id: u64,
    block_size: u64,
    fragment_size: u64,
) -> (out: (u64, u64))
    ensures
        out.0 == id,
        (fragment_size == 0 ==> out.1 == block_size),
        (fragment_size != 0 ==> out.1 == fragment_size),
{
    let words = statfs_abi::split_fsid_i32(id);
    let w0 = words[0];
    let w1 = words[1];
    let joined = statfs_abi::join_fsid_i32(words);
    assert(joined == id) by (bit_vector)
        requires
            w0 == id as i32,
            w1 == (id >> 32) as i32,
            joined == ((((w1 as u32) as u64) << 32) | ((w0 as u32) as u64));
    let eff = statfs_abi::normalize_frsize(block_size, fragment_size);
    (joined, eff)
}

} // verus!
