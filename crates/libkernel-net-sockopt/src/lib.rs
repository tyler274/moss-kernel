//! Pure-safe Linux socket option (`setsockopt`/`getsockopt`) constants,
//! `SendFlags` / `RecvFlags`, buffer clamping, and `struct ucred` encoding.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use bitflags::bitflags;
use core::mem::size_of;

/// Socket option level (`SOL_SOCKET`).
pub const SOL_SOCKET: i32 = 1;
/// Allow reuse of local addresses (`SO_REUSEADDR`).
pub const SO_REUSEADDR: i32 = 2;
/// Query socket type (`SO_TYPE`).
pub const SO_TYPE: i32 = 3;
/// Query pending socket error (`SO_ERROR`).
pub const SO_ERROR: i32 = 4;
/// Send buffer size (`SO_SNDBUF`).
pub const SO_SNDBUF: i32 = 7;
/// Receive buffer size (`SO_RCVBUF`).
pub const SO_RCVBUF: i32 = 8;
/// Enable credential passing (`SO_PASSCRED`).
pub const SO_PASSCRED: i32 = 16;
/// Query peer credentials (`SO_PEERCRED`).
pub const SO_PEERCRED: i32 = 17;
/// Timestamp incoming packets (`SO_TIMESTAMP`).
pub const SO_TIMESTAMP: i32 = 29;
/// Query listening state (`SO_ACCEPTCONN`).
pub const SO_ACCEPTCONN: i32 = 30;
/// Force send buffer size (`SO_SNDBUFFORCE`).
pub const SO_SNDBUFFORCE: i32 = 32;
/// Force receive buffer size (`SO_RCVBUFFORCE`).
pub const SO_RCVBUFFORCE: i32 = 33;
/// Pass security context (`SO_PASSSEC`).
pub const SO_PASSSEC: i32 = 34;
/// Nanosecond timestamp incoming packets (`SO_TIMESTAMPNS`).
pub const SO_TIMESTAMPNS: i32 = 35;
/// Query socket protocol (`SO_PROTOCOL`).
pub const SO_PROTOCOL: i32 = 38;
/// Query socket domain (`SO_DOMAIN`).
pub const SO_DOMAIN: i32 = 39;
/// Pass descriptor rights (`SO_PASSRIGHTS`).
pub const SO_PASSRIGHTS: i32 = 83;

/// Default socket buffer size reported when not overridden.
pub const DEFAULT_SOCKBUF: usize = 212_992;
/// Minimum clamped socket buffer size.
pub const MIN_SOCKBUF: usize = 4096;
/// Maximum clamped socket buffer size.
pub const MAX_SOCKBUF: usize = 8 * 1024 * 1024;
/// Size of Linux `struct ucred` (`pid`, `uid`, `gid`).
pub const UCRED_SIZE: usize = 12;

bitflags! {
    /// Flags accepted by `send` / `sendto` / `sendmsg`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct SendFlags: u32 {
        /// Confirm forward progress on link layer.
        const MSG_CONFIRM = 0x800;
        /// Bypass routing table.
        const MSG_DONT_ROUTE = 0x4;
        /// Non-blocking operation.
        const MSG_DONT_WAIT = 0x40;
        /// End of record.
        const MSG_EOR = 0x80;
        /// Caller has more data to send.
        const MSG_MORE = 0x8000;
        /// Do not raise `SIGPIPE` on peer disconnect.
        const MSG_NO_SIGNAL = 0x4000;
        /// Out-of-band data.
        const MSG_OOB = 0x1;
    }

    /// Flags accepted by `recv` / `recvfrom` / `recvmsg`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct RecvFlags: u32 {
        /// Non-blocking operation.
        const MSG_DONTWAIT = 0x40;
    }
}

/// Error returned by socket option validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockOptError {
    /// Option length too short or null buffer (`EINVAL`).
    InvalidValue,
    /// Unsupported option level or name (`EOPNOTSUPP`).
    OpNotSupported,
}

/// Clamps a requested positive `SO_SNDBUF`/`SO_RCVBUF` value into
/// `[MIN_SOCKBUF, MAX_SOCKBUF]`. Returns `None` for non-positive inputs.
#[must_use]
pub const fn clamp_sockbuf(raw: i32) -> Option<usize> {
    if raw <= 0 {
        return None;
    }
    let v = raw as usize;
    if v < MIN_SOCKBUF {
        Some(MIN_SOCKBUF)
    } else if v > MAX_SOCKBUF {
        Some(MAX_SOCKBUF)
    } else {
        Some(v)
    }
}

/// Validates an integer `setsockopt` buffer length and nullness.
pub const fn validate_i32_opt(optlen: usize, is_null: bool) -> Result<(), SockOptError> {
    if optlen < size_of::<i32>() || is_null {
        return Err(SockOptError::InvalidValue);
    }
    Ok(())
}

/// Computes the truncated byte count to copy back for `getsockopt`.
#[must_use]
pub const fn opt_copy_len(req_len: usize, value_len: usize) -> usize {
    if req_len < value_len {
        req_len
    } else {
        value_len
    }
}

/// Encodes `(pid, uid, gid)` into native-endian `struct ucred` bytes.
#[must_use]
pub fn encode_ucred_bytes(pid: i32, uid: u32, gid: u32) -> [u8; UCRED_SIZE] {
    let mut out = [0u8; UCRED_SIZE];
    out[0..4].copy_from_slice(&pid.to_ne_bytes());
    out[4..8].copy_from_slice(&uid.to_ne_bytes());
    out[8..12].copy_from_slice(&gid.to_ne_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockbuf_clamping_and_validation() {
        assert_eq!(clamp_sockbuf(0), None);
        assert_eq!(clamp_sockbuf(-5), None);
        assert_eq!(clamp_sockbuf(128), Some(MIN_SOCKBUF));
        assert_eq!(clamp_sockbuf(65_536), Some(65_536));
        assert_eq!(clamp_sockbuf(i32::MAX), Some(MAX_SOCKBUF));

        assert_eq!(validate_i32_opt(3, false), Err(SockOptError::InvalidValue));
        assert_eq!(validate_i32_opt(4, true), Err(SockOptError::InvalidValue));
        assert_eq!(validate_i32_opt(4, false), Ok(()));
    }

    #[test]
    fn ucred_and_copy_len() {
        let bytes = encode_ucred_bytes(42, 1000, 1001);
        assert_eq!(i32::from_ne_bytes(bytes[0..4].try_into().unwrap()), 42);
        assert_eq!(u32::from_ne_bytes(bytes[4..8].try_into().unwrap()), 1000);
        assert_eq!(u32::from_ne_bytes(bytes[8..12].try_into().unwrap()), 1001);
        assert_eq!(opt_copy_len(2, UCRED_SIZE), 2);
        assert_eq!(opt_copy_len(64, UCRED_SIZE), UCRED_SIZE);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_clamp_sockbuf_in_range() {
        let raw: i32 = kani::any();
        match clamp_sockbuf(raw) {
            None => assert!(raw <= 0),
            Some(v) => {
                assert!(raw > 0);
                assert!(v >= MIN_SOCKBUF && v <= MAX_SOCKBUF);
            }
        }
    }
}
