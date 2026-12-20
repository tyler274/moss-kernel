//! Pure-safe Linux `socket(2)` and `socketpair(2)` argument decoding,
//! `SOCK_CLOEXEC` / `SOCK_NONBLOCK` splitting, and descriptor pair encoding.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// `AF_UNIX` address family.
pub const AF_UNIX: i32 = 1;
/// `AF_INET` address family.
pub const AF_INET: i32 = 2;
/// `SOCK_STREAM` socket type.
pub const SOCK_STREAM: i32 = 1;
/// `SOCK_DGRAM` socket type.
pub const SOCK_DGRAM: i32 = 2;
/// `SOCK_SEQPACKET` socket type.
pub const SOCK_SEQPACKET: i32 = 5;
/// `IPPROTO_TCP` protocol number.
pub const IPPROTO_TCP: i32 = 6;

/// `SOCK_CLOEXEC` modifier flag.
pub const CLOSE_ON_EXEC: i32 = 0x80000;
/// `SOCK_NONBLOCK` modifier flag.
pub const NONBLOCK: i32 = 0x800;

/// Supported kernel socket backend selected by `socket(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketKind {
    /// IPv4 stream socket (`TCP`).
    InetStream,
    /// `AF_UNIX` stream socket.
    UnixStream,
    /// `AF_UNIX` datagram socket.
    UnixDgram,
    /// `AF_UNIX` sequenced-packet socket.
    UnixSeqpacket,
}

/// Supported `AF_UNIX` pair backend selected by `socketpair(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixPairKind {
    /// `AF_UNIX` stream pair.
    Stream,
    /// `AF_UNIX` datagram pair.
    Dgram,
    /// `AF_UNIX` sequenced-packet pair.
    Seqpacket,
}

/// Decoded `socket(2)` creation request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketCreatePlan {
    /// Selected socket backend.
    pub kind: SocketKind,
    /// Whether `SOCK_CLOEXEC` was requested.
    pub cloexec: bool,
    /// Whether `SOCK_NONBLOCK` was requested.
    pub nonblock: bool,
}

/// Decoded `socketpair(2)` creation request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketPairPlan {
    /// Selected `AF_UNIX` socket pair kind.
    pub kind: UnixPairKind,
    /// Whether `SOCK_CLOEXEC` was requested.
    pub cloexec: bool,
    /// Whether `SOCK_NONBLOCK` was requested.
    pub nonblock: bool,
}

/// Error returned by socket creation validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketPlanError {
    /// Unsupported address family or protocol (`EAFNOSUPPORT`).
    AddressFamilyNotSupported,
    /// Invalid socket type for `socketpair(2)` (`EINVAL`).
    InvalidValue,
    /// Null output vector pointer (`EFAULT`).
    Fault,
}

/// Decodes `socket(2)` arguments into a [`SocketCreatePlan`].
pub const fn decode_socket_request(
    domain: i32,
    raw_type: i32,
    protocol: i32,
) -> Result<SocketCreatePlan, SocketPlanError> {
    let cloexec = (raw_type & CLOSE_ON_EXEC) != 0;
    let nonblock = (raw_type & NONBLOCK) != 0;
    let sock_type = raw_type & !(CLOSE_ON_EXEC | NONBLOCK);
    let kind = match (domain, sock_type, protocol) {
        (AF_INET, SOCK_STREAM, 0) | (AF_INET, SOCK_STREAM, IPPROTO_TCP) => SocketKind::InetStream,
        (AF_UNIX, SOCK_STREAM, _) => SocketKind::UnixStream,
        (AF_UNIX, SOCK_DGRAM, _) => SocketKind::UnixDgram,
        (AF_UNIX, SOCK_SEQPACKET, _) => SocketKind::UnixSeqpacket,
        _ => return Err(SocketPlanError::AddressFamilyNotSupported),
    };
    Ok(SocketCreatePlan {
        kind,
        cloexec,
        nonblock,
    })
}

/// Decodes `socketpair(2)` arguments into a [`SocketPairPlan`].
pub const fn decode_socketpair_request(
    sv_is_null: bool,
    domain: i32,
    raw_type: i32,
    protocol: i32,
) -> Result<SocketPairPlan, SocketPlanError> {
    if sv_is_null {
        return Err(SocketPlanError::Fault);
    }
    let cloexec = (raw_type & CLOSE_ON_EXEC) != 0;
    let nonblock = (raw_type & NONBLOCK) != 0;
    let sock_type = raw_type & !(CLOSE_ON_EXEC | NONBLOCK);
    if domain != AF_UNIX || protocol != 0 {
        return Err(SocketPlanError::AddressFamilyNotSupported);
    }
    let kind = match sock_type {
        SOCK_STREAM => UnixPairKind::Stream,
        SOCK_DGRAM => UnixPairKind::Dgram,
        SOCK_SEQPACKET => UnixPairKind::Seqpacket,
        _ => return Err(SocketPlanError::InvalidValue),
    };
    Ok(SocketPairPlan {
        kind,
        cloexec,
        nonblock,
    })
}

/// Encodes two raw file descriptors as native-endian `[i32; 2]` bytes.
#[must_use]
pub fn encode_socketpair_fds(fd0: i32, fd1: i32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&fd0.to_ne_bytes());
    out[4..8].copy_from_slice(&fd1.to_ne_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_socket_variants() {
        assert_eq!(
            decode_socket_request(AF_INET, SOCK_STREAM | CLOSE_ON_EXEC, 0),
            Ok(SocketCreatePlan {
                kind: SocketKind::InetStream,
                cloexec: true,
                nonblock: false,
            })
        );
        assert_eq!(
            decode_socket_request(AF_INET, SOCK_STREAM, IPPROTO_TCP),
            Ok(SocketCreatePlan {
                kind: SocketKind::InetStream,
                cloexec: false,
                nonblock: false,
            })
        );
        assert_eq!(
            decode_socket_request(AF_UNIX, SOCK_SEQPACKET | NONBLOCK, 0),
            Ok(SocketCreatePlan {
                kind: SocketKind::UnixSeqpacket,
                cloexec: false,
                nonblock: true,
            })
        );
        assert_eq!(
            decode_socket_request(99, SOCK_STREAM, 0),
            Err(SocketPlanError::AddressFamilyNotSupported)
        );
    }

    #[test]
    fn decode_socketpair_errors_and_variants() {
        assert_eq!(
            decode_socketpair_request(true, AF_UNIX, SOCK_STREAM, 0),
            Err(SocketPlanError::Fault)
        );
        assert_eq!(
            decode_socketpair_request(false, AF_INET, SOCK_STREAM, 0),
            Err(SocketPlanError::AddressFamilyNotSupported)
        );
        assert_eq!(
            decode_socketpair_request(false, AF_UNIX, SOCK_STREAM, 1),
            Err(SocketPlanError::AddressFamilyNotSupported)
        );
        assert_eq!(
            decode_socketpair_request(false, AF_UNIX, 99, 0),
            Err(SocketPlanError::InvalidValue)
        );
        assert_eq!(
            decode_socketpair_request(false, AF_UNIX, SOCK_DGRAM | CLOSE_ON_EXEC | NONBLOCK, 0),
            Ok(SocketPairPlan {
                kind: UnixPairKind::Dgram,
                cloexec: true,
                nonblock: true,
            })
        );
    }

    #[test]
    fn encodes_socketpair_bytes_round_trip() {
        let raw = encode_socketpair_fds(7, 13);
        assert_eq!(i32::from_ne_bytes(raw[0..4].try_into().unwrap()), 7);
        assert_eq!(i32::from_ne_bytes(raw[4..8].try_into().unwrap()), 13);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_socket_plan_matches_modifier_bits() {
        let domain: i32 = kani::any();
        let raw_type: i32 = kani::any();
        let proto: i32 = kani::any();
        if let Ok(plan) = decode_socket_request(domain, raw_type, proto) {
            assert_eq!(plan.cloexec, (raw_type & CLOSE_ON_EXEC) != 0);
            assert_eq!(plan.nonblock, (raw_type & NONBLOCK) != 0);
        }
    }

    #[kani::proof]
    fn kani_socketpair_null_always_faults() {
        let domain: i32 = kani::any();
        let raw_type: i32 = kani::any();
        let proto: i32 = kani::any();
        assert_eq!(
            decode_socketpair_request(true, domain, raw_type, proto),
            Err(SocketPlanError::Fault)
        );
    }
}
