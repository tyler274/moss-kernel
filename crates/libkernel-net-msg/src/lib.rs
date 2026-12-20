//! Pure-safe Linux `sendmsg(2)` / `recvmsg(2)` `SCM_RIGHTS` ancillary
//! control-message bounds checking, parsing, alignment, and encoding.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::mem::size_of;

/// Socket-level control message level (`SOL_SOCKET`).
pub const SOL_SOCKET: i32 = 1;
/// File descriptor passing control message type (`SCM_RIGHTS`).
pub const SCM_RIGHTS: i32 = 1;
/// Control data truncated flag (`MSG_CTRUNC`).
pub const MSG_CTRUNC: i32 = 0x08;
/// Mark received FDs close-on-exec (`MSG_CMSG_CLOEXEC`).
pub const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;
/// Maximum FDs passed in a single `SCM_RIGHTS` message on Linux.
pub const MAX_SCM_RIGHTS: usize = 253;
/// Maximum `iovec` elements accepted per `sendmsg`/`recvmsg`.
pub const MAX_IOV: usize = 1024;
/// Maximum control buffer length accepted by `sendmsg`.
pub const MAX_CONTROL_LEN: usize = 4096;

/// Size of Linux 64-bit `struct cmsghdr`.
pub const CMSGHDR_SIZE: usize = 16;

/// Control-message validation error mapped to `EINVAL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmsgError {
    /// Invalid `cmsg_len`, count, or buffer length (`EINVAL`).
    InvalidValue,
}

/// Aligns a control-message length up to `usize` alignment (`CMSG_ALIGN`).
#[inline]
#[must_use]
pub const fn cmsg_align(len: usize) -> usize {
    (len + size_of::<usize>() - 1) & !(size_of::<usize>() - 1)
}

/// Validates `sendmsg(2)` `msg_iovlen` and `msg_controllen` bounds.
pub const fn validate_sendmsg_lens(
    msg_iovlen: usize,
    msg_controllen: usize,
) -> Result<(), CmsgError> {
    if msg_iovlen > MAX_IOV || msg_controllen > MAX_CONTROL_LEN {
        return Err(CmsgError::InvalidValue);
    }
    Ok(())
}

/// Validates `recvmsg(2)` `msg_iovlen` bound.
pub const fn validate_recvmsg_iovlen(msg_iovlen: usize) -> Result<(), CmsgError> {
    if msg_iovlen > MAX_IOV {
        return Err(CmsgError::InvalidValue);
    }
    Ok(())
}

/// Parses raw file descriptor integers from `SCM_RIGHTS` entries in a
/// `struct cmsghdr` stream.
pub fn parse_scm_rights_fds(control: &[u8]) -> Result<Vec<i32>, CmsgError> {
    let mut fds = Vec::new();
    let mut offset = 0usize;
    let hdr_len = cmsg_align(CMSGHDR_SIZE);

    while offset.saturating_add(CMSGHDR_SIZE) <= control.len() {
        let len_bytes: [u8; 8] = control[offset..offset + 8]
            .try_into()
            .map_err(|_| CmsgError::InvalidValue)?;
        let level_bytes: [u8; 4] = control[offset + 8..offset + 12]
            .try_into()
            .map_err(|_| CmsgError::InvalidValue)?;
        let type_bytes: [u8; 4] = control[offset + 12..offset + 16]
            .try_into()
            .map_err(|_| CmsgError::InvalidValue)?;

        let cmsg_len = usize::from_ne_bytes(len_bytes);
        let cmsg_level = i32::from_ne_bytes(level_bytes);
        let cmsg_type = i32::from_ne_bytes(type_bytes);

        let Some(end) = offset.checked_add(cmsg_len) else {
            return Err(CmsgError::InvalidValue);
        };
        if cmsg_len < CMSGHDR_SIZE || end > control.len() {
            return Err(CmsgError::InvalidValue);
        }

        if cmsg_level == SOL_SOCKET && cmsg_type == SCM_RIGHTS {
            let Some(data_start) = offset.checked_add(hdr_len) else {
                return Err(CmsgError::InvalidValue);
            };
            if data_start > end {
                return Err(CmsgError::InvalidValue);
            }
            let data = &control[data_start..end];
            let fd_count = data.len() / size_of::<i32>();
            if fds.len().saturating_add(fd_count) > MAX_SCM_RIGHTS {
                return Err(CmsgError::InvalidValue);
            }
            for &chunk in data.as_chunks::<{ size_of::<i32>() }>().0 {
                fds.push(i32::from_ne_bytes(chunk));
            }
        }

        let step = cmsg_align(cmsg_len);
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
    }

    Ok(fds)
}

/// Computes how many `i32` descriptors fit into a receive control buffer of
/// length `msg_controllen`. Returns `None` if not even one descriptor fits.
#[must_use]
pub const fn scm_rights_fd_capacity(msg_controllen: usize) -> Option<usize> {
    let hdr_len = cmsg_align(CMSGHDR_SIZE);
    let min_len = hdr_len + size_of::<i32>();
    if msg_controllen < min_len {
        return None;
    }
    Some((msg_controllen - hdr_len) / size_of::<i32>())
}

/// Encodes `installed_fds` into a `SOL_SOCKET`/`SCM_RIGHTS` control buffer
/// bounded by `msg_controllen`.
#[must_use]
pub fn encode_scm_rights_cmsg(installed_fds: &[i32], msg_controllen: usize) -> Vec<u8> {
    let hdr_len = cmsg_align(CMSGHDR_SIZE);
    let data_bytes = core::mem::size_of_val(installed_fds);
    let cmsg_len = hdr_len + data_bytes;
    let total_len = cmsg_align(cmsg_len).min(msg_controllen);
    let mut out_ctrl = vec![0u8; total_len];
    out_ctrl[0..8].copy_from_slice(&cmsg_len.to_ne_bytes());
    out_ctrl[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
    out_ctrl[12..16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
    for (i, raw_fd) in installed_fds.iter().enumerate() {
        let pos = hdr_len + i * size_of::<i32>();
        out_ctrl[pos..pos + 4].copy_from_slice(&raw_fd.to_ne_bytes());
    }
    out_ctrl
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_scm_rights_encode_and_parse() {
        assert_eq!(scm_rights_fd_capacity(19), None);
        assert_eq!(scm_rights_fd_capacity(20), Some(1));
        assert_eq!(scm_rights_fd_capacity(28), Some(3));

        let encoded = encode_scm_rights_cmsg(&[3, 7, 11], 64);
        assert_eq!(encoded.len(), cmsg_align(CMSGHDR_SIZE + 12));
        let parsed = parse_scm_rights_fds(&encoded).unwrap();
        assert_eq!(parsed, vec![3, 7, 11]);
    }

    #[test]
    fn rejects_malformed_or_oversized_cmsg() {
        assert_eq!(
            validate_sendmsg_lens(MAX_IOV + 1, 0),
            Err(CmsgError::InvalidValue)
        );
        assert_eq!(
            validate_sendmsg_lens(0, MAX_CONTROL_LEN + 1),
            Err(CmsgError::InvalidValue)
        );
        assert_eq!(
            validate_recvmsg_iovlen(MAX_IOV + 1),
            Err(CmsgError::InvalidValue)
        );

        let mut short_len = vec![0u8; CMSGHDR_SIZE];
        short_len[0..8].copy_from_slice(&4usize.to_ne_bytes());
        assert_eq!(
            parse_scm_rights_fds(&short_len),
            Err(CmsgError::InvalidValue)
        );

        let mut overlong = vec![0u8; CMSGHDR_SIZE];
        overlong[0..8].copy_from_slice(&64usize.to_ne_bytes());
        assert_eq!(
            parse_scm_rights_fds(&overlong),
            Err(CmsgError::InvalidValue)
        );

        let too_many: Vec<i32> = (0..(MAX_SCM_RIGHTS as i32 + 1)).collect();
        let buf = encode_scm_rights_cmsg(&too_many, usize::MAX);
        assert_eq!(parse_scm_rights_fds(&buf), Err(CmsgError::InvalidValue));
    }

    #[test]
    fn ignores_non_scm_rights_headers() {
        let mut buf = encode_scm_rights_cmsg(&[5], 64);
        let mut other = vec![0u8; cmsg_align(CMSGHDR_SIZE + 4)];
        let other_len = CMSGHDR_SIZE + 4;
        other[0..8].copy_from_slice(&other_len.to_ne_bytes());
        other[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
        other[12..16].copy_from_slice(&2i32.to_ne_bytes());
        other.extend_from_slice(&buf);
        buf = other;
        assert_eq!(parse_scm_rights_fds(&buf).unwrap(), vec![5]);
    }
}
