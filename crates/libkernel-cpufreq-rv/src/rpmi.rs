//! Linux `v7.4` RISC-V RPMI (RISC-V Platform Management Interface) mailbox message codec.
//!
//! Mirrors `include/linux/mailbox/riscv-rpmi-message.h` with explicit little-endian
//! byte encoding/decoding and zero `unsafe`.

use crate::RvCpufreqError;

/// Serialized size of `struct rpmi_message_header` in bytes.
pub const RPMI_HEADER_BYTES: usize = 8;
/// Serialized size of `struct rpmi_notification_event` header in bytes.
pub const RPMI_NOTIFICATION_HEADER_BYTES: usize = 4;

/// Encode major/minor RPMI version into a 32-bit word (`RPMI_MKVER`).
#[must_use]
pub const fn rpmi_mkver(maj: u16, min: u16) -> u32 {
    ((maj as u32) << 16) | (min as u32)
}

/// Extract major RPMI version (`RPMI_VER_MAJOR`).
#[must_use]
pub const fn rpmi_ver_major(ver: u32) -> u16 {
    (ver >> 16) as u16
}

/// Extract minor RPMI version (`RPMI_VER_MINOR`).
#[must_use]
pub const fn rpmi_ver_minor(ver: u32) -> u16 {
    (ver & 0xFFFF) as u16
}

/// Linux `errno` values used by `rpmi_to_linux_error`.
pub mod errno {
    /// `-EPERM`
    pub const EPERM: i32 = -1;
    /// `-EFAULT`
    pub const EFAULT: i32 = -14;
    /// `-EBUSY`
    pub const EBUSY: i32 = -16;
    /// `-EINVAL`
    pub const EINVAL: i32 = -22;
    /// `-ECOMM`
    pub const ECOMM: i32 = -70;
    /// `-EOPNOTSUPP`
    pub const EOPNOTSUPP: i32 = -95;
    /// `-ETIMEDOUT`
    pub const ETIMEDOUT: i32 = -110;
    /// `-EALREADY`
    pub const EALREADY: i32 = -114;
}

/// Standard RPMI error codes (`enum rpmi_error_codes`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum RpmiError {
    /// `RPMI_SUCCESS` (`0`).
    Success = 0,
    /// `RPMI_ERR_FAILED` (`-1`).
    Failed = -1,
    /// `RPMI_ERR_NOTSUPP` (`-2`).
    NotSupp = -2,
    /// `RPMI_ERR_INVALID_PARAM` (`-3`).
    InvalidParam = -3,
    /// `RPMI_ERR_DENIED` (`-4`).
    Denied = -4,
    /// `RPMI_ERR_INVALID_ADDR` (`-5`).
    InvalidAddr = -5,
    /// `RPMI_ERR_ALREADY` (`-6`).
    Already = -6,
    /// `RPMI_ERR_EXTENSION` (`-7`).
    Extension = -7,
    /// `RPMI_ERR_HW_FAULT` (`-8`).
    HwFault = -8,
    /// `RPMI_ERR_BUSY` (`-9`).
    Busy = -9,
    /// `RPMI_ERR_INVALID_STATE` (`-10`).
    InvalidState = -10,
    /// `RPMI_ERR_BAD_RANGE` (`-11`).
    BadRange = -11,
    /// `RPMI_ERR_TIMEOUT` (`-12`).
    Timeout = -12,
    /// `RPMI_ERR_IO` (`-13`).
    Io = -13,
    /// `RPMI_ERR_NO_DATA` (`-14`).
    NoData = -14,
}

impl RpmiError {
    /// Decode a raw RPMI wire status code into [`RpmiError`], if known.
    #[must_use]
    pub const fn from_raw(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::Success),
            -1 => Some(Self::Failed),
            -2 => Some(Self::NotSupp),
            -3 => Some(Self::InvalidParam),
            -4 => Some(Self::Denied),
            -5 => Some(Self::InvalidAddr),
            -6 => Some(Self::Already),
            -7 => Some(Self::Extension),
            -8 => Some(Self::HwFault),
            -9 => Some(Self::Busy),
            -10 => Some(Self::InvalidState),
            -11 => Some(Self::BadRange),
            -12 => Some(Self::Timeout),
            -13 => Some(Self::Io),
            -14 => Some(Self::NoData),
            _ => None,
        }
    }

    /// Translate an arbitrary raw RPMI error code to Linux `errno` (`rpmi_to_linux_error`).
    #[must_use]
    pub const fn raw_to_linux_errno(code: i32) -> i32 {
        match code {
            0 => 0,
            -3 | -11 | -10 => errno::EINVAL,
            -4 => errno::EPERM,
            -5 | -8 => errno::EFAULT,
            -6 => errno::EALREADY,
            -9 => errno::EBUSY,
            -12 => errno::ETIMEDOUT,
            -13 => errno::ECOMM,
            _ => errno::EOPNOTSUPP,
        }
    }

    /// Translate this [`RpmiError`] to Linux `errno`.
    #[must_use]
    pub const fn to_linux_errno(self) -> i32 {
        Self::raw_to_linux_errno(self as i32)
    }
}

/// RPMI service group IDs (`RPMI_SRVGRP_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum RpmiServiceGroup {
    /// `RPMI_SRVGRP_SYSTEM_MSI` (`0x0002`).
    SystemMsi = 0x0002,
    /// `RPMI_SRVGRP_CLOCK` (`0x0008`).
    Clock = 0x0008,
    /// `RPMI_SRVGRP_DEVICE_POWER` (`0x0009`).
    DevicePower = 0x0009,
}

/// RPMI Clock service IDs (`enum rpmi_clock_service_id`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RpmiClockServiceId {
    /// `RPMI_CLK_SRV_ENABLE_NOTIFICATION`.
    EnableNotification = 0x01,
    /// `RPMI_CLK_SRV_GET_NUM_CLOCKS`.
    GetNumClocks = 0x02,
    /// `RPMI_CLK_SRV_GET_ATTRIBUTES`.
    GetAttributes = 0x03,
    /// `RPMI_CLK_SRV_GET_SUPPORTED_RATES`.
    GetSupportedRates = 0x04,
    /// `RPMI_CLK_SRV_SET_CONFIG`.
    SetConfig = 0x05,
    /// `RPMI_CLK_SRV_GET_CONFIG`.
    GetConfig = 0x06,
    /// `RPMI_CLK_SRV_SET_RATE`.
    SetRate = 0x07,
    /// `RPMI_CLK_SRV_GET_RATE`.
    GetRate = 0x08,
}

/// RPMI System MSI service IDs (`enum rpmi_sysmsi_service_id`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RpmiSystemMsiServiceId {
    /// `RPMI_SYSMSI_SRV_ENABLE_NOTIFICATION`.
    EnableNotification = 0x01,
    /// `RPMI_SYSMSI_SRV_GET_ATTRIBUTES`.
    GetAttributes = 0x02,
    /// `RPMI_SYSMSI_SRV_GET_MSI_ATTRIBUTES`.
    GetMsiAttributes = 0x03,
    /// `RPMI_SYSMSI_SRV_SET_MSI_STATE`.
    SetMsiState = 0x04,
    /// `RPMI_SYSMSI_SRV_GET_MSI_STATE`.
    GetMsiState = 0x05,
    /// `RPMI_SYSMSI_SRV_SET_MSI_TARGET`.
    SetMsiTarget = 0x06,
    /// `RPMI_SYSMSI_SRV_GET_MSI_TARGET`.
    GetMsiTarget = 0x07,
}

/// RPMI Device Power service IDs (`enum rpmi_device_power_service_id`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RpmiDevicePowerServiceId {
    /// `RPMI_DP_SRV_ENABLE_NOTIFICATION`.
    EnableNotification = 0x01,
    /// `RPMI_DP_SRV_GET_NUM_DOMAINS`.
    GetNumDomains = 0x02,
    /// `RPMI_DP_SRV_GET_ATTRS`.
    GetAttrs = 0x03,
    /// `RPMI_DP_SRV_SET_STATE`.
    SetState = 0x04,
    /// `RPMI_DP_SRV_GET_STATE`.
    GetState = 0x05,
}

/// RPMI Linux mailbox attribute IDs (`enum rpmi_mbox_attribute_id`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RpmiMboxAttrId {
    /// `RPMI_MBOX_ATTR_SPEC_VERSION`.
    SpecVersion = 0,
    /// `RPMI_MBOX_ATTR_MAX_MSG_DATA_SIZE`.
    MaxMsgDataSize = 1,
    /// `RPMI_MBOX_ATTR_SERVICEGROUP_ID`.
    ServiceGroupId = 2,
    /// `RPMI_MBOX_ATTR_SERVICEGROUP_VERSION`.
    ServiceGroupVersion = 3,
    /// `RPMI_MBOX_ATTR_IMPL_ID`.
    ImplId = 4,
    /// `RPMI_MBOX_ATTR_IMPL_VERSION`.
    ImplVersion = 5,
}

/// Wire header of an RPMI mailbox message (`struct rpmi_message_header`, 8 bytes LE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpmiHeader {
    /// Service group ID (`RPMI_SRVGRP_*`).
    pub servicegroup_id: u16,
    /// Service ID within the service group.
    pub service_id: u8,
    /// Message flags byte.
    pub flags: u8,
    /// Payload length in bytes following the header.
    pub datalen: u16,
    /// Request/response correlation token.
    pub token: u16,
}

impl RpmiHeader {
    /// Encode into an 8-byte little-endian array.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; RPMI_HEADER_BYTES] {
        let sg = self.servicegroup_id.to_le_bytes();
        let dl = self.datalen.to_le_bytes();
        let tk = self.token.to_le_bytes();
        [
            sg[0],
            sg[1],
            self.service_id,
            self.flags,
            dl[0],
            dl[1],
            tk[0],
            tk[1],
        ]
    }

    /// Decode from a slice of at least [`RPMI_HEADER_BYTES`] bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, RvCpufreqError> {
        if buf.len() < RPMI_HEADER_BYTES {
            return Err(RvCpufreqError::BufferTooShort {
                expected: RPMI_HEADER_BYTES,
                actual: buf.len(),
            });
        }
        Ok(Self {
            servicegroup_id: u16::from_le_bytes([buf[0], buf[1]]),
            service_id: buf[2],
            flags: buf[3],
            datalen: u16::from_le_bytes([buf[4], buf[5]]),
            token: u16::from_le_bytes([buf[6], buf[7]]),
        })
    }
}

/// Encode an RPMI message header + payload into `out`, returning total bytes written.
pub fn encode_frame(
    mut header: RpmiHeader,
    payload: &[u8],
    max_data_len: usize,
    out: &mut [u8],
) -> Result<usize, RvCpufreqError> {
    if payload.len() > max_data_len || payload.len() > usize::from(u16::MAX) {
        return Err(RvCpufreqError::PayloadTooLarge {
            datalen: payload.len(),
            max_len: max_data_len.min(usize::from(u16::MAX)),
        });
    }
    let total = RPMI_HEADER_BYTES
        .checked_add(payload.len())
        .ok_or(RvCpufreqError::Overflow)?;
    if out.len() < total {
        return Err(RvCpufreqError::BufferTooShort {
            expected: total,
            actual: out.len(),
        });
    }
    header.datalen = payload.len() as u16;
    out[..RPMI_HEADER_BYTES].copy_from_slice(&header.to_bytes());
    out[RPMI_HEADER_BYTES..total].copy_from_slice(payload);
    Ok(total)
}

/// Decode an RPMI message header and its exact bounded payload slice.
pub fn decode_frame(
    buf: &[u8],
    max_data_len: usize,
) -> Result<(RpmiHeader, &[u8]), RvCpufreqError> {
    let hdr = RpmiHeader::decode(buf)?;
    let datalen = usize::from(hdr.datalen);
    if datalen > max_data_len {
        return Err(RvCpufreqError::PayloadTooLarge {
            datalen,
            max_len: max_data_len,
        });
    }
    let total = RPMI_HEADER_BYTES
        .checked_add(datalen)
        .ok_or(RvCpufreqError::Overflow)?;
    if buf.len() < total {
        return Err(RvCpufreqError::BufferTooShort {
            expected: total,
            actual: buf.len(),
        });
    }
    Ok((hdr, &buf[RPMI_HEADER_BYTES..total]))
}

/// Wire header of an RPMI notification event (`struct rpmi_notification_event`, 4 bytes LE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpmiNotificationHeader {
    /// Length of event data bytes following this header.
    pub event_datalen: u16,
    /// Service-group-defined event ID.
    pub event_id: u8,
    /// Reserved byte (must be 0 on transmit).
    pub reserved: u8,
}

impl RpmiNotificationHeader {
    /// Encode into a 4-byte little-endian array.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; RPMI_NOTIFICATION_HEADER_BYTES] {
        let dl = self.event_datalen.to_le_bytes();
        [dl[0], dl[1], self.event_id, self.reserved]
    }

    /// Decode from a slice of at least [`RPMI_NOTIFICATION_HEADER_BYTES`] bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, RvCpufreqError> {
        if buf.len() < RPMI_NOTIFICATION_HEADER_BYTES {
            return Err(RvCpufreqError::BufferTooShort {
                expected: RPMI_NOTIFICATION_HEADER_BYTES,
                actual: buf.len(),
            });
        }
        Ok(Self {
            event_datalen: u16::from_le_bytes([buf[0], buf[1]]),
            event_id: buf[2],
            reserved: buf[3],
        })
    }
}

/// Payload for `RPMI_CLK_SRV_SET_RATE` (16 bytes LE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpmiClockSetRateReq {
    /// Clock domain identifier.
    pub clock_id: u32,
    /// Rounding/policy flags.
    pub flags: u32,
    /// Target frequency in Hertz.
    pub rate_hz: u64,
}

impl RpmiClockSetRateReq {
    /// Encode into a 16-byte little-endian payload.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 16] {
        let c = self.clock_id.to_le_bytes();
        let f = self.flags.to_le_bytes();
        let r = self.rate_hz.to_le_bytes();
        [
            c[0], c[1], c[2], c[3], f[0], f[1], f[2], f[3], r[0], r[1], r[2], r[3], r[4], r[5],
            r[6], r[7],
        ]
    }

    /// Decode from a 16-byte little-endian payload.
    pub fn decode(buf: &[u8]) -> Result<Self, RvCpufreqError> {
        if buf.len() < 16 {
            return Err(RvCpufreqError::BufferTooShort {
                expected: 16,
                actual: buf.len(),
            });
        }
        Ok(Self {
            clock_id: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            flags: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            rate_hz: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
        })
    }
}

/// Payload for `RPMI_CLK_SRV_GET_RATE` response (12 bytes LE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpmiClockGetRateResp {
    /// RPMI status code (`0` for success).
    pub status: i32,
    /// Reported frequency in Hertz.
    pub rate_hz: u64,
}

impl RpmiClockGetRateResp {
    /// Encode into a 12-byte little-endian payload.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 12] {
        let s = self.status.to_le_bytes();
        let r = self.rate_hz.to_le_bytes();
        [
            s[0], s[1], s[2], s[3], r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7],
        ]
    }

    /// Decode from a 12-byte little-endian payload.
    pub fn decode(buf: &[u8]) -> Result<Self, RvCpufreqError> {
        if buf.len() < 12 {
            return Err(RvCpufreqError::BufferTooShort {
                expected: 12,
                actual: buf.len(),
            });
        }
        Ok(Self {
            status: i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            rate_hz: u64::from_le_bytes([
                buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
            ]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpmi_version_and_error_mapping() {
        let v = rpmi_mkver(1, 3);
        assert_eq!(rpmi_ver_major(v), 1);
        assert_eq!(rpmi_ver_minor(v), 3);

        assert_eq!(RpmiError::Success.to_linux_errno(), 0);
        assert_eq!(RpmiError::InvalidParam.to_linux_errno(), errno::EINVAL);
        assert_eq!(RpmiError::BadRange.to_linux_errno(), errno::EINVAL);
        assert_eq!(RpmiError::InvalidState.to_linux_errno(), errno::EINVAL);
        assert_eq!(RpmiError::Denied.to_linux_errno(), errno::EPERM);
        assert_eq!(RpmiError::HwFault.to_linux_errno(), errno::EFAULT);
        assert_eq!(RpmiError::Already.to_linux_errno(), errno::EALREADY);
        assert_eq!(RpmiError::Busy.to_linux_errno(), errno::EBUSY);
        assert_eq!(RpmiError::Timeout.to_linux_errno(), errno::ETIMEDOUT);
        assert_eq!(RpmiError::Io.to_linux_errno(), errno::ECOMM);
        assert_eq!(RpmiError::NotSupp.to_linux_errno(), errno::EOPNOTSUPP);
        assert_eq!(RpmiError::raw_to_linux_errno(-99), errno::EOPNOTSUPP);
    }

    #[test]
    fn rpmi_frame_and_clock_rate_roundtrip() {
        let req = RpmiClockSetRateReq {
            clock_id: 3,
            flags: 1,
            rate_hz: 2_400_000_000,
        };
        let payload = req.to_bytes();
        let hdr = RpmiHeader {
            servicegroup_id: RpmiServiceGroup::Clock as u16,
            service_id: RpmiClockServiceId::SetRate as u8,
            flags: 0,
            datalen: 0,
            token: 0x1234,
        };
        let mut buf = [0u8; 64];
        let written = encode_frame(hdr, &payload, 32, &mut buf).unwrap();
        assert_eq!(written, RPMI_HEADER_BYTES + 16);

        let (dec_hdr, dec_payload) = decode_frame(&buf[..written], 32).unwrap();
        assert_eq!(dec_hdr.servicegroup_id, RpmiServiceGroup::Clock as u16);
        assert_eq!(dec_hdr.service_id, RpmiClockServiceId::SetRate as u8);
        assert_eq!(dec_hdr.datalen, 16);
        assert_eq!(dec_hdr.token, 0x1234);
        assert_eq!(RpmiClockSetRateReq::decode(dec_payload).unwrap(), req);

        // Truncated and oversized rejections.
        assert!(decode_frame(&buf[..4], 32).is_err());
        assert!(decode_frame(&buf[..written], 8).is_err());
        assert!(encode_frame(hdr, &payload, 8, &mut buf).is_err());

        let resp = RpmiClockGetRateResp {
            status: 0,
            rate_hz: 1_800_000_000,
        };
        assert_eq!(
            RpmiClockGetRateResp::decode(&resp.to_bytes()).unwrap(),
            resp
        );

        let notif = RpmiNotificationHeader {
            event_datalen: 4,
            event_id: 2,
            reserved: 0,
        };
        assert_eq!(
            RpmiNotificationHeader::decode(&notif.to_bytes()).unwrap(),
            notif
        );
    }
}
