//! Pure-safe `#![no_std]` RISC-V CPUFreq & asymmetric-topology primitives (`M6.10`, `DAB-532`):
//! - [`rpmi`]: Linux `v7.4` RPMI mailbox header, frame, notification, clock rate, and error codec
//!   (`include/linux/mailbox/riscv-rpmi-message.h`).
//! - [`dt_capacity`]: Device Tree `capacity-dmips-mhz` normalization to `SCHED_CAPACITY_SCALE`
//!   (`1024`) matching `drivers/base/arch_topology.c`.
//! - [`sstc_fie`]: RISC-V `Sstc` Frequency-Invariant Engine (FIE) utilization scaling.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dt_capacity;
pub mod rpmi;
pub mod sstc_fie;

#[cfg(kani)]
mod kani_proofs;

pub use dt_capacity::{
    CpuRawCapacity, SCHED_CAPACITY_SCALE, SCHED_CAPACITY_SHIFT, fallback_uniform,
    normalize_capacities,
};
pub use rpmi::{
    RPMI_HEADER_BYTES, RPMI_NOTIFICATION_HEADER_BYTES, RpmiClockGetRateResp, RpmiClockServiceId,
    RpmiClockSetRateReq, RpmiDevicePowerServiceId, RpmiError, RpmiHeader, RpmiMboxAttrId,
    RpmiNotificationHeader, RpmiServiceGroup, RpmiSystemMsiServiceId, decode_frame, encode_frame,
    rpmi_mkver, rpmi_ver_major, rpmi_ver_minor,
};
pub use sstc_fie::SstcFieState;

/// Unified error type for `libkernel-cpufreq-rv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RvCpufreqError {
    /// Provided buffer is shorter than required for the encoded structure or payload.
    BufferTooShort {
        /// Minimum required bytes.
        expected: usize,
        /// Actual bytes available.
        actual: usize,
    },
    /// Frame `datalen` exceeds the caller's configured maximum payload limit.
    PayloadTooLarge {
        /// Payload length declared in header.
        datalen: usize,
        /// Configured limit.
        max_len: usize,
    },
    /// Empty slice or invalid capacity/frequency parameter.
    InvalidParam,
    /// Arithmetic overflow when computing normalized capacity or frame bounds.
    Overflow,
}
