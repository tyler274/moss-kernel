//! RISC-V `SBI v2.0` Extension IDs, `Sbiret` error mapper, and
//! `hart_mask` / `hart_mask_base` builder.

use crate::RiscvMmuError;

/// Standard `SBI v2.0` Extension IDs (`EID`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SbiExtensionId {
    /// Base Extension (`0x10`).
    Base = 0x10,
    /// Timer Extension (`0x54494D45`, `"TIME"`).
    Timer = 0x5449_4D45,
    /// IPI Extension (`0x735049`, `"sPI"`).
    Ipi = 0x73_5049,
    /// Remote Fence Extension (`0x52464E43`, `"RFNC"`).
    Rfence = 0x5246_4E43,
    /// Hart State Management Extension (`0x48534D`, `"HSM"`).
    Hsm = 0x48_534D,
    /// System Reset Extension (`0x53525354`, `"SRST"`).
    Srst = 0x5352_5354,
    /// Performance Monitoring Unit Extension (`0x504D55`, `"PMU"`).
    Pmu = 0x50_4D55,
    /// Debug Console Extension (`0x4442434E`, `"DBCN"`).
    DebugConsole = 0x4442_434E,
    /// Legacy `sbi_console_putchar` (`0x01`, SBI v0.1).
    LegacyConsolePutchar = 0x01,
}

/// Function IDs (`FID`) used with [`SbiExtensionId`].
pub mod fid {
    /// Base: `sbi_get_spec_version`.
    pub const BASE_GET_SPEC_VERSION: u32 = 0;
    /// Base: `sbi_get_impl_id`.
    pub const BASE_GET_IMPL_ID: u32 = 1;
    /// Base: `sbi_probe_extension`.
    pub const BASE_PROBE_EXTENSION: u32 = 3;
    /// HSM: `sbi_hart_start`.
    pub const HSM_HART_START: u32 = 0;
    /// HSM: `sbi_hart_stop`.
    pub const HSM_HART_STOP: u32 = 1;
    /// HSM: `sbi_hart_get_status`.
    pub const HSM_HART_GET_STATUS: u32 = 2;
    /// SRST: `sbi_system_reset`.
    pub const SRST_SYSTEM_RESET: u32 = 0;
    /// DBCN: `sbi_debug_console_write_byte`.
    pub const DBCN_WRITE_BYTE: u32 = 2;
}

/// `sbi_system_reset` `reset_type` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SrstType {
    /// Shut the system down.
    Shutdown = 0,
    /// Power-cycle the whole system.
    ColdReboot = 1,
    /// Reset the harts and some devices, keeping power applied.
    WarmReboot = 2,
}

/// `sbi_system_reset` `reset_reason` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SrstReason {
    /// Normal, requested reset.
    NoReason = 0,
    /// Reset because the supervisor hit an unrecoverable failure.
    SystemFailure = 1,
}

/// Decoded `sbi_get_spec_version` result (`[30:24]` major, `[23:0]` minor).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbiSpecVersion {
    /// Major version.
    pub major: u8,
    /// Minor version.
    pub minor: u32,
}

impl SbiSpecVersion {
    /// Decodes the raw `sbiret.value` from `sbi_get_spec_version`, rejecting
    /// values with the reserved bit 31 (or anything above it) set.
    pub const fn from_raw(raw: u64) -> Result<Self, RiscvMmuError> {
        if raw >> 31 != 0 {
            return Err(RiscvMmuError::InvalidSbiParam);
        }
        Ok(Self {
            major: ((raw >> 24) & 0x7F) as u8,
            minor: (raw & 0x00FF_FFFF) as u32,
        })
    }

    /// Returns `true` if this version is at least `major.minor`.
    pub const fn at_least(self, major: u8, minor: u32) -> bool {
        self.major > major || (self.major == major && self.minor >= minor)
    }
}

impl SbiExtensionId {
    /// Returns the raw `u32` SBI Extension ID.
    #[inline]
    pub const fn raw(self) -> u32 {
        self as u32
    }
}

/// Standard `SBI v2.0` error codes (`sbiret.error`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SbiError {
    /// Completed successfully (`0`).
    Success,
    /// General failure (`-1`).
    Failed,
    /// Not supported (`-2`).
    NotSupported,
    /// Invalid parameter (`-3`).
    InvalidParam,
    /// Denied or not allowed (`-4`).
    Denied,
    /// Invalid address (`-5`).
    InvalidAddress,
    /// Already available (`-6`).
    AlreadyAvailable,
    /// Already started (`-7`).
    AlreadyStarted,
    /// Already stopped (`-8`).
    AlreadyStopped,
    /// Shared memory not available (`-9`).
    NoShmem,
    /// Invalid state (`-10`).
    InvalidState,
    /// Bad range (`-11`).
    BadRange,
    /// Timeout (`-12`).
    Timeout,
    /// I/O error (`-13`).
    Io,
    /// Unrecognized negative error code.
    Unknown(i64),
}

impl SbiError {
    /// Maps a raw `i64` `sbiret.error` into [`SbiError`].
    #[inline]
    pub const fn from_raw(code: i64) -> Self {
        match code {
            0 => Self::Success,
            -1 => Self::Failed,
            -2 => Self::NotSupported,
            -3 => Self::InvalidParam,
            -4 => Self::Denied,
            -5 => Self::InvalidAddress,
            -6 => Self::AlreadyAvailable,
            -7 => Self::AlreadyStarted,
            -8 => Self::AlreadyStopped,
            -9 => Self::NoShmem,
            -10 => Self::InvalidState,
            -11 => Self::BadRange,
            -12 => Self::Timeout,
            -13 => Self::Io,
            other => Self::Unknown(other),
        }
    }
}

/// Raw `sbiret` register pair `(a0 = error, a1 = value)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sbiret {
    /// Error status (`0` on success, `< 0` on error).
    pub error: i64,
    /// Return value when `error == 0`.
    pub value: i64,
}

impl Sbiret {
    /// Converts `Sbiret` to `Result<u64, SbiError>`.
    #[inline]
    pub const fn into_result(self) -> Result<u64, SbiError> {
        if self.error == 0 {
            Ok(self.value as u64)
        } else {
            Err(SbiError::from_raw(self.error))
        }
    }
}

/// SBI `hart_mask` + `hart_mask_base` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HartMask {
    /// Bitmask of target harts relative to `hart_mask_base`.
    pub hart_mask: u64,
    /// Base hart ID (or `u64::MAX` to ignore `hart_mask` and target all available harts).
    pub hart_mask_base: u64,
}

impl HartMask {
    /// Targets all available harts (`hart_mask_base == u64::MAX`).
    #[inline]
    pub const fn all_harts() -> Self {
        Self {
            hart_mask: 0,
            hart_mask_base: u64::MAX,
        }
    }

    /// Builds a `HartMask` from `harts` if all IDs fit within a 64-hart window
    /// starting at `min(harts)` (and `min(harts) != u64::MAX`).
    pub fn from_harts(harts: &[u64]) -> Result<Self, RiscvMmuError> {
        if harts.is_empty() {
            return Err(RiscvMmuError::InvalidSbiParam);
        }
        let mut base = u64::MAX;
        for &h in harts {
            if h < base {
                base = h;
            }
        }
        if base == u64::MAX {
            return Err(RiscvMmuError::InvalidSbiParam);
        }
        let mut mask = 0u64;
        for &h in harts {
            let offset = h - base;
            if offset >= 64 {
                return Err(RiscvMmuError::InvalidSbiParam);
            }
            mask |= 1u64 << offset;
        }
        Ok(Self {
            hart_mask: mask,
            hart_mask_base: base,
        })
    }

    /// Returns `true` if `hart_id` is targeted by this `HartMask`.
    #[inline]
    pub const fn contains(&self, hart_id: u64) -> bool {
        if self.hart_mask_base == u64::MAX {
            return true;
        }
        if hart_id < self.hart_mask_base {
            return false;
        }
        let offset = hart_id - self.hart_mask_base;
        offset < 64 && (self.hart_mask & (1u64 << offset)) != 0
    }
}
