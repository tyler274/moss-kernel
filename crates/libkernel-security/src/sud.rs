//! Syscall User Dispatch (`PR_SET_SYSCALL_USER_DISPATCH`) policy.
//!
//! A thread names an address range and an optional one-byte userspace
//! selector. Syscalls issued from outside the range, while the selector reads
//! [`SYSCALL_DISPATCH_FILTER_BLOCK`], do not run and raise `SIGSYS` instead,
//! so Wine can emulate syscalls made directly by Windows code. This is a
//! compatibility mechanism, not a sandbox: the thread can always jump into
//! the range or flip the selector.

use crate::SecurityError;
use crate::uaccess::validate_user_slice;

/// `prctl` option number.
pub const PR_SET_SYSCALL_USER_DISPATCH: i32 = 59;
/// `ptrace` request to configure a stopped tracee's Syscall User Dispatch policy.
pub const PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG: i32 = 0x4210;
/// `ptrace` request to read a stopped tracee's Syscall User Dispatch policy.
pub const PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG: i32 = 0x4211;
/// Disarm dispatch; offset, length and selector must all be zero.
pub const PR_SYS_DISPATCH_OFF: u64 = 0;
/// Syscalls from inside `[offset, offset + len)` always run.
pub const PR_SYS_DISPATCH_EXCLUSIVE_ON: u64 = 1;
/// Only syscalls from inside `[offset, offset + len)` are dispatched.
pub const PR_SYS_DISPATCH_INCLUSIVE_ON: u64 = 2;
/// Selector value that lets syscalls run.
pub const SYSCALL_DISPATCH_FILTER_ALLOW: u8 = 0;
/// Selector value that dispatches syscalls to `SIGSYS`.
pub const SYSCALL_DISPATCH_FILTER_BLOCK: u8 = 1;
/// `si_code` of a dispatch `SIGSYS`.
pub const SYS_USER_DISPATCH: i32 = 2;

/// Linux `struct ptrace_sud_config` payload for
/// `PTRACE_GET/SET_SYSCALL_USER_DISPATCH_CONFIG`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PtraceSudConfig {
    /// One of [`PR_SYS_DISPATCH_OFF`], [`PR_SYS_DISPATCH_EXCLUSIVE_ON`], or
    /// [`PR_SYS_DISPATCH_INCLUSIVE_ON`].
    pub mode: u64,
    /// Tracee user virtual address of the selector byte, or `0` if unset.
    pub selector: u64,
    /// Start address of the exclusion/inclusion range.
    pub offset: u64,
    /// Length of the exclusion/inclusion range.
    pub len: u64,
}

/// An armed dispatch configuration.
///
/// The bypass range is stored the way Linux stores it: a syscall at `ip` runs
/// directly when `ip - offset < len` with wrapping arithmetic. An inclusive
/// range is inverted at configure time so one check serves both modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SudConfig {
    mode: u64,
    offset: u64,
    len: u64,
    selector: u64,
}

/// What to do with a syscall whose address is outside the bypass range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectorVerdict {
    /// Run the syscall.
    Run,
    /// Skip the syscall and raise `SIGSYS` with [`SYS_USER_DISPATCH`].
    Dispatch,
    /// The selector holds an undefined value; kill the process with `SIGSYS`.
    Kill,
}

impl SudConfig {
    /// Validates `prctl(PR_SET_SYSCALL_USER_DISPATCH, mode, offset, len,
    /// selector)` arguments. Returns `None` for a valid disarm.
    pub fn configure(
        mode: u64,
        offset: u64,
        len: u64,
        selector: u64,
    ) -> Result<Option<Self>, SecurityError> {
        let (offset, len) = match mode {
            PR_SYS_DISPATCH_OFF => {
                if offset != 0 || len != 0 || selector != 0 {
                    return Err(SecurityError::Einval);
                }
                return Ok(None);
            }
            PR_SYS_DISPATCH_EXCLUSIVE_ON => {
                if offset != 0 && offset.checked_add(len).is_none_or(|end| end <= offset) {
                    return Err(SecurityError::Einval);
                }
                (offset, len)
            }
            PR_SYS_DISPATCH_INCLUSIVE_ON => {
                let Some(end) = offset.checked_add(len).filter(|&end| end > offset) else {
                    return Err(SecurityError::Einval);
                };
                (end, len.wrapping_neg())
            }
            _ => return Err(SecurityError::Einval),
        };
        if selector != 0 {
            validate_user_slice(selector, 1)?;
        }
        Ok(Some(Self {
            mode,
            offset,
            len,
            selector,
        }))
    }

    /// Exports this armed configuration as Linux `struct ptrace_sud_config`,
    /// restoring the original un-inverted `(offset, len)` for inclusive mode.
    pub const fn to_ptrace_config(self) -> PtraceSudConfig {
        let (offset, len) = if self.mode == PR_SYS_DISPATCH_INCLUSIVE_ON {
            let orig_len = self.len.wrapping_neg();
            (self.offset.wrapping_sub(orig_len), orig_len)
        } else {
            (self.offset, self.len)
        };
        PtraceSudConfig {
            mode: self.mode,
            selector: self.selector,
            offset,
            len,
        }
    }

    /// Validates a `struct ptrace_sud_config` using the same rules as `prctl`.
    pub fn from_ptrace_config(cfg: PtraceSudConfig) -> Result<Option<Self>, SecurityError> {
        Self::configure(cfg.mode, cfg.offset, cfg.len, cfg.selector)
    }

    /// Serializes an optional configuration as `struct ptrace_sud_config`,
    /// returning all zeros (`PR_SYS_DISPATCH_OFF`) when disarmed.
    pub const fn ptrace_config_of(config: Option<Self>) -> PtraceSudConfig {
        match config {
            Some(c) => c.to_ptrace_config(),
            None => PtraceSudConfig {
                mode: PR_SYS_DISPATCH_OFF,
                selector: 0,
                offset: 0,
                len: 0,
            },
        }
    }

    /// Whether a syscall issued at `ip` runs without consulting the selector.
    pub const fn bypasses(self, ip: u64) -> bool {
        ip.wrapping_sub(self.offset) < self.len
    }

    /// Userspace address of the selector byte, if one was given. Without a
    /// selector every syscall outside the bypass range is dispatched.
    pub const fn selector(self) -> Option<u64> {
        if self.selector == 0 {
            None
        } else {
            Some(self.selector)
        }
    }
}

/// Maps a selector byte read from userspace to a verdict.
pub const fn selector_verdict(state: u8) -> SelectorVerdict {
    match state {
        SYSCALL_DISPATCH_FILTER_ALLOW => SelectorVerdict::Run,
        SYSCALL_DISPATCH_FILTER_BLOCK => SelectorVerdict::Dispatch,
        _ => SelectorVerdict::Kill,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEL: u64 = 0x1000;

    fn on(mode: u64, offset: u64, len: u64) -> SudConfig {
        SudConfig::configure(mode, offset, len, SEL)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn off_requires_zero_arguments() {
        assert_eq!(SudConfig::configure(PR_SYS_DISPATCH_OFF, 0, 0, 0), Ok(None));
        for (o, l, s) in [(1, 0, 0), (0, 1, 0), (0, 0, SEL)] {
            assert_eq!(
                SudConfig::configure(PR_SYS_DISPATCH_OFF, o, l, s),
                Err(SecurityError::Einval)
            );
        }
    }

    #[test]
    fn rejects_unknown_modes_and_wrapping_ranges() {
        assert_eq!(SudConfig::configure(3, 0, 0, 0), Err(SecurityError::Einval));
        assert_eq!(
            SudConfig::configure(PR_SYS_DISPATCH_EXCLUSIVE_ON, u64::MAX, 2, 0),
            Err(SecurityError::Einval)
        );
        assert_eq!(
            SudConfig::configure(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0x1000, 0, 0),
            Err(SecurityError::Einval)
        );
        assert_eq!(
            SudConfig::configure(PR_SYS_DISPATCH_INCLUSIVE_ON, 0x1000, 0, 0),
            Err(SecurityError::Einval)
        );
        assert_eq!(
            SudConfig::configure(PR_SYS_DISPATCH_INCLUSIVE_ON, u64::MAX, 1, 0),
            Err(SecurityError::Einval)
        );
    }

    #[test]
    fn rejects_kernel_selector_after_range_checks() {
        let kernel = 0xffff_8000_0000_0000;
        assert_eq!(
            SudConfig::configure(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, kernel),
            Err(SecurityError::Efault)
        );
        assert_eq!(
            SudConfig::configure(PR_SYS_DISPATCH_INCLUSIVE_ON, 0, 0, kernel),
            Err(SecurityError::Einval)
        );
    }

    #[test]
    fn exclusive_range_bypasses_inside_only() {
        let c = on(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0x4000, 0x100);
        assert!(c.bypasses(0x4000));
        assert!(c.bypasses(0x40ff));
        assert!(!c.bypasses(0x3fff));
        assert!(!c.bypasses(0x4100));
        assert_eq!(c.selector(), Some(SEL));

        // A zero offset and length bypasses nothing.
        let none = on(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0);
        assert!(!none.bypasses(0));
        assert!(!none.bypasses(u64::MAX));
    }

    #[test]
    fn inclusive_range_dispatches_inside_only() {
        let c = on(PR_SYS_DISPATCH_INCLUSIVE_ON, 0x4000, 0x100);
        assert!(!c.bypasses(0x4000));
        assert!(!c.bypasses(0x40ff));
        assert!(c.bypasses(0x3fff));
        assert!(c.bypasses(0x4100));
        assert!(c.bypasses(0));
    }

    #[test]
    fn missing_selector_is_none() {
        let c = SudConfig::configure(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, 0)
            .unwrap()
            .unwrap();
        assert_eq!(c.selector(), None);
    }

    #[test]
    fn selector_values() {
        assert_eq!(selector_verdict(0), SelectorVerdict::Run);
        assert_eq!(selector_verdict(1), SelectorVerdict::Dispatch);
        for v in 2..=u8::MAX {
            assert_eq!(selector_verdict(v), SelectorVerdict::Kill);
        }
    }

    #[test]
    fn ptrace_sud_config_layout() {
        assert_eq!(core::mem::size_of::<PtraceSudConfig>(), 32);
        assert_eq!(core::mem::offset_of!(PtraceSudConfig, mode), 0);
        assert_eq!(core::mem::offset_of!(PtraceSudConfig, selector), 8);
        assert_eq!(core::mem::offset_of!(PtraceSudConfig, offset), 16);
        assert_eq!(core::mem::offset_of!(PtraceSudConfig, len), 24);
    }

    #[test]
    fn ptrace_sud_config_round_trip() {
        assert_eq!(
            SudConfig::ptrace_config_of(None),
            PtraceSudConfig {
                mode: PR_SYS_DISPATCH_OFF,
                selector: 0,
                offset: 0,
                len: 0,
            }
        );
        assert_eq!(
            SudConfig::from_ptrace_config(PtraceSudConfig::default()),
            Ok(None)
        );

        for (mode, offset, len, selector) in [
            (PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, 0),
            (PR_SYS_DISPATCH_EXCLUSIVE_ON, 0x4000, 0x100, SEL),
            (PR_SYS_DISPATCH_EXCLUSIVE_ON, 0x4000, 0x100, 0),
            (PR_SYS_DISPATCH_INCLUSIVE_ON, 0x4000, 0x100, SEL),
        ] {
            let input = PtraceSudConfig {
                mode,
                selector,
                offset,
                len,
            };
            let cfg = SudConfig::from_ptrace_config(input).unwrap().unwrap();
            assert_eq!(SudConfig::ptrace_config_of(Some(cfg)), input);
            assert_eq!(cfg.to_ptrace_config(), input);
            if mode == PR_SYS_DISPATCH_INCLUSIVE_ON {
                assert!(!cfg.bypasses(0x4000));
                assert!(cfg.bypasses(0x3fff));
            }
        }
    }

    #[test]
    fn ptrace_sud_config_validates_like_prctl() {
        assert_eq!(
            SudConfig::from_ptrace_config(PtraceSudConfig {
                mode: 99,
                selector: 0,
                offset: 0,
                len: 0,
            }),
            Err(SecurityError::Einval)
        );
        assert_eq!(
            SudConfig::from_ptrace_config(PtraceSudConfig {
                mode: PR_SYS_DISPATCH_OFF,
                selector: SEL,
                offset: 0,
                len: 0,
            }),
            Err(SecurityError::Einval)
        );
        assert_eq!(
            SudConfig::from_ptrace_config(PtraceSudConfig {
                mode: PR_SYS_DISPATCH_EXCLUSIVE_ON,
                selector: 0xffff_8000_0000_0000,
                offset: 0,
                len: 0,
            }),
            Err(SecurityError::Efault)
        );
        assert_eq!(
            SudConfig::from_ptrace_config(PtraceSudConfig {
                mode: PR_SYS_DISPATCH_EXCLUSIVE_ON,
                selector: 0,
                offset: u64::MAX,
                len: 2,
            }),
            Err(SecurityError::Einval)
        );
    }
}
