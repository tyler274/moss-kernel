//! Pure-safe `PR_SET_SYSCALL_USER_DISPATCH` (`prctl(59)`) policy state for `riscv64` (`DAB-166`).
//!
//! Mirrors Linux `include/uapi/linux/prctl.h` and `kernel/entry/syscall_user_dispatch.c`
//! with zero `unsafe`, overflow-free bypass-window arithmetic, and deterministic verdicts.

/// Linux `riscv64` syscall number for `prctl(2)`.
pub const SYS_PRCTL: u64 = 167;

/// `prctl(2)` option enabling/disabling Syscall User Dispatch (`PR_SET_SYSCALL_USER_DISPATCH`).
pub const PR_SET_SYSCALL_USER_DISPATCH: u64 = 59;

/// Disable Syscall User Dispatch (`arg2`).
pub const PR_SYS_DISPATCH_OFF: u64 = 0;

/// Enable Syscall User Dispatch (`arg2`).
pub const PR_SYS_DISPATCH_ON: u64 = 1;

/// Selector byte value allowing the current syscall to execute normally.
pub const SYSCALL_DISPATCH_FILTER_ALLOW: u8 = 0;

/// Selector byte value blocking the syscall and raising `SIGSYS` (`SYS_USER_DISPATCH`).
pub const SYSCALL_DISPATCH_FILTER_BLOCK: u8 = 1;

/// Linux `SIGSYS` signal number.
pub const SIGSYS: u32 = 31;

/// `siginfo.si_code` for Syscall User Dispatch (`SYS_USER_DISPATCH`).
pub const SYS_USER_DISPATCH: u32 = 2;

/// Validation errors returned by [`SudState::configure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SudError {
    /// `op` was neither `PR_SYS_DISPATCH_OFF` nor `PR_SYS_DISPATCH_ON`.
    InvalidOp,
    /// Arguments violated Linux contract (e.g. non-zero fields with `OFF`).
    InvalidArg,
    /// `offset + len` overflowed `u64`.
    RangeOverflow,
}

/// Decision produced by inspecting the userspace selector byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectorVerdict {
    /// `SYSCALL_DISPATCH_FILTER_ALLOW` (`0`): execute the syscall normally.
    Allow,
    /// `SYSCALL_DISPATCH_FILTER_BLOCK` (`1`): suppress syscall and raise `SIGSYS`.
    Block,
    /// Any other selector value (`>= 2`): invalid selector, force-kill with `SIGSYS`.
    Kill,
}

/// Per-task `PR_SET_SYSCALL_USER_DISPATCH` configuration state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SudState {
    active: bool,
    always_on_offset: u64,
    always_on_len: u64,
    selector_va: Option<u64>,
}

impl SudState {
    /// Construct a disabled [`SudState`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: false,
            always_on_offset: 0,
            always_on_len: 0,
            selector_va: None,
        }
    }

    /// Returns `true` when Syscall User Dispatch is currently enabled.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the optional userspace selector byte virtual address.
    #[must_use]
    pub const fn selector_va(&self) -> Option<u64> {
        self.selector_va
    }

    /// Configure or disable SUD using Linux `prctl(PR_SET_SYSCALL_USER_DISPATCH, op, offset, len, selector)`.
    pub const fn configure(
        &mut self,
        op: u64,
        offset: u64,
        len: u64,
        selector: u64,
    ) -> Result<(), SudError> {
        match op {
            PR_SYS_DISPATCH_OFF => {
                if offset != 0 || len != 0 || selector != 0 {
                    return Err(SudError::InvalidArg);
                }
                self.active = false;
                self.always_on_offset = 0;
                self.always_on_len = 0;
                self.selector_va = None;
                Ok(())
            }
            PR_SYS_DISPATCH_ON => {
                if offset.checked_add(len).is_none() {
                    return Err(SudError::RangeOverflow);
                }
                if len == 0 && offset != 0 {
                    return Err(SudError::InvalidArg);
                }
                self.active = true;
                self.always_on_offset = offset;
                self.always_on_len = len;
                self.selector_va = if selector == 0 { None } else { Some(selector) };
                Ok(())
            }
            _ => Err(SudError::InvalidOp),
        }
    }

    /// Returns `true` when `sepc` bypasses dispatch (SUD disabled or inside the always-allow region).
    #[must_use]
    pub const fn bypasses(&self, sepc: u64) -> bool {
        if !self.active {
            return true;
        }
        if self.always_on_len == 0 {
            return false;
        }
        match self.always_on_offset.checked_add(self.always_on_len) {
            Some(end) => sepc >= self.always_on_offset && sepc < end,
            None => false,
        }
    }

    /// Classify a raw userspace selector byte according to Linux semantics.
    #[must_use]
    pub const fn selector_verdict(val: u8) -> SelectorVerdict {
        match val {
            SYSCALL_DISPATCH_FILTER_ALLOW => SelectorVerdict::Allow,
            SYSCALL_DISPATCH_FILTER_BLOCK => SelectorVerdict::Block,
            _ => SelectorVerdict::Kill,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sud_configure_bypass_and_verdicts() {
        let mut sud = SudState::new();
        assert!(!sud.is_active());
        assert!(sud.bypasses(0x1234));

        assert_eq!(sud.configure(99, 0, 0, 0), Err(SudError::InvalidOp));
        assert_eq!(
            sud.configure(PR_SYS_DISPATCH_OFF, 1, 0, 0),
            Err(SudError::InvalidArg)
        );
        assert_eq!(
            sud.configure(PR_SYS_DISPATCH_ON, u64::MAX, 2, 0),
            Err(SudError::RangeOverflow)
        );
        assert_eq!(
            sud.configure(PR_SYS_DISPATCH_ON, 0x1000, 0, 0),
            Err(SudError::InvalidArg)
        );

        sud.configure(PR_SYS_DISPATCH_ON, 0x10000, 0x1000, 0x20000)
            .unwrap();
        assert!(sud.is_active());
        assert_eq!(sud.selector_va(), Some(0x20000));
        assert!(sud.bypasses(0x10000));
        assert!(sud.bypasses(0x10fff));
        assert!(!sud.bypasses(0x11000));
        assert!(!sud.bypasses(0x0ffff));

        assert_eq!(
            SudState::selector_verdict(SYSCALL_DISPATCH_FILTER_ALLOW),
            SelectorVerdict::Allow
        );
        assert_eq!(
            SudState::selector_verdict(SYSCALL_DISPATCH_FILTER_BLOCK),
            SelectorVerdict::Block
        );
        assert_eq!(SudState::selector_verdict(2), SelectorVerdict::Kill);
        assert_eq!(SudState::selector_verdict(0xff), SelectorVerdict::Kill);

        sud.configure(PR_SYS_DISPATCH_OFF, 0, 0, 0).unwrap();
        assert!(!sud.is_active());
        assert_eq!(sud.selector_va(), None);
        assert!(sud.bypasses(0x11000));
    }
}
