//! Pure-safe `#![no_std]` x86_64 `PKRU` / MPK (Memory Protection Keys) and
//! `UFFD_USER_MODE_ONLY` policy helpers (`RT-M6.3`, `DAB-243`).

/// Total number of x86_64 user-space protection keys (`0..=15`).
pub const PKRU_KEY_COUNT: usize = 16;
/// Access-Disable (`AD`) bit within a 2-bit `PKRU` key slot.
pub const PKRU_AD_BIT: u32 = 1 << 0;
/// Write-Disable (`WD`) bit within a 2-bit `PKRU` key slot.
pub const PKRU_WD_BIT: u32 = 1 << 1;
/// Mask covering both `AD` and `WD` bits for one `PKRU` key slot.
pub const PKRU_KEY_MASK: u32 = PKRU_AD_BIT | PKRU_WD_BIT;

/// Linux `userfaultfd(2)` flag restricting fault delivery to user-mode accesses.
pub const UFFD_USER_MODE_ONLY: u32 = 1;
/// Linux `O_NONBLOCK` flag bit accepted by `userfaultfd(2)`.
pub const UFFD_O_NONBLOCK: u32 = 0o4000;
/// Linux `O_CLOEXEC` flag bit accepted by `userfaultfd(2)`.
pub const UFFD_O_CLOEXEC: u32 = 0o2_000_000;
/// Bitmask of all valid `userfaultfd(2)` open flags.
pub const UFFD_ALLOWED_FLAGS: u32 = UFFD_USER_MODE_ONLY | UFFD_O_NONBLOCK | UFFD_O_CLOEXEC;

/// Errors returned by `PKRU` / MPK policy operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PkeyError {
    /// Protection key index is outside `0..16`.
    InvalidKey,
    /// `AD=1` denied read/write access to the key's pages.
    AccessDenied,
    /// `WD=1` denied write access to the key's pages.
    WriteDenied,
    /// Non-zero protection key requested while `CR4.PKE` / PKU is disabled.
    FeatureUnavailable,
}

/// Decoded 2-bit `PKRU` permission pair for a single protection key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PkeyRights {
    /// When `true`, both reads and writes are denied (`AD=1`).
    pub access_disable: bool,
    /// When `true`, writes are denied (`WD=1`).
    pub write_disable: bool,
}

impl PkeyRights {
    /// Read and write permitted (`AD=0, WD=0`).
    pub const ALLOW_ALL: Self = Self {
        access_disable: false,
        write_disable: false,
    };
    /// Read permitted, write denied (`AD=0, WD=1`).
    pub const DISABLE_WRITE: Self = Self {
        access_disable: false,
        write_disable: true,
    };
    /// Both read and write denied (`AD=1, WD=0`).
    pub const DISABLE_ACCESS: Self = Self {
        access_disable: true,
        write_disable: false,
    };

    /// Decodes the low 2 bits of `bits` into [`PkeyRights`].
    #[inline]
    pub const fn from_bits(bits: u32) -> Self {
        Self {
            access_disable: (bits & PKRU_AD_BIT) != 0,
            write_disable: (bits & PKRU_WD_BIT) != 0,
        }
    }

    /// Encodes these rights into their 2-bit `PKRU` representation.
    #[inline]
    pub const fn to_bits(self) -> u32 {
        let ad = if self.access_disable { PKRU_AD_BIT } else { 0 };
        let wd = if self.write_disable { PKRU_WD_BIT } else { 0 };
        ad | wd
    }

    /// Returns `true` iff reads are permitted (`!AD`).
    #[inline]
    pub const fn allows_read(self) -> bool {
        !self.access_disable
    }

    /// Returns `true` iff writes are permitted (`!AD && !WD`).
    #[inline]
    pub const fn allows_write(self) -> bool {
        !self.access_disable && !self.write_disable
    }
}

/// Snapshot of the 32-bit x86_64 `PKRU` register covering keys `0..=15`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PkruState(u32);

impl PkruState {
    /// All 16 protection keys readable and writable (`0x0000_0000`).
    pub const ALLOW_ALL: Self = Self(0);
    /// Key 0 open; keys `1..=15` access- and write-disabled (`0xFFFF_FFFC`).
    pub const DENY_NONZERO_KEYS: Self = Self(0xFFFF_FFFC);

    /// Wraps a raw 32-bit `PKRU` register image.
    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw 32-bit `PKRU` register image.
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Reads the [`PkeyRights`] slot for `key` (`0..=15`).
    #[inline]
    pub const fn rights(self, key: u8) -> Result<PkeyRights, PkeyError> {
        if (key as usize) >= PKRU_KEY_COUNT {
            return Err(PkeyError::InvalidKey);
        }
        let shift = (key as u32) * 2;
        Ok(PkeyRights::from_bits((self.0 >> shift) & PKRU_KEY_MASK))
    }

    /// Returns a new [`PkruState`] with only `key`'s 2-bit slot replaced.
    #[inline]
    pub const fn set_rights(self, key: u8, rights: PkeyRights) -> Result<Self, PkeyError> {
        if (key as usize) >= PKRU_KEY_COUNT {
            return Err(PkeyError::InvalidKey);
        }
        let shift = (key as u32) * 2;
        let cleared = self.0 & !(PKRU_KEY_MASK << shift);
        Ok(Self(cleared | (rights.to_bits() << shift)))
    }

    /// Monotonically tightens `key` by OR-ing in `rights.access_disable` and
    /// `rights.write_disable` without ever clearing an existing restriction.
    #[inline]
    pub const fn restrict_key(self, key: u8, rights: PkeyRights) -> Result<Self, PkeyError> {
        if (key as usize) >= PKRU_KEY_COUNT {
            return Err(PkeyError::InvalidKey);
        }
        let shift = (key as u32) * 2;
        Ok(Self(self.0 | (rights.to_bits() << shift)))
    }

    /// Evaluates whether a read (`write = false`) or write (`write = true`)
    /// to a page tagged with `key` is permitted by this `PKRU` snapshot.
    #[inline]
    pub const fn check_access(self, key: u8, write: bool) -> Result<(), PkeyError> {
        let Ok(rights) = self.rights(key) else {
            return Err(PkeyError::InvalidKey);
        };
        if rights.access_disable {
            return Err(PkeyError::AccessDenied);
        }
        if write && rights.write_disable {
            return Err(PkeyError::WriteDenied);
        }
        Ok(())
    }

    /// Checks a protection-key access gated on hardware PKU availability.
    ///
    /// Key 0 always bypasses PKU enablement checks; keys `1..=15` fail closed
    /// with [`PkeyError::FeatureUnavailable`] when `pku_enabled` is `false`.
    #[inline]
    pub const fn check_feature_gated_access(
        self,
        pku_enabled: bool,
        key: u8,
        write: bool,
    ) -> Result<(), PkeyError> {
        if (key as usize) >= PKRU_KEY_COUNT {
            return Err(PkeyError::InvalidKey);
        }
        if key != 0 && !pku_enabled {
            return Err(PkeyError::FeatureUnavailable);
        }
        self.check_access(key, write)
    }
}

/// Fault origin privilege level evaluated against `UFFD_USER_MODE_ONLY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UffdFaultMode {
    /// Page fault raised by Ring-3 / EL0 user execution.
    User,
    /// Page fault raised during kernel-mode user-copy / uaccess.
    Kernel,
}

/// Errors returned by `UFFD_USER_MODE_ONLY` policy checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UffdError {
    /// Unknown flag bits supplied to `userfaultfd(2)`.
    InvalidFlags,
    /// Non-`UFFD_USER_MODE_ONLY` open requested without privilege or under strict mode.
    PrivilegeRequired,
    /// Kernel-mode page fault suppressed by `UFFD_USER_MODE_ONLY`.
    KernelFaultDenied,
}

/// Validated `userfaultfd(2)` open policy carrying `UFFD_USER_MODE_ONLY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UffdOpenPolicy {
    /// Fault notifications restricted to user-mode faults only.
    pub user_mode_only: bool,
    /// `O_CLOEXEC` requested on the descriptor.
    pub cloexec: bool,
    /// `O_NONBLOCK` requested on the descriptor.
    pub nonblock: bool,
}

impl UffdOpenPolicy {
    /// Validates `userfaultfd(2)` open flags and privilege requirements.
    ///
    /// Rejects unknown flag bits with [`UffdError::InvalidFlags`]. When
    /// `UFFD_USER_MODE_ONLY` is omitted, fails closed with
    /// [`UffdError::PrivilegeRequired`] if `require_user_mode_only` is set or
    /// the caller lacks `CAP_SYS_PTRACE`.
    #[inline]
    pub const fn validate_open(
        flags: u32,
        has_cap_sys_ptrace: bool,
        require_user_mode_only: bool,
    ) -> Result<Self, UffdError> {
        if (flags & !UFFD_ALLOWED_FLAGS) != 0 {
            return Err(UffdError::InvalidFlags);
        }
        let user_mode_only = (flags & UFFD_USER_MODE_ONLY) != 0;
        if !user_mode_only && (require_user_mode_only || !has_cap_sys_ptrace) {
            return Err(UffdError::PrivilegeRequired);
        }
        Ok(Self {
            user_mode_only,
            cloexec: (flags & UFFD_O_CLOEXEC) != 0,
            nonblock: (flags & UFFD_O_NONBLOCK) != 0,
        })
    }

    /// Checks whether a fault raised in `mode` may be forwarded to userfaultfd.
    #[inline]
    pub const fn check_fault(self, mode: UffdFaultMode) -> Result<(), UffdError> {
        if self.user_mode_only && matches!(mode, UffdFaultMode::Kernel) {
            return Err(UffdError::KernelFaultDenied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkru_slot_isolation_restrict_and_feature_gate() {
        let mut st = PkruState::ALLOW_ALL;
        st = st.set_rights(3, PkeyRights::DISABLE_WRITE).unwrap();
        assert_eq!(st.rights(3), Ok(PkeyRights::DISABLE_WRITE));
        assert_eq!(st.rights(0), Ok(PkeyRights::ALLOW_ALL));
        assert_eq!(st.check_access(3, false), Ok(()));
        assert_eq!(st.check_access(3, true), Err(PkeyError::WriteDenied));

        // Monotonic restriction adds AD without clearing WD.
        st = st.restrict_key(3, PkeyRights::DISABLE_ACCESS).unwrap();
        let r3 = st.rights(3).unwrap();
        assert!(!r3.allows_read() && !r3.allows_write());
        assert_eq!(st.check_access(3, false), Err(PkeyError::AccessDenied));
        assert_eq!(st.check_access(3, true), Err(PkeyError::AccessDenied));

        // Restricting with ALLOW_ALL never weakens existing AD/WD bits.
        let same = st.restrict_key(3, PkeyRights::ALLOW_ALL).unwrap();
        assert_eq!(same, st);

        // Key >= 16 fails closed.
        assert_eq!(st.rights(16), Err(PkeyError::InvalidKey));
        assert_eq!(
            st.set_rights(16, PkeyRights::ALLOW_ALL),
            Err(PkeyError::InvalidKey)
        );
        assert_eq!(st.check_access(16, false), Err(PkeyError::InvalidKey));

        // Feature gating denies non-zero keys when PKU is unavailable.
        assert_eq!(
            PkruState::ALLOW_ALL.check_feature_gated_access(false, 0, true),
            Ok(())
        );
        assert_eq!(
            PkruState::ALLOW_ALL.check_feature_gated_access(false, 1, false),
            Err(PkeyError::FeatureUnavailable)
        );
        assert_eq!(
            PkruState::DENY_NONZERO_KEYS.check_feature_gated_access(true, 1, false),
            Err(PkeyError::AccessDenied)
        );
    }

    #[test]
    fn uffd_user_mode_only_enforces_open_and_fault_rules() {
        assert_eq!(
            UffdOpenPolicy::validate_open(0x100, true, false),
            Err(UffdError::InvalidFlags)
        );
        assert_eq!(
            UffdOpenPolicy::validate_open(0, false, false),
            Err(UffdError::PrivilegeRequired)
        );
        assert_eq!(
            UffdOpenPolicy::validate_open(0, true, true),
            Err(UffdError::PrivilegeRequired)
        );

        let user_only =
            UffdOpenPolicy::validate_open(UFFD_USER_MODE_ONLY | UFFD_O_CLOEXEC, false, true)
                .unwrap();
        assert!(user_only.user_mode_only && user_only.cloexec && !user_only.nonblock);
        assert_eq!(user_only.check_fault(UffdFaultMode::User), Ok(()));
        assert_eq!(
            user_only.check_fault(UffdFaultMode::Kernel),
            Err(UffdError::KernelFaultDenied)
        );

        let priv_open = UffdOpenPolicy::validate_open(UFFD_O_NONBLOCK, true, false).unwrap();
        assert!(!priv_open.user_mode_only && priv_open.nonblock);
        assert_eq!(priv_open.check_fault(UffdFaultMode::Kernel), Ok(()));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_pkru_set_and_get_roundtrip_isolates_other_keys() {
        let raw: u32 = kani::any();
        let target: u8 = kani::any();
        let other: u8 = kani::any();
        let rights = PkeyRights {
            access_disable: kani::any(),
            write_disable: kani::any(),
        };

        let st = PkruState::from_raw(raw);
        let res = st.set_rights(target, rights);
        if (target as usize) >= PKRU_KEY_COUNT {
            assert_eq!(res, Err(PkeyError::InvalidKey));
            return;
        }
        let next = res.unwrap();
        assert_eq!(next.rights(target), Ok(rights));
        if (other as usize) < PKRU_KEY_COUNT && other != target {
            assert_eq!(next.rights(other), st.rights(other));
        }
    }

    #[kani::proof]
    fn kani_pkru_restrict_is_monotone_and_ad_blocks_write() {
        let raw: u32 = kani::any();
        let key: u8 = kani::any();
        let added = PkeyRights {
            access_disable: kani::any(),
            write_disable: kani::any(),
        };
        let write: bool = kani::any();
        let pku_enabled: bool = kani::any();

        let st = PkruState::from_raw(raw);
        if let Ok(next) = st.restrict_key(key, added) {
            let before = st.rights(key).unwrap();
            let after = next.rights(key).unwrap();
            assert!(!before.access_disable || after.access_disable);
            assert!(!before.write_disable || after.write_disable);
            assert!(!added.access_disable || after.access_disable);
            assert!(!added.write_disable || after.write_disable);
            if after.access_disable {
                assert_eq!(next.check_access(key, write), Err(PkeyError::AccessDenied));
            } else if write && after.write_disable {
                assert_eq!(next.check_access(key, true), Err(PkeyError::WriteDenied));
            } else {
                assert_eq!(next.check_access(key, write), Ok(()));
            }
            if key != 0 && !pku_enabled {
                assert_eq!(
                    next.check_feature_gated_access(false, key, write),
                    Err(PkeyError::FeatureUnavailable)
                );
            }
        } else {
            assert!((key as usize) >= PKRU_KEY_COUNT);
        }
    }

    #[kani::proof]
    fn kani_uffd_user_mode_only_blocks_kernel_faults_and_unprivileged_open() {
        let flags: u32 = kani::any();
        let has_cap: bool = kani::any();
        let require_um: bool = kani::any();

        match UffdOpenPolicy::validate_open(flags, has_cap, require_um) {
            Ok(policy) => {
                assert_eq!(flags & !UFFD_ALLOWED_FLAGS, 0);
                if require_um || !has_cap {
                    assert!(policy.user_mode_only);
                }
                if policy.user_mode_only {
                    assert_eq!(
                        policy.check_fault(UffdFaultMode::Kernel),
                        Err(UffdError::KernelFaultDenied)
                    );
                }
                assert_eq!(policy.check_fault(UffdFaultMode::User), Ok(()));
            }
            Err(UffdError::InvalidFlags) => assert_ne!(flags & !UFFD_ALLOWED_FLAGS, 0),
            Err(UffdError::PrivilegeRequired) => {
                assert_eq!(flags & !UFFD_ALLOWED_FLAGS, 0);
                assert_eq!(flags & UFFD_USER_MODE_ONLY, 0);
                assert!(require_um || !has_cap);
            }
            Err(UffdError::KernelFaultDenied) => unreachable!(),
        }
    }
}
