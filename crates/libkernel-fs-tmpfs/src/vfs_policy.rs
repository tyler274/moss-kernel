//! Executable specifications for policy owned by the kernel, not tmpfs.
//! Keep these test-only: Inode lacks task credentials and mount context.
//! The tmpfs tests supply real lookup/readlink and attribute operations.

// resolve_path_internal charges only symlinks it actually follows.
pub(crate) fn charge_link(used: u32, last: bool, follow_last: bool) -> Option<u32> {
    if last && !follow_last {
        Some(used)
    } else if used >= 40 {
        None
    } else {
        Some(used + 1)
    }
}

// clear_suid_sgid_if_needed and strip_suid_sgid_bits in fs/syscalls/chmod.rs.
pub(crate) fn after_write(mode: u16, regular: bool, cap_fsetid: bool) -> u16 {
    if !regular || cap_fsetid {
        return mode;
    }
    let clear = if mode & 0o010 != 0 { 0o6000 } else { 0o4000 };
    mode & !clear
}

// The noexec gate alone, applied after other permission checks. A rejected
// mprotect must not change the existing mapping.
pub(crate) fn protect(mount: u64, current: &mut u64, requested: u64) -> bool {
    const MS_NOEXEC: u64 = 8;
    const PROT_EXEC: u64 = 4;
    if mount & MS_NOEXEC != 0 && requested & PROT_EXEC != 0 {
        return false;
    }
    *current = requested;
    true
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn symlink_budget() {
        let used: u32 = kani::any();
        let last = kani::any();
        let follow_last = kani::any();
        let next = charge_link(used, last, follow_last);
        if last && !follow_last {
            assert_eq!(next, Some(used));
        } else {
            assert_eq!(next.is_none(), used >= 40);
            if let Some(n) = next {
                assert!(n <= 40 && n == used + 1);
            }
        }
    }

    #[kani::proof]
    fn should_remove_suid() {
        let mode = kani::any();
        let regular = kani::any();
        let cap = kani::any();
        let out = after_write(mode, regular, cap);
        let strip = regular && !cap;
        assert_eq!(out & 0o4000 != 0, mode & 0o4000 != 0 && !strip);
        assert_eq!(
            out & 0o2000 != 0,
            mode & 0o2000 != 0 && !(strip && mode & 0o010 != 0)
        );
        assert_eq!(out & !0o6000, mode & !0o6000);
        assert_eq!(after_write(out, regular, cap), out);
    }

    #[kani::proof]
    fn noexec_rejects_upgrades() {
        let mount = kani::any();
        let requested = kani::any();
        let old = kani::any();
        let mut current = old;
        let allowed = protect(mount, &mut current, requested);
        assert_eq!(allowed, mount & 8 == 0 || requested & 4 == 0);
        assert_eq!(current, if allowed { requested } else { old });
        if mount & 8 != 0 && old & 4 == 0 {
            assert_eq!(current & 4, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FilePermissions as P;
    use proptest::prelude::*;

    #[test]
    fn noexec_mmap_and_mprotect() {
        let mut prot = 0;
        assert!(!protect(8, &mut prot, 5));
        assert_eq!(prot, 0);
        assert!(protect(8, &mut prot, 3));
        assert!(!protect(8, &mut prot, 7));
        assert_eq!(prot, 3);
        assert!(protect(0, &mut prot, 5));
        assert_eq!(prot, 5);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            // File-backed seed replay requires getcwd, unavailable in isolated Miri.
            #[cfg(miri)]
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn follow_count(links in 1u32..100, follow_last: bool) {
            let result = (1..=links).try_fold(0, |used, i| charge_link(used, i == links, follow_last));
            let follows = links - u32::from(!follow_last);
            prop_assert_eq!(result, (follows <= 40).then_some(follows));
        }

        #[test]
        fn mode_matches_vfs_flags(mode: u16, regular: bool, cap: bool) {
            let mut expected = P::from_bits_retain(mode);
            if regular && !cap {
                expected.remove(P::S_ISUID);
                if expected.contains(P::S_ISGID | P::S_IXGRP) {
                    expected.remove(P::S_ISGID);
                }
            }
            prop_assert_eq!(after_write(mode, regular, cap), expected.bits());
        }

        #[test]
        fn noexec_across_protection_changes(mount: u64, requests in prop::collection::vec(any::<u64>(), 1..32)) {
            let mut prot = 0;
            for requested in requests {
                let before = prot;
                let allowed = protect(mount, &mut prot, requested);
                prop_assert_eq!(allowed, mount & 8 == 0 || requested & 4 == 0);
                prop_assert_eq!(prot, if allowed { requested } else { before });
                prop_assert!(mount & 8 == 0 || prot & 4 == 0);
            }
        }
    }
}
