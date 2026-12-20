//! x86_64 TLS base validation shared by `clone(CLONE_SETTLS)` and register context setup.

/// Returns `true` if `tls` is a canonical 48-bit x86_64 virtual address that may
/// be loaded into `IA32_FS_BASE` via `WRFSBASE` or `WRMSR` without raising `#GP`.
#[inline]
pub const fn is_valid_tls_base(tls: usize) -> bool {
    libkernel::arch::x86_64::memory::is_canonical_va(tls)
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::is_valid_tls_base;

    #[test]
    fn canonical_and_non_canonical_tls_boundaries() {
        assert!(is_valid_tls_base(0));
        assert!(is_valid_tls_base(0x0000_7f00_0000_1234));
        assert!(is_valid_tls_base(0x0000_7fff_ffff_ffff));
        assert!(!is_valid_tls_base(0x0000_8000_0000_0000));
        assert!(!is_valid_tls_base(0x4141_4141_4141_4141));
        assert!(!is_valid_tls_base(0xffff_7fff_ffff_ffff));
        assert!(is_valid_tls_base(0xffff_8000_0000_0000));
        assert!(is_valid_tls_base(usize::MAX));
    }
}
