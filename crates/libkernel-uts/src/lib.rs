//! Pure-safe POSIX `uname(2)` field constants, bounded NUL-terminated copy
//! helpers, and version-string format validators.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::ffi::{CStr, c_char};

/// Length of each `struct old_utsname` string field on Linux.
pub const UTS_FIELD_LEN: usize = 65;

/// Default OS name (`utsname.sysname`).
pub const DEFAULT_SYSNAME: &CStr = c"Moss";

/// Default compatibility release reported to libc/systemd (`utsname.release`).
pub const DEFAULT_RELEASE: &CStr = c"6.12.0";

/// Copies `src` bytes into a `c_char` destination slice without unsafe casts.
///
/// Works identically where `c_char` is `i8` (`x86_64`) or `u8` (`aarch64`).
/// Bytes past `src.len()` are left untouched (callers pass a zeroed buffer).
pub fn copy_bytes_to_c_char_arr(dest: &mut [c_char], src: &[u8]) {
    let len = if dest.len() < src.len() {
        dest.len()
    } else {
        src.len()
    };
    for (dst, &byte) in dest[..len].iter_mut().zip(&src[..len]) {
        *dst = byte as c_char;
    }
}

/// Validates a `uname -v` UTC datetime string (`"Tue Feb 20 12:34:56 UTC 2024"`).
#[must_use]
pub fn is_valid_uts_datetime(datetime: &str) -> bool {
    let mut parts = datetime.splitn(6, ' ');
    let (Some(dow), Some(month), Some(day), Some(time), Some(tz), Some(year)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    tz == "UTC"
        && year.len() == 4
        && year.starts_with("20")
        && year.parse::<u16>().is_ok()
        && time.split(':').all(|s| s.len() == 2)
        && month.len() == 3
        && dow.len() == 3
        && day.parse::<u8>().is_ok()
}

/// Validates a `uname -v` version string (`"#1 Moss [SMP] <datetime>"`).
#[must_use]
pub fn is_valid_uts_version(version: &str, smp: bool) -> bool {
    let mut parts = if smp {
        version.splitn(4, ' ')
    } else {
        version.splitn(3, ' ')
    };
    let Some(build_num) = parts.next() else {
        return false;
    };
    if !build_num.starts_with('#') {
        return false;
    }
    if parts.next() != Some("Moss") {
        return false;
    }
    if smp && parts.next() != Some("SMP") {
        return false;
    }
    let Some(datetime) = parts.next() else {
        return false;
    };
    is_valid_uts_datetime(datetime)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_and_truncates_safely() {
        let mut buf = [0 as c_char; 5];
        copy_bytes_to_c_char_arr(&mut buf, b"Moss\0");
        assert_eq!(buf[0] as u8, b'M');
        assert_eq!(buf[3] as u8, b's');
        assert_eq!(buf[4], 0);

        let mut short = [0 as c_char; 3];
        copy_bytes_to_c_char_arr(&mut short, b"LongString");
        assert_eq!(short[0] as u8, b'L');
        assert_eq!(short[2] as u8, b'n');
    }

    #[test]
    fn validates_smp_and_up_versions() {
        assert!(is_valid_uts_version(
            "#1 Moss SMP Tue Feb 20 12:34:56 UTC 2026",
            true
        ));
        assert!(is_valid_uts_version(
            "#42 Moss Wed Dec 20 01:02:03 UTC 2026",
            false
        ));
        assert!(!is_valid_uts_version(
            "#1 Moss Tue Feb 20 12:34:56 UTC 2026",
            true
        ));
        assert!(!is_valid_uts_version(
            "1 Moss SMP Tue Feb 20 12:34:56 UTC 2026",
            true
        ));
    }

    #[test]
    fn rejects_invalid_datetime_fields() {
        assert!(!is_valid_uts_datetime("Tue Feb 20 12:34:56 PST 2026"));
        assert!(!is_valid_uts_datetime("Tue Feb 20 1:34:56 UTC 2026"));
        assert!(!is_valid_uts_datetime("Tue February 20 12:34:56 UTC 2026"));
        assert!(!is_valid_uts_datetime("incomplete"));
    }

    #[test]
    fn default_cstr_constants_fit() {
        assert!(DEFAULT_SYSNAME.to_bytes_with_nul().len() <= UTS_FIELD_LEN);
        assert!(DEFAULT_RELEASE.to_bytes_with_nul().len() <= UTS_FIELD_LEN);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_copy_bytes_to_c_char_arr_panic_free() {
        let mut dest = [0 as c_char; 8];
        let src: [u8; 10] = kani::any();
        copy_bytes_to_c_char_arr(&mut dest, &src);
        assert_eq!(dest[0] as u8, src[0]);
        assert_eq!(dest[7] as u8, src[7]);
    }
}
