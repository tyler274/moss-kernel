//! ext4plus owns extent decoding. Check the physical byte range it passes to
//! the adapter before BlockBuffer computes the exclusive end with `+`.

pub(crate) fn fits(start: u64, len: u64, limit: u64) -> bool {
    start <= limit && len <= limit - start
}

#[cfg(kani)]
#[kani::proof]
fn extent_is_contained_without_wrap() {
    let start: u64 = kani::any();
    let len: u64 = kani::any();
    let limit: u64 = kani::any();
    let delta: u64 = kani::any();
    let ok = fits(start, len, limit);
    assert_eq!(ok, u128::from(start) + u128::from(len) <= u128::from(limit));
    if ok && delta < len {
        assert!(start + delta < limit);
        assert!(fits(start + delta, len - delta, limit));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn extent_end_is_exclusive() {
        assert!(fits(4096, 4096, 8192));
        assert!(!fits(4096, 4097, 8192));
        assert!(fits(8192, 0, 8192));
        assert!(!fits(8193, 0, 8192));
        assert!(fits(u64::MAX - 1, 1, u64::MAX));
        assert!(!fits(u64::MAX - 1, 2, u64::MAX));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            // File-backed seed replay requires getcwd, unavailable in isolated Miri.
            #[cfg(miri)]
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn extent_matches_widened_end(start: u64, len: u64, limit: u64) {
            let end = u128::from(start) + u128::from(len);
            prop_assert_eq!(fits(start, len, limit), end <= u128::from(limit));
        }
    }
}
