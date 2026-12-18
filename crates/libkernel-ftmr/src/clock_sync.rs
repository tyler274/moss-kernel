//! Fault-tolerant clock synchronisation (`RT-M8.3`, SAE AS6802 compression).
//!
//! [`fault_tolerant_midpoint`] is the Welch-Lynch Fault-Tolerant Midpoint: of
//! `n` clock readings with at most `f` Byzantine, it discards the `f` highest
//! and `f` lowest and returns the midpoint of what remains. With `n >= 3f + 1`
//! the result lies within the range of the correct clocks, and two correct
//! nodes that see the same correct readings land at most half the correct
//! spread apart, so precision roughly halves each round.
//!
//! [`detect_clique`] compares the local clock against the set synchronised to
//! that midpoint, so a node can tell when it, or the whole cluster, has split
//! into cliques that the compression function alone cannot merge.

use crate::FtmrError;

/// Largest cluster [`fault_tolerant_midpoint`] and [`detect_clique`] accept.
pub const MAX_CLOCKS: usize = 16;

/// Returns `true` when `n` readings can mask `f` Byzantine clocks (`n >= 3f + 1`).
#[inline]
pub const fn tolerates(n: usize, f: usize) -> bool {
    // `f` is bounded first so `3 * f` cannot overflow.
    n <= MAX_CLOCKS && f < MAX_CLOCKS && 3 * f < n
}

/// Floor of `(a + b) / 2` without overflow.
#[inline]
const fn midpoint(a: i64, b: i64) -> i64 {
    (a >> 1) + (b >> 1) + (a & b & 1)
}

/// Copies `readings` into a fixed buffer and sorts it ascending.
fn sorted(readings: &[i64]) -> [i64; MAX_CLOCKS] {
    let mut buf = [0i64; MAX_CLOCKS];
    let n = readings.len();
    buf[..n].copy_from_slice(readings);
    // Bubble sort: `n <= MAX_CLOCKS`, and data-independent indices keep Kani
    // tractable.
    for i in 1..n {
        for j in 0..n - i {
            if buf[j] > buf[j + 1] {
                buf.swap(j, j + 1);
            }
        }
    }
    buf
}

/// Fault-Tolerant Midpoint of `readings`, masking up to `f` Byzantine values.
///
/// Discards the `f` lowest and `f` highest readings and returns the floor of
/// the midpoint of the remaining extremes. Returns
/// [`FtmrError::InvalidConfig`] unless `n >= 3f + 1` and `n <= MAX_CLOCKS`.
pub fn fault_tolerant_midpoint(readings: &[i64], f: usize) -> Result<i64, FtmrError> {
    let n = readings.len();
    if !tolerates(n, f) {
        return Err(FtmrError::InvalidConfig);
    }
    let buf = sorted(readings);
    Ok(midpoint(buf[f], buf[n - 1 - f]))
}

/// How the local clock relates to the set synchronised to the midpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliqueVerdict {
    /// At least `n - f` clocks, including the local one, agree within precision.
    Synchronized,
    /// At least `n - f` clocks agree, but the local clock is not among them:
    /// the local node is in a minority clique and must resynchronise.
    LocalOutOfSync,
    /// Fewer than `n - f` clocks agree: the cluster has split into cliques and
    /// must restart integration instead of trusting the midpoint.
    NoQuorum,
}

/// Result of [`detect_clique`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CliqueReport {
    /// Fault-Tolerant Midpoint of the readings.
    pub midpoint: i64,
    /// Bit `i` is set when reading `i` lies within precision of the midpoint.
    pub synchronized: u16,
    /// Classification of the local clock against the synchronised set.
    pub verdict: CliqueVerdict,
}

impl CliqueReport {
    /// Number of clocks in the synchronised set.
    #[inline]
    pub const fn synchronized_count(&self) -> usize {
        self.synchronized.count_ones() as usize
    }
}

/// Classifies the local clock (`readings[local]`) against the clocks within
/// `precision` of the Fault-Tolerant Midpoint.
///
/// Returns [`FtmrError::InvalidConfig`] when `n < 3f + 1`, `n > MAX_CLOCKS`
/// or `local` is out of range.
pub fn detect_clique(
    readings: &[i64],
    local: usize,
    f: usize,
    precision: u64,
) -> Result<CliqueReport, FtmrError> {
    if local >= readings.len() {
        return Err(FtmrError::InvalidConfig);
    }
    let mid = fault_tolerant_midpoint(readings, f)?;
    let mut synchronized = 0u16;
    for (i, &r) in readings.iter().enumerate() {
        if r.abs_diff(mid) <= precision {
            synchronized |= 1 << i;
        }
    }
    let quorum = readings.len() - f;
    let verdict = if (synchronized.count_ones() as usize) < quorum {
        CliqueVerdict::NoQuorum
    } else if synchronized & (1 << local) == 0 {
        CliqueVerdict::LocalOutOfSync
    } else {
        CliqueVerdict::Synchronized
    };
    Ok(CliqueReport {
        midpoint: mid,
        synchronized,
        verdict,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_too_few_clocks() {
        assert_eq!(
            fault_tolerant_midpoint(&[1, 2, 3], 1),
            Err(FtmrError::InvalidConfig)
        );
        assert_eq!(
            fault_tolerant_midpoint(&[], 0),
            Err(FtmrError::InvalidConfig)
        );
        assert_eq!(
            fault_tolerant_midpoint(&[0; MAX_CLOCKS + 1], 0),
            Err(FtmrError::InvalidConfig)
        );
    }

    #[test]
    fn discards_extremes() {
        assert_eq!(
            fault_tolerant_midpoint(&[i64::MIN, 10, 20, i64::MAX], 1),
            Ok(15)
        );
        assert_eq!(
            fault_tolerant_midpoint(&[5, -100, 7, 1000, 6, 6, 9], 2),
            Ok(6)
        );
        assert_eq!(
            fault_tolerant_midpoint(&[i64::MAX, i64::MAX], 0),
            Ok(i64::MAX)
        );
        assert_eq!(fault_tolerant_midpoint(&[i64::MIN, i64::MAX], 0), Ok(-1));
    }

    #[test]
    fn clique_verdicts() {
        let r = detect_clique(&[100, 101, 99, 5000], 0, 1, 5).unwrap();
        assert_eq!(r.verdict, CliqueVerdict::Synchronized);
        assert_eq!(r.synchronized, 0b0111);
        let r = detect_clique(&[100, 101, 99, 5000], 3, 1, 5).unwrap();
        assert_eq!(r.verdict, CliqueVerdict::LocalOutOfSync);
        let r = detect_clique(&[0, 0, 1000, 1000], 0, 1, 5).unwrap();
        assert_eq!(r.verdict, CliqueVerdict::NoQuorum);
        assert_eq!(
            detect_clique(&[0; 4], 4, 1, 0),
            Err(FtmrError::InvalidConfig)
        );
    }
}
