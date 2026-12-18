//! Byzantine agreement for one exchange round (`f = 1`).
//!
//! - [`om1_decide`] / [`om1_vector`]: Lamport-Shostak-Pease oral-messages `OM(1)`
//!   for `N = 4` nodes. Every node acts as source once, giving each loyal node the
//!   same interactive-consistency vector even if one node equivocates.
//! - [`Sm1View`]: signed-messages `SM(1)` for `N = 3`. Requires that the caller
//!   only feeds values whose source signature it has verified and that signatures
//!   are unforgeable; this crate does not implement a signature scheme.
//!
//! These are pure decision functions over already-exchanged messages. Message
//! transport, timeouts (a missing message is `None`) and authentication belong
//! to the caller.

/// Nodes in an `OM(1)` cluster (`N = 3f + 1` with `f = 1`).
pub const OM1_NODES: usize = 4;

/// Nodes in a signed `SM(1)` cluster (`N = f + 2` with `f = 1`).
pub const SM1_NODES: usize = 3;

/// Majority of three optional values, or `default` if no value appears twice.
#[inline]
pub fn majority3<T: Copy + PartialEq>(a: Option<T>, b: Option<T>, c: Option<T>, default: T) -> T {
    match (a, b, c) {
        (Some(x), Some(y), _) if x == y => x,
        (Some(x), _, Some(z)) if x == z => x,
        (_, Some(y), Some(z)) if y == z => y,
        _ => default,
    }
}

/// `OM(1)` decision of one lieutenant about one source in a four-node cluster.
///
/// `direct` is the value the source sent this lieutenant; `relayed` holds what the
/// other two lieutenants say the source sent them.
#[inline]
pub fn om1_decide<T: Copy + PartialEq>(
    direct: Option<T>,
    relayed: [Option<T>; 2],
    default: T,
) -> T {
    majority3(direct, relayed[0], relayed[1], default)
}

/// Interactive-consistency vector computed by node `me` of a four-node cluster.
///
/// - `own` is `me`'s private input, used as entry `me`.
/// - `direct[s]` is the value source `s` sent to `me`.
/// - `relayed[j][s]` is what node `j` told `me` that source `s` sent to `j`.
///
/// Entries `[me]`, `direct[me]` and `relayed[j][j]` are ignored. With at most one
/// faulty node, all loyal nodes compute the same vector, and entry `s` equals `s`'s
/// input whenever `s` is loyal.
pub fn om1_vector<T: Copy + PartialEq>(
    me: usize,
    own: T,
    direct: [Option<T>; OM1_NODES],
    relayed: [[Option<T>; OM1_NODES]; OM1_NODES],
    default: T,
) -> [T; OM1_NODES] {
    let mut out = [default; OM1_NODES];
    for (s, slot) in out.iter_mut().enumerate() {
        if s == me {
            *slot = own;
            continue;
        }
        let mut relays = [None; 2];
        let mut n = 0;
        for (j, row) in relayed.iter().enumerate() {
            if j != me && j != s && n < 2 {
                relays[n] = row[s];
                n += 1;
            }
        }
        *slot = om1_decide(direct[s], relays, default);
    }
    out
}

/// One lieutenant's view of a signed `SM(1)` broadcast in a three-node cluster.
///
/// Collects the distinct source-signed values seen directly or through the other
/// lieutenant. A loyal lieutenant relays every newly accepted value once. Two
/// distinct signed values prove the source equivocated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sm1View<T> {
    seen: [Option<T>; 2],
}

impl<T: Copy + PartialEq> Default for Sm1View<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy + PartialEq> Sm1View<T> {
    /// Creates an empty view.
    pub const fn new() -> Self {
        Self { seen: [None, None] }
    }

    /// Records a value whose source signature the caller verified.
    ///
    /// Returns `true` if the value is new and should be relayed to the other lieutenant.
    pub fn accept(&mut self, value: T) -> bool {
        match self.seen {
            [None, _] => {
                self.seen[0] = Some(value);
                true
            }
            [Some(a), None] if a != value => {
                self.seen[1] = Some(value);
                true
            }
            _ => false,
        }
    }

    /// Returns `true` if two distinct signed values were seen.
    pub fn equivocation_detected(&self) -> bool {
        self.seen[1].is_some()
    }

    /// Decision: the single signed value seen, or `default` if none or the source equivocated.
    pub fn decide(&self, default: T) -> T {
        match self.seen {
            [Some(v), None] => v,
            _ => default,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT: u8 = 0xff;

    /// Simulates `OM(1)` where `faulty` (if any) sends `lie(receiver)` instead of
    /// the truth, both as source and as relay.
    fn simulate(
        inputs: [u8; 4],
        faulty: Option<usize>,
        lie: impl Fn(usize, usize) -> u8,
    ) -> [[u8; 4]; 4] {
        let sent = |s: usize, r: usize| -> u8 {
            if Some(s) == faulty {
                lie(s, r)
            } else {
                inputs[s]
            }
        };
        core::array::from_fn(|me| {
            let direct = core::array::from_fn(|s| (s != me).then(|| sent(s, me)));
            let relayed = core::array::from_fn(|j| {
                core::array::from_fn(|s| {
                    (j != me && j != s).then(|| {
                        if Some(j) == faulty {
                            lie(s * 4 + me, j)
                        } else {
                            sent(s, j)
                        }
                    })
                })
            });
            om1_vector(me, inputs[me], direct, relayed, DEFAULT)
        })
    }

    #[test]
    fn om1_fault_free_vectors_match_inputs() {
        let inputs = [1, 2, 3, 4];
        let views = simulate(inputs, None, |_, _| 0);
        for v in views {
            assert_eq!(v, inputs);
        }
    }

    #[test]
    fn om1_equivocating_node_cannot_split_loyal_nodes() {
        let inputs = [10, 20, 30, 40];
        for faulty in 0..4 {
            let views = simulate(inputs, Some(faulty), |a, b| (a * 7 + b * 13) as u8);
            let loyal: Vec<usize> = (0..4).filter(|&n| n != faulty).collect();
            for &n in &loyal {
                assert_eq!(views[n], views[loyal[0]], "faulty={faulty}");
                for &s in &loyal {
                    assert_eq!(views[n][s], inputs[s]);
                }
            }
        }
    }

    #[test]
    fn om1_missing_messages_fall_back_to_majority_or_default() {
        assert_eq!(om1_decide(None, [Some(3u8), Some(3)], DEFAULT), 3);
        assert_eq!(om1_decide(Some(3u8), [None, None], DEFAULT), DEFAULT);
        assert_eq!(om1_decide(Some(1u8), [Some(2), Some(3)], DEFAULT), DEFAULT);
    }

    #[test]
    fn sm1_detects_signed_equivocation() {
        let mut l1 = Sm1View::new();
        let mut l2 = Sm1View::new();
        assert!(l1.accept(5u8));
        assert!(l2.accept(6u8));
        assert!(l1.accept(6));
        assert!(l2.accept(5));
        assert!(!l1.accept(5));
        assert!(l1.equivocation_detected());
        assert_eq!(l1.decide(DEFAULT), l2.decide(DEFAULT));
        assert_eq!(l1.decide(DEFAULT), DEFAULT);
    }

    #[test]
    fn sm1_loyal_source_wins_over_faulty_relay() {
        let mut l = Sm1View::new();
        assert!(l.accept(9u8));
        assert!(!l.accept(9));
        assert_eq!(l.decide(DEFAULT), 9);
    }
}
