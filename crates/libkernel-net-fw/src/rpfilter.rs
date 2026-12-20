//! Reverse path filter (`rpfilter`) supporting `strict`, `loose`, and `disabled` modes.

use crate::packet::{IfName, IpAddr, IpPrefix};

/// Reverse-path filtering mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RpFilterMode {
    /// No reverse-path filtering.
    Disabled,
    /// Pass if any route matches the packet's source IP.
    Loose,
    /// Pass only if the best (longest-prefix, lowest-metric) route for the source
    /// IP leaves via the same interface the packet arrived on.
    #[default]
    Strict,
}

/// Outcome of a reverse-path filter check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpFilterResult {
    /// Packet passed reverse-path validation.
    Pass,
    /// Source IP has no matching route (fails both `loose` and `strict`).
    DropNoRoute,
    /// Best route egress interface differs from ingress interface (fails `strict`).
    DropAsymmetric,
}

/// A single routing table entry used for reverse-path lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteEntry {
    /// Destination prefix.
    pub prefix: IpPrefix,
    /// Egress interface for this route.
    pub out_if: IfName,
    /// Route metric (lower value wins ties at the same prefix length).
    pub metric: u32,
}

/// Fixed-capacity routing table for `no_std` reverse-path filtering.
#[derive(Debug, Clone)]
pub struct RouteTable<const CAP: usize> {
    entries: [Option<RouteEntry>; CAP],
    count: usize,
}

impl<const CAP: usize> Default for RouteTable<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> RouteTable<CAP> {
    /// Creates an empty routing table.
    pub const fn new() -> Self {
        Self {
            entries: [None; CAP],
            count: 0,
        }
    }

    /// Returns the number of installed routes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no routes are installed.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Inserts a route entry. Returns `false` if the table is full.
    pub fn add_route(&mut self, entry: RouteEntry) -> bool {
        if self.count >= CAP {
            return false;
        }
        self.entries[self.count] = Some(entry);
        self.count += 1;
        true
    }

    /// Finds the best matching route for `addr` (longest prefix, lowest metric).
    pub fn lookup(&self, addr: IpAddr) -> Option<RouteEntry> {
        let mut best: Option<RouteEntry> = None;
        let mut i = 0;
        while i < self.count {
            if let Some(entry) = self.entries[i]
                && entry.prefix.contains(addr)
            {
                best = match best {
                    None => Some(entry),
                    Some(cur) => {
                        if entry.prefix.prefix_len > cur.prefix.prefix_len
                            || (entry.prefix.prefix_len == cur.prefix.prefix_len
                                && entry.metric < cur.metric)
                        {
                            Some(entry)
                        } else {
                            Some(cur)
                        }
                    }
                };
            }
            i += 1;
        }
        best
    }
}

/// Evaluates reverse-path filtering for a packet with `src_ip` arriving on `in_if`.
pub fn check_rpfilter<const CAP: usize>(
    mode: RpFilterMode,
    routes: &RouteTable<CAP>,
    src_ip: IpAddr,
    in_if: IfName,
) -> RpFilterResult {
    match mode {
        RpFilterMode::Disabled => RpFilterResult::Pass,
        RpFilterMode::Loose => {
            if routes.lookup(src_ip).is_some() {
                RpFilterResult::Pass
            } else {
                RpFilterResult::DropNoRoute
            }
        }
        RpFilterMode::Strict => match routes.lookup(src_ip) {
            None => RpFilterResult::DropNoRoute,
            Some(best) => {
                if best.out_if == in_if {
                    RpFilterResult::Pass
                } else {
                    RpFilterResult::DropAsymmetric
                }
            }
        },
    }
}
