//! Pure-safe IPv4 / IPv6 `AllowedIPs` compressed radix (Patricia) trie with
//! longest-prefix match (LPM).
//!
//! Uses an arena-indexed `Vec` of nodes with iterative traversal (no `unsafe`,
//! no recursion, no `Rc`) so lookups terminate in at most `33` steps for IPv4
//! and `129` steps for IPv6.

use alloc::vec::Vec;

use crate::WgError;

/// Default maximum number of distinct prefixes allowed per address family.
pub const DEFAULT_MAX_ALLOWED_IPS: usize = 65_536;

/// Opaque peer identifier stored in [`AllowedIps`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub u32);

/// IP address (IPv4 or IPv6) in network byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpAddr {
    /// IPv4 address octets.
    V4([u8; 4]),
    /// IPv6 address octets.
    V6([u8; 16]),
}

impl IpAddr {
    /// Constructs an IPv4 address from four octets.
    pub const fn v4(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self::V4([a, b, c, d])
    }

    /// Constructs an IPv6 address from 16 octets in network byte order.
    pub const fn v6(octets: [u8; 16]) -> Self {
        Self::V6(octets)
    }

    /// Returns the maximum CIDR prefix length (`32` for IPv4, `128` for IPv6).
    pub const fn max_cidr(&self) -> u8 {
        match self {
            Self::V4(_) => 32,
            Self::V6(_) => 128,
        }
    }
}

/// Canonical CIDR prefix with host bits zeroed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpPrefix {
    addr: IpAddr,
    cidr: u8,
}

impl IpPrefix {
    /// Validates `cidr` and masks off host bits.
    pub const fn new(addr: IpAddr, cidr: u8) -> Result<Self, WgError> {
        match addr {
            IpAddr::V4(bytes) => {
                if cidr > 32 {
                    return Err(WgError::InvalidPrefix);
                }
                Ok(Self {
                    addr: IpAddr::V4(mask_prefix(&bytes, cidr)),
                    cidr,
                })
            }
            IpAddr::V6(bytes) => {
                if cidr > 128 {
                    return Err(WgError::InvalidPrefix);
                }
                Ok(Self {
                    addr: IpAddr::V6(mask_prefix(&bytes, cidr)),
                    cidr,
                })
            }
        }
    }

    /// Returns the masked network address.
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// Returns the CIDR prefix length.
    pub const fn cidr(&self) -> u8 {
        self.cidr
    }
}

/// Returns the length of the longest common bit prefix between `a` and `b`.
const fn common_prefix_len<const N: usize>(a: &[u8; N], b: &[u8; N]) -> u8 {
    if N == 4 {
        let av = u32::from_be_bytes([a[0], a[1], a[2], a[3]]);
        let bv = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        return (av ^ bv).leading_zeros() as u8;
    }
    let mut i = 0usize;
    let mut bits = 0u8;
    while i < N {
        let diff = a[i] ^ b[i];
        if diff == 0 {
            bits = bits.saturating_add(8);
            i += 1;
        } else {
            bits = bits.saturating_add(diff.leading_zeros() as u8);
            break;
        }
    }
    bits
}

/// Returns the bit value (`0` or `1`) at MSB-first index `bit_idx`.
const fn bit_at<const N: usize>(bytes: &[u8; N], bit_idx: u8) -> usize {
    let byte_idx = (bit_idx / 8) as usize;
    let shift = 7 - (bit_idx % 8);
    ((bytes[byte_idx] >> shift) & 1) as usize
}

/// Masks off all host bits after the leading `cidr` bits.
const fn mask_prefix<const N: usize>(bytes: &[u8; N], cidr: u8) -> [u8; N] {
    let mut out = *bytes;
    if N == 4 {
        let v = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let masked = if cidr == 0 {
            0
        } else if cidr >= 32 {
            v
        } else {
            v & (u32::MAX << (32 - cidr))
        };
        let b = masked.to_be_bytes();
        out[0] = b[0];
        out[1] = b[1];
        out[2] = b[2];
        out[3] = b[3];
        return out;
    }
    let full_bytes = (cidr / 8) as usize;
    let rem_bits = cidr % 8;
    if full_bytes < N {
        if rem_bits == 0 {
            out[full_bytes] = 0;
        } else {
            let mask = 0xffu8 << (8 - rem_bits);
            out[full_bytes] &= mask;
        }
        let mut i = full_bytes + 1;
        while i < N {
            out[i] = 0;
            i += 1;
        }
    }
    out
}

#[derive(Debug, Clone, Copy)]
struct TrieNode<const N: usize> {
    key: [u8; N],
    cidr: u8,
    children: [Option<usize>; 2],
    peer: Option<PeerId>,
}

/// Shared zero-allocation longest-prefix match walker over a contiguous node
/// slice.
fn trie_lookup<const N: usize>(
    nodes: &[TrieNode<N>],
    root: Option<usize>,
    addr: &[u8; N],
) -> Option<(PeerId, u8)> {
    let max_bits = (N * 8) as u8;
    let mut curr = root?;
    let mut best: Option<(PeerId, u8)> = None;
    loop {
        let node = nodes.get(curr)?;
        if common_prefix_len(&node.key, addr) < node.cidr {
            break;
        }
        if let Some(peer) = node.peer {
            best = Some((peer, node.cidr));
        }
        if node.cidr == max_bits {
            break;
        }
        let dir = bit_at(addr, node.cidr);
        match node.children[dir] {
            Some(next) => curr = next,
            None => break,
        }
    }
    best
}

/// Shared iterative Patricia-trie insert operating through a caller-supplied
/// node-allocation callback so both `Vec`-backed and fixed-array tries execute
/// the exact same insertion logic.
#[allow(clippy::too_many_arguments)]
fn trie_insert_with<const N: usize>(
    nodes: &mut [TrieNode<N>],
    mut get_mut: impl FnMut(&mut [TrieNode<N>], usize) -> Option<&mut TrieNode<N>>,
    root: &mut Option<usize>,
    len: &mut usize,
    max_entries: usize,
    raw_key: [u8; N],
    cidr: u8,
    peer: PeerId,
    mut alloc_node: impl FnMut(&mut [TrieNode<N>], TrieNode<N>) -> Result<usize, WgError>,
) -> Result<(), WgError> {
    let max_bits = (N * 8) as u8;
    if cidr > max_bits {
        return Err(WgError::InvalidPrefix);
    }
    let key = mask_prefix(&raw_key, cidr);
    let Some(mut curr) = *root else {
        if max_entries == 0 {
            return Err(WgError::QuotaExceeded);
        }
        let idx = alloc_node(
            nodes,
            TrieNode {
                key,
                cidr,
                children: [None, None],
                peer: Some(peer),
            },
        )?;
        *root = Some(idx);
        *len = 1;
        return Ok(());
    };

    let mut parent: Option<(usize, usize)> = None;
    loop {
        let (node_key, node_cidr, node_children, node_peer) = {
            let n = get_mut(nodes, curr).ok_or(WgError::InvalidPrefix)?;
            (n.key, n.cidr, n.children, n.peer)
        };
        let common = common_prefix_len(&node_key, &key).min(node_cidr).min(cidr);

        if common == node_cidr && common == cidr {
            if node_peer.is_none() {
                if *len >= max_entries {
                    return Err(WgError::QuotaExceeded);
                }
                *len += 1;
            }
            if let Some(n) = get_mut(nodes, curr) {
                n.peer = Some(peer);
            }
            return Ok(());
        }

        if common == node_cidr && cidr > node_cidr {
            let dir = bit_at(&key, node_cidr);
            if let Some(next) = node_children[dir] {
                parent = Some((curr, dir));
                curr = next;
                continue;
            }
            if *len >= max_entries {
                return Err(WgError::QuotaExceeded);
            }
            let new_idx = alloc_node(
                nodes,
                TrieNode {
                    key,
                    cidr,
                    children: [None, None],
                    peer: Some(peer),
                },
            )?;
            if let Some(n) = get_mut(nodes, curr) {
                n.children[dir] = Some(new_idx);
            }
            *len += 1;
            return Ok(());
        }

        if common == cidr && node_cidr > cidr {
            if *len >= max_entries {
                return Err(WgError::QuotaExceeded);
            }
            let old_dir = bit_at(&node_key, cidr);
            let mut children = [None, None];
            children[old_dir] = Some(curr);
            let new_idx = alloc_node(
                nodes,
                TrieNode {
                    key,
                    cidr,
                    children,
                    peer: Some(peer),
                },
            )?;
            match parent {
                Some((p_idx, p_dir)) => {
                    if let Some(p) = get_mut(nodes, p_idx) {
                        p.children[p_dir] = Some(new_idx);
                    }
                }
                None => *root = Some(new_idx),
            }
            *len += 1;
            return Ok(());
        }

        if *len >= max_entries {
            return Err(WgError::QuotaExceeded);
        }
        let old_dir = bit_at(&node_key, common);
        let new_dir = bit_at(&key, common);
        let new_leaf_idx = alloc_node(
            nodes,
            TrieNode {
                key,
                cidr,
                children: [None, None],
                peer: Some(peer),
            },
        )?;
        let mut split_children = [None, None];
        split_children[old_dir] = Some(curr);
        split_children[new_dir] = Some(new_leaf_idx);
        let split_idx = alloc_node(
            nodes,
            TrieNode {
                key: mask_prefix(&key, common),
                cidr: common,
                children: split_children,
                peer: None,
            },
        )?;
        match parent {
            Some((p_idx, p_dir)) => {
                if let Some(p) = get_mut(nodes, p_idx) {
                    p.children[p_dir] = Some(split_idx);
                }
            }
            None => *root = Some(split_idx),
        }
        *len += 1;
        return Ok(());
    }
}

/// Zero-heap fixed-capacity IPv4 `AllowedIPs` radix trie sharing the exact
/// insertion and lookup logic of [`AllowedIps`].
#[derive(Debug, Clone, Copy)]
pub struct StackAllowedIpsV4<const CAP: usize> {
    nodes: [TrieNode<4>; CAP],
    used: usize,
    root: Option<usize>,
    len: usize,
}

impl<const CAP: usize> Default for StackAllowedIpsV4<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> StackAllowedIpsV4<CAP> {
    /// Creates an empty stack-allocated IPv4 `AllowedIPs` trie.
    pub const fn new() -> Self {
        Self {
            nodes: [TrieNode {
                key: [0; 4],
                cidr: 0,
                children: [None, None],
                peer: None,
            }; CAP],
            used: 0,
            root: None,
            len: 0,
        }
    }

    /// Inserts an IPv4 prefix into the fixed-capacity trie.
    pub fn insert_v4(&mut self, addr: [u8; 4], cidr: u8, peer: PeerId) -> Result<(), WgError> {
        let used = &mut self.used;
        trie_insert_with(
            &mut self.nodes,
            |s, i| s.get_mut(i),
            &mut self.root,
            &mut self.len,
            CAP,
            addr,
            cidr,
            peer,
            |s, node| {
                let idx = *used;
                let slot = s.get_mut(idx).ok_or(WgError::QuotaExceeded)?;
                *slot = node;
                *used += 1;
                Ok(idx)
            },
        )
    }

    /// Performs longest-prefix match, returning `(PeerId, matched_cidr)`.
    pub fn lookup_v4_with_prefix_len(&self, addr: [u8; 4]) -> Option<(PeerId, u8)> {
        trie_lookup(&self.nodes[..self.used], self.root, &addr)
    }

    /// Returns the number of active prefix entries.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no prefixes are stored.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Arena-indexed compressed radix trie for fixed-width network addresses.
#[derive(Debug, Clone)]
struct RadixTrie<const N: usize> {
    nodes: Vec<TrieNode<N>>,
    root: Option<usize>,
    len: usize,
    max_entries: usize,
}

impl<const N: usize> RadixTrie<N> {
    const fn new(max_entries: usize) -> Self {
        Self {
            nodes: Vec::new(),
            root: None,
            len: 0,
            max_entries,
        }
    }

    fn insert(&mut self, raw_key: [u8; N], cidr: u8, peer: PeerId) -> Result<(), WgError> {
        let max_bits = (N * 8) as u8;
        if cidr > max_bits {
            return Err(WgError::InvalidPrefix);
        }
        let key = mask_prefix(&raw_key, cidr);
        let Some(mut curr) = self.root else {
            if self.max_entries == 0 {
                return Err(WgError::QuotaExceeded);
            }
            self.nodes.push(TrieNode {
                key,
                cidr,
                children: [None, None],
                peer: Some(peer),
            });
            self.root = Some(0);
            self.len = 1;
            return Ok(());
        };

        let mut parent: Option<(usize, usize)> = None;
        loop {
            let node_key = self.nodes[curr].key;
            let node_cidr = self.nodes[curr].cidr;
            let common = common_prefix_len(&node_key, &key).min(node_cidr).min(cidr);

            if common == node_cidr && common == cidr {
                // Exact prefix match: update owner in place.
                if self.nodes[curr].peer.is_none() {
                    if self.len >= self.max_entries {
                        return Err(WgError::QuotaExceeded);
                    }
                    self.len += 1;
                }
                self.nodes[curr].peer = Some(peer);
                return Ok(());
            }

            if common == node_cidr && cidr > node_cidr {
                // Descend strictly deeper along the bit at `node_cidr`.
                let dir = bit_at(&key, node_cidr);
                if let Some(next) = self.nodes[curr].children[dir] {
                    parent = Some((curr, dir));
                    curr = next;
                    continue;
                }
                if self.len >= self.max_entries {
                    return Err(WgError::QuotaExceeded);
                }
                let new_idx = self.nodes.len();
                self.nodes.push(TrieNode {
                    key,
                    cidr,
                    children: [None, None],
                    peer: Some(peer),
                });
                self.nodes[curr].children[dir] = Some(new_idx);
                self.len += 1;
                return Ok(());
            }

            if common == cidr && node_cidr > cidr {
                // New shorter prefix becomes parent of the existing node.
                if self.len >= self.max_entries {
                    return Err(WgError::QuotaExceeded);
                }
                let old_dir = bit_at(&node_key, cidr);
                let mut children = [None, None];
                children[old_dir] = Some(curr);
                let new_idx = self.nodes.len();
                self.nodes.push(TrieNode {
                    key,
                    cidr,
                    children,
                    peer: Some(peer),
                });
                match parent {
                    Some((p_idx, p_dir)) => self.nodes[p_idx].children[p_dir] = Some(new_idx),
                    None => self.root = Some(new_idx),
                }
                self.len += 1;
                return Ok(());
            }

            // Branch divergence: insert an internal split node at `common`.
            if self.len >= self.max_entries {
                return Err(WgError::QuotaExceeded);
            }
            let old_dir = bit_at(&node_key, common);
            let new_dir = bit_at(&key, common);
            let new_leaf_idx = self.nodes.len();
            self.nodes.push(TrieNode {
                key,
                cidr,
                children: [None, None],
                peer: Some(peer),
            });
            let mut split_children = [None, None];
            split_children[old_dir] = Some(curr);
            split_children[new_dir] = Some(new_leaf_idx);
            let split_idx = self.nodes.len();
            self.nodes.push(TrieNode {
                key: mask_prefix(&key, common),
                cidr: common,
                children: split_children,
                peer: None,
            });
            match parent {
                Some((p_idx, p_dir)) => self.nodes[p_idx].children[p_dir] = Some(split_idx),
                None => self.root = Some(split_idx),
            }
            self.len += 1;
            return Ok(());
        }
    }

    fn lookup(&self, addr: &[u8; N]) -> Option<(PeerId, u8)> {
        trie_lookup(&self.nodes, self.root, addr)
    }

    fn remove(&mut self, raw_key: [u8; N], cidr: u8) -> bool {
        let max_bits = (N * 8) as u8;
        if cidr > max_bits {
            return false;
        }
        let key = mask_prefix(&raw_key, cidr);
        let Some(mut curr) = self.root else {
            return false;
        };
        loop {
            let node_key = self.nodes[curr].key;
            let node_cidr = self.nodes[curr].cidr;
            let common = common_prefix_len(&node_key, &key);
            if common < node_cidr || cidr < node_cidr {
                return false;
            }
            if node_cidr == cidr {
                if self.nodes[curr].peer.take().is_some() {
                    self.len -= 1;
                    return true;
                }
                return false;
            }
            let dir = bit_at(&key, node_cidr);
            match self.nodes[curr].children[dir] {
                Some(next) => curr = next,
                None => return false,
            }
        }
    }

    fn remove_peer(&mut self, peer: PeerId) {
        let kept: Vec<([u8; N], u8, PeerId)> = self
            .nodes
            .iter()
            .filter_map(|n| n.peer.filter(|&p| p != peer).map(|p| (n.key, n.cidr, p)))
            .collect();
        self.nodes.clear();
        self.root = None;
        self.len = 0;
        for (k, cidr, p) in kept {
            let _ = self.insert(k, cidr, p);
        }
    }

    fn entries(&self) -> Vec<([u8; N], u8, PeerId)> {
        self.nodes
            .iter()
            .filter_map(|n| n.peer.map(|p| (n.key, n.cidr, p)))
            .collect()
    }
}

/// Dual-stack IPv4 / IPv6 `AllowedIPs` table with longest-prefix match.
#[derive(Debug, Clone)]
pub struct AllowedIps {
    v4: RadixTrie<4>,
    v6: RadixTrie<16>,
}

impl Default for AllowedIps {
    fn default() -> Self {
        Self::new()
    }
}

impl AllowedIps {
    /// Creates an empty `AllowedIPs` table with [`DEFAULT_MAX_ALLOWED_IPS`].
    pub const fn new() -> Self {
        Self::with_max_entries(DEFAULT_MAX_ALLOWED_IPS)
    }

    /// Creates an empty `AllowedIPs` table capped at `max_entries_per_family`.
    pub const fn with_max_entries(max_entries_per_family: usize) -> Self {
        Self {
            v4: RadixTrie::new(max_entries_per_family),
            v6: RadixTrie::new(max_entries_per_family),
        }
    }

    /// Pre-allocates node storage for up to `capacity` IPv4 prefixes (zero
    /// reallocation during insertion).
    pub fn reserve_v4(&mut self, capacity: usize) {
        self.v4.nodes.reserve(capacity);
    }

    /// Inserts an IPv4 prefix directly into the IPv4 radix trie.
    pub fn insert_v4(&mut self, addr: [u8; 4], cidr: u8, peer: PeerId) -> Result<(), WgError> {
        self.v4.insert(addr, cidr, peer)
    }

    /// Performs longest-prefix match directly on the IPv4 radix trie.
    pub fn lookup_v4_with_prefix_len(&self, addr: [u8; 4]) -> Option<(PeerId, u8)> {
        self.v4.lookup(&addr)
    }

    /// Inserts or replaces an `AllowedIPs` entry mapping `prefix` to `peer`.
    pub fn insert(&mut self, prefix: IpPrefix, peer: PeerId) -> Result<(), WgError> {
        match prefix.addr {
            IpAddr::V4(bytes) => self.v4.insert(bytes, prefix.cidr, peer),
            IpAddr::V6(bytes) => self.v6.insert(bytes, prefix.cidr, peer),
        }
    }

    /// Performs longest-prefix match lookup, returning the winning [`PeerId`].
    pub fn lookup(&self, addr: IpAddr) -> Option<PeerId> {
        self.lookup_with_prefix_len(addr).map(|(peer, _)| peer)
    }

    /// Performs longest-prefix match lookup, returning `(PeerId, matched_cidr)`.
    pub fn lookup_with_prefix_len(&self, addr: IpAddr) -> Option<(PeerId, u8)> {
        match addr {
            IpAddr::V4(bytes) => self.v4.lookup(&bytes),
            IpAddr::V6(bytes) => self.v6.lookup(&bytes),
        }
    }

    /// Removes an exact prefix entry, returning `true` if one existed.
    pub fn remove(&mut self, prefix: IpPrefix) -> bool {
        match prefix.addr {
            IpAddr::V4(bytes) => self.v4.remove(bytes, prefix.cidr),
            IpAddr::V6(bytes) => self.v6.remove(bytes, prefix.cidr),
        }
    }

    /// Removes all prefixes owned by `peer` and compacts both tries.
    pub fn remove_peer(&mut self, peer: PeerId) {
        self.v4.remove_peer(peer);
        self.v6.remove_peer(peer);
    }

    /// Returns total active prefix count across IPv4 and IPv6.
    pub const fn len(&self) -> usize {
        self.v4.len + self.v6.len
    }

    /// Returns `true` if no prefixes are registered.
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Exports all active `(IpPrefix, PeerId)` entries (for netlink dumps).
    pub fn entries(&self) -> Vec<(IpPrefix, PeerId)> {
        let mut out = Vec::with_capacity(self.len());
        for (bytes, cidr, peer) in self.v4.entries() {
            out.push((
                IpPrefix {
                    addr: IpAddr::V4(bytes),
                    cidr,
                },
                peer,
            ));
        }
        for (bytes, cidr, peer) in self.v6.entries() {
            out.push((
                IpPrefix {
                    addr: IpAddr::V6(bytes),
                    cidr,
                },
                peer,
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_longest_prefix_match_and_order_independence() {
        let p0 = IpPrefix::new(IpAddr::v4(0, 0, 0, 0), 0).unwrap();
        let p16 = IpPrefix::new(IpAddr::v4(10, 0, 0, 0), 8).unwrap();
        let p24 = IpPrefix::new(IpAddr::v4(10, 0, 1, 0), 24).unwrap();
        let p32 = IpPrefix::new(IpAddr::v4(10, 0, 1, 42), 32).unwrap();

        let mut forward = AllowedIps::new();
        forward.insert(p0, PeerId(1)).unwrap();
        forward.insert(p16, PeerId(2)).unwrap();
        forward.insert(p24, PeerId(3)).unwrap();
        forward.insert(p32, PeerId(4)).unwrap();

        let mut reverse = AllowedIps::new();
        reverse.insert(p32, PeerId(4)).unwrap();
        reverse.insert(p24, PeerId(3)).unwrap();
        reverse.insert(p16, PeerId(2)).unwrap();
        reverse.insert(p0, PeerId(1)).unwrap();

        let probes = [
            IpAddr::v4(10, 0, 1, 42),
            IpAddr::v4(10, 0, 1, 99),
            IpAddr::v4(10, 99, 1, 1),
            IpAddr::v4(192, 0, 2, 1),
        ];
        let expected = [PeerId(4), PeerId(3), PeerId(2), PeerId(1)];
        for (addr, exp) in probes.into_iter().zip(expected) {
            assert_eq!(forward.lookup(addr), Some(exp));
            assert_eq!(reverse.lookup(addr), Some(exp));
        }

        // Removing /32 falls back deterministically to /24.
        assert!(forward.remove(p32));
        assert_eq!(forward.lookup(IpAddr::v4(10, 0, 1, 42)), Some(PeerId(3)));
        forward.remove_peer(PeerId(3));
        assert_eq!(forward.lookup(IpAddr::v4(10, 0, 1, 42)), Some(PeerId(2)));
    }

    #[test]
    fn ipv6_lpm_and_quota_enforcement() {
        let mut table = AllowedIps::with_max_entries(2);
        let fd_48 = IpPrefix::new(
            IpAddr::v6([
                0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ]),
            48,
        )
        .unwrap();
        let fd_128 = IpPrefix::new(
            IpAddr::v6([
                0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
            ]),
            128,
        )
        .unwrap();
        let other = IpPrefix::new(
            IpAddr::v6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            32,
        )
        .unwrap();

        table.insert(fd_48, PeerId(10)).unwrap();
        table.insert(fd_128, PeerId(20)).unwrap();
        assert_eq!(table.insert(other, PeerId(30)), Err(WgError::QuotaExceeded));

        let q_exact = IpAddr::v6([
            0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
        ]);
        let q_sub = IpAddr::v6([
            0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
        ]);
        let q_miss = IpAddr::v6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(table.lookup(q_exact), Some(PeerId(20)));
        assert_eq!(table.lookup(q_sub), Some(PeerId(10)));
        assert_eq!(table.lookup(q_miss), None);
    }

    #[test]
    fn rejects_invalid_cidr_and_masks_host_bits() {
        assert_eq!(
            IpPrefix::new(IpAddr::v4(10, 0, 0, 1), 33),
            Err(WgError::InvalidPrefix)
        );
        assert_eq!(
            IpPrefix::new(IpAddr::v6([0; 16]), 129),
            Err(WgError::InvalidPrefix)
        );
        let p = IpPrefix::new(IpAddr::v4(192, 168, 1, 255), 24).unwrap();
        assert_eq!(p.addr(), IpAddr::v4(192, 168, 1, 0));
    }
}
