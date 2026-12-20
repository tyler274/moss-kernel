//! `nftables` table, chain, rule, set, and bounded jump/goto evaluator.

use crate::conntrack::{CtState, CtStateMask};
use crate::nat::NatAction;
use crate::packet::{IfName, IpAddr, IpPrefix, L4Proto, ParsedPacket};

/// Maximum call-stack depth for nested `Jump` actions before failing closed.
pub const MAX_JUMP_DEPTH: usize = 8;

/// Maximum total rule evaluations per hook invocation (guarantees termination).
pub const MAX_EVAL_STEPS: usize = 256;

/// Maximum chain name byte length.
pub const MAX_CHAIN_NAME: usize = 32;

/// Netfilter hook point matching Linux `NF_INET_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hook {
    /// Before routing decision (`NF_INET_PRE_ROUTING = 0`).
    Prerouting = 0,
    /// Packets destined for local host (`NF_INET_LOCAL_IN = 1`).
    Input = 1,
    /// Packets forwarded across interfaces (`NF_INET_FORWARD = 2`).
    Forward = 2,
    /// Locally generated outbound packets (`NF_INET_LOCAL_OUT = 3`).
    Output = 3,
    /// After routing decision (`NF_INET_POST_ROUTING = 4`).
    Postrouting = 4,
}

impl Hook {
    /// Converts a Linux `NF_INET_*` hook number into [`Hook`].
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::Prerouting),
            1 => Some(Self::Input),
            2 => Some(Self::Forward),
            3 => Some(Self::Output),
            4 => Some(Self::Postrouting),
            _ => None,
        }
    }
}

/// Default policy of a base chain when no rule issues a terminal verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Policy {
    /// Accept packet if no rule matched.
    Accept,
    /// Drop packet if no rule matched (fail-closed default).
    #[default]
    Drop,
}

/// Reason attached to a [`Verdict::Reject`] decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// ICMP(v6) port unreachable.
    PortUnreachable,
    /// ICMP(v6) host unreachable.
    HostUnreachable,
    /// ICMP(v6) network unreachable.
    NetUnreachable,
    /// ICMP(v6) administratively prohibited.
    AdminProhibited,
    /// TCP `RST` packet.
    TcpReset,
}

/// Action attached to a firewall rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Immediately accept the packet.
    Accept,
    /// Silently drop the packet.
    Drop,
    /// Drop and emit a rejection signal.
    Reject(RejectReason),
    /// Call another chain by index; `Return` resumes at the next rule.
    Jump(usize),
    /// Tail-jump to another chain by index; `Return` unwinds to the caller's caller.
    Goto(usize),
    /// Return from the current chain (or fall through to base chain policy).
    Return,
    /// Continue evaluating the next rule (useful for counter-only / NAT rules).
    Continue,
}

/// Terminal verdict returned after evaluating a hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalVerdict {
    /// Allow packet to proceed.
    Accept,
    /// Silently drop packet.
    Drop,
    /// Reject packet with explicit reason.
    Reject(RejectReason),
}

/// Full trace of evaluating a packet against a [`Table`]'s chains for a [`Hook`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalTrace {
    /// Final decision.
    pub verdict: EvalVerdict,
    /// Optional NAT action produced by the matching rule.
    pub nat: Option<NatAction>,
    /// Total number of rules inspected.
    pub rules_evaluated: usize,
    /// Deepest `Jump` stack depth reached.
    pub max_depth_reached: usize,
    /// `(chain_idx, rule_idx)` of the deciding rule, if any.
    pub matched_rule: Option<(usize, usize)>,
    /// True if evaluation hit [`MAX_JUMP_DEPTH`] or [`MAX_EVAL_STEPS`] (failed closed to `Drop`).
    pub loop_or_depth_exceeded: bool,
    /// True if an invalid jump/goto target or internal bound forced fail-closed `Drop`.
    pub fail_closed: bool,
}

/// Fixed-capacity IP prefix set referenced by rule matches.
#[derive(Debug, Clone)]
pub struct IpSet<const CAP: usize> {
    entries: [Option<IpPrefix>; CAP],
    count: usize,
}

impl<const CAP: usize> Default for IpSet<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> IpSet<CAP> {
    /// Creates an empty IP prefix set.
    pub const fn new() -> Self {
        Self {
            entries: [None; CAP],
            count: 0,
        }
    }

    /// Inserts an IP prefix. Returns `false` if full.
    pub fn insert(&mut self, prefix: IpPrefix) -> bool {
        if self.count >= CAP {
            return false;
        }
        self.entries[self.count] = Some(prefix);
        self.count += 1;
        true
    }

    /// Returns `true` if `ip` matches any prefix in the set.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let mut i = 0;
        while i < self.count {
            if let Some(prefix) = self.entries[i]
                && prefix.contains(ip)
            {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Returns the number of entries in the set.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if the set is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Clears all entries in place without allocating a replacement set on the stack.
    pub fn clear_in_place(&mut self) {
        let mut i = 0;
        while i < CAP {
            self.entries[i] = None;
            i += 1;
        }
        self.count = 0;
    }

    /// Copies all entries from `src` into `self` element-by-element.
    pub fn copy_from_in_place(&mut self, src: &Self) {
        self.count = src.count;
        let mut i = 0;
        while i < CAP {
            self.entries[i] = src.entries[i];
            i += 1;
        }
    }

    /// Swaps all entries with `other` element-by-element.
    pub fn swap_in_place(&mut self, other: &mut Self) {
        core::mem::swap(&mut self.count, &mut other.count);
        let mut i = 0;
        while i < CAP {
            core::mem::swap(&mut self.entries[i], &mut other.entries[i]);
            i += 1;
        }
    }
}

/// Inclusive port range (`min..=max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    /// Lower inclusive port bound.
    pub min: u16,
    /// Upper inclusive port bound.
    pub max: u16,
}

impl PortRange {
    /// Matches a single exact port.
    #[inline]
    pub const fn exact(port: u16) -> Self {
        Self {
            min: port,
            max: port,
        }
    }

    /// Matches an inclusive range `[min, max]`.
    #[inline]
    pub const fn range(min: u16, max: u16) -> Self {
        Self { min, max }
    }

    /// Returns `true` if `port` lies within `[min, max]`.
    #[inline]
    pub const fn contains(self, port: u16) -> bool {
        port >= self.min && port <= self.max
    }
}

/// Interface match pattern supporting exact names or trailing `*` prefix wildcards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IfPattern {
    bytes: [u8; 16],
    len: usize,
}

impl IfPattern {
    /// Builds an interface match pattern from a string (max 16 bytes).
    pub const fn from_str(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() > 16 {
            return None;
        }
        let mut bytes = [0u8; 16];
        let mut i = 0;
        while i < b.len() {
            bytes[i] = b[i];
            i += 1;
        }
        Some(Self {
            bytes,
            len: b.len(),
        })
    }

    /// Returns `true` if `iface` matches this pattern.
    #[inline]
    pub fn matches(&self, iface: IfName) -> bool {
        iface.matches_pattern(&self.bytes[..self.len])
    }
}

/// Individual predicate evaluated inside a firewall rule (all predicates are AND'd).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    /// Always matches.
    Any,
    /// Layer 4 protocol equality.
    Proto(L4Proto),
    /// Ingress interface name or trailing-`*` prefix match.
    InIf(IfPattern),
    /// Egress interface name or trailing-`*` prefix match.
    OutIf(IfPattern),
    /// Negated egress interface name or trailing-`*` prefix match.
    OutIfNot(IfPattern),
    /// Source IP CIDR prefix match.
    SrcCidr(IpPrefix),
    /// Destination IP CIDR prefix match.
    DstCidr(IpPrefix),
    /// Source port range match (TCP/UDP only).
    SrcPort(PortRange),
    /// Destination port range match (TCP/UDP only).
    DstPort(PortRange),
    /// Conntrack state bitmask match.
    CtState(CtStateMask),
    /// Source IP membership in table IP set `idx`.
    SrcInSet(usize),
    /// Destination IP membership in table IP set `idx`.
    DstInSet(usize),
    /// TCP flags check: `(pkt.tcp_flags.0 & mask) == value`.
    TcpFlags {
        /// Bitmask of flags to inspect.
        mask: u8,
        /// Expected flag bits after masking.
        value: u8,
    },
    /// Packet fragment flag match.
    IsFragment(bool),
    /// Negates a `SrcInSet` match.
    SrcNotInSet(usize),
}

/// A single ordered rule inside a [`Chain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule<const MAX_MATCHES: usize> {
    /// Predicates that must all evaluate to `true` for the rule to fire.
    pub matches: [Option<Match>; MAX_MATCHES],
    /// Number of populated predicates in `matches`.
    pub match_count: usize,
    /// Action taken on match.
    pub action: Verdict,
    /// Optional NAT action attached to this rule.
    pub nat: Option<NatAction>,
    /// Matched packet counter.
    pub counter_packets: u64,
    /// Matched byte counter.
    pub counter_bytes: u64,
    /// Whether this rule is active.
    pub enabled: bool,
}

impl<const MAX_MATCHES: usize> Rule<MAX_MATCHES> {
    /// Creates an enabled rule matching unconditionally with `action`.
    pub const fn new(action: Verdict) -> Self {
        Self {
            matches: [None; MAX_MATCHES],
            match_count: 0,
            action,
            nat: None,
            counter_packets: 0,
            counter_bytes: 0,
            enabled: true,
        }
    }

    /// Appends a predicate to this rule. Returns `false` if `MAX_MATCHES` is reached.
    pub fn add_match(&mut self, pred: Match) -> bool {
        if self.match_count >= MAX_MATCHES {
            return false;
        }
        self.matches[self.match_count] = Some(pred);
        self.match_count += 1;
        true
    }

    /// Builder-style helper to attach a [`NatAction`].
    #[must_use]
    pub const fn with_nat(mut self, nat: NatAction) -> Self {
        self.nat = Some(nat);
        self
    }

    /// Builder-style helper to attach a slice of predicates (silently truncated at `MAX_MATCHES`
    /// only if callers misuse; prefer [`Self::add_match`] for checked insertion).
    #[must_use]
    pub fn with_matches(mut self, preds: &[Match]) -> Self {
        let mut i = 0;
        while i < preds.len() && self.match_count < MAX_MATCHES {
            self.matches[self.match_count] = Some(preds[i]);
            self.match_count += 1;
            i += 1;
        }
        self
    }
}

/// Ordered list of rules; optionally hooked as a Netfilter base chain.
#[derive(Debug, Clone)]
pub struct Chain<const MAX_RULES: usize, const MAX_MATCHES: usize> {
    /// Fixed-size chain name bytes.
    name: [u8; MAX_CHAIN_NAME],
    name_len: usize,
    /// `Some(hook)` for base chains; `None` for regular target chains.
    pub hook: Option<Hook>,
    /// Ordering priority for base chains (lower runs first).
    pub priority: i32,
    /// Default verdict when evaluation reaches the end of a base chain.
    pub policy: Policy,
    /// Rules in evaluation order.
    pub rules: [Option<Rule<MAX_MATCHES>>; MAX_RULES],
    /// Number of rules stored.
    pub rule_count: usize,
}

impl<const MAX_RULES: usize, const MAX_MATCHES: usize> Chain<MAX_RULES, MAX_MATCHES> {
    /// Creates a new regular (non-hooked) chain.
    pub const fn new_regular(name: &str) -> Self {
        let (buf, len) = copy_chain_name(name);
        Self {
            name: buf,
            name_len: len,
            hook: None,
            priority: 0,
            policy: Policy::Drop,
            rules: [None; MAX_RULES],
            rule_count: 0,
        }
    }

    /// Creates a new base chain bound to `hook` with `priority` and default `policy`.
    pub const fn new_base(name: &str, hook: Hook, priority: i32, policy: Policy) -> Self {
        let (buf, len) = copy_chain_name(name);
        Self {
            name: buf,
            name_len: len,
            hook: Some(hook),
            priority,
            policy,
            rules: [None; MAX_RULES],
            rule_count: 0,
        }
    }

    /// Returns the chain name bytes.
    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    /// Appends a rule to the chain. Returns its rule index, or `None` if full.
    pub fn add_rule(&mut self, rule: Rule<MAX_MATCHES>) -> Option<usize> {
        if self.rule_count >= MAX_RULES {
            return None;
        }
        let idx = self.rule_count;
        self.rules[idx] = Some(rule);
        self.rule_count += 1;
        Some(idx)
    }

    /// Removes the rule at `idx`, leaving a tombstone skipped during evaluation.
    pub fn remove_rule(&mut self, idx: usize) -> bool {
        if idx >= self.rule_count || self.rules[idx].is_none() {
            return false;
        }
        self.rules[idx] = None;
        true
    }

    /// Reinitializes chain metadata and clears rules in place.
    pub fn reinit_in_place(
        &mut self,
        name: &str,
        hook: Option<Hook>,
        priority: i32,
        policy: Policy,
    ) {
        let (buf, len) = copy_chain_name(name);
        self.name = buf;
        self.name_len = len;
        self.hook = hook;
        self.priority = priority;
        self.policy = policy;
        let mut i = 0;
        while i < MAX_RULES {
            self.rules[i] = None;
            i += 1;
        }
        self.rule_count = 0;
    }

    /// Copies chain metadata and rules from `src` into `self` one rule at a time.
    pub fn copy_from_in_place(&mut self, src: &Self) {
        self.name = src.name;
        self.name_len = src.name_len;
        self.hook = src.hook;
        self.priority = src.priority;
        self.policy = src.policy;
        self.rule_count = src.rule_count;
        let mut i = 0;
        while i < MAX_RULES {
            self.rules[i] = src.rules[i];
            i += 1;
        }
    }

    /// Swaps chain metadata and rules with `other` one rule at a time.
    pub fn swap_in_place(&mut self, other: &mut Self) {
        core::mem::swap(&mut self.name, &mut other.name);
        core::mem::swap(&mut self.name_len, &mut other.name_len);
        core::mem::swap(&mut self.hook, &mut other.hook);
        core::mem::swap(&mut self.priority, &mut other.priority);
        core::mem::swap(&mut self.policy, &mut other.policy);
        core::mem::swap(&mut self.rule_count, &mut other.rule_count);
        let mut i = 0;
        while i < MAX_RULES {
            core::mem::swap(&mut self.rules[i], &mut other.rules[i]);
            i += 1;
        }
    }
}

const fn copy_chain_name(s: &str) -> ([u8; MAX_CHAIN_NAME], usize) {
    let b = s.as_bytes();
    let len = if b.len() < MAX_CHAIN_NAME {
        b.len()
    } else {
        MAX_CHAIN_NAME
    };
    let mut out = [0u8; MAX_CHAIN_NAME];
    let mut i = 0;
    while i < len {
        out[i] = b[i];
        i += 1;
    }
    (out, len)
}

/// Complete `nftables`-style rule table holding chains and IP prefix sets.
#[derive(Debug, Clone)]
pub struct Table<
    const MAX_CHAINS: usize,
    const MAX_RULES: usize,
    const MAX_MATCHES: usize,
    const MAX_SETS: usize,
    const SET_CAP: usize,
> {
    chains: [Chain<MAX_RULES, MAX_MATCHES>; MAX_CHAINS],
    // Track slot occupancy separately from `Option<Chain<..>>` so clearing,
    // initializing, copying, and swapping chains in place never materialize a
    // multi-KiB `Option<Chain>` temporary on constrained kernel stacks.
    chain_present: [bool; MAX_CHAINS],
    chain_count: usize,
    sets: [Option<IpSet<SET_CAP>>; MAX_SETS],
    set_count: usize,
}

impl<
    const MAX_CHAINS: usize,
    const MAX_RULES: usize,
    const MAX_MATCHES: usize,
    const MAX_SETS: usize,
    const SET_CAP: usize,
> Default for Table<MAX_CHAINS, MAX_RULES, MAX_MATCHES, MAX_SETS, SET_CAP>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<
    const MAX_CHAINS: usize,
    const MAX_RULES: usize,
    const MAX_MATCHES: usize,
    const MAX_SETS: usize,
    const SET_CAP: usize,
> Table<MAX_CHAINS, MAX_RULES, MAX_MATCHES, MAX_SETS, SET_CAP>
{
    /// Creates an empty table with no chains or sets.
    pub const fn new() -> Self {
        Self {
            chains: [const { Chain::new_regular("") }; MAX_CHAINS],
            chain_present: [false; MAX_CHAINS],
            chain_count: 0,
            sets: [const { None }; MAX_SETS],
            set_count: 0,
        }
    }

    /// Adds a chain and returns its index, or `None` if full.
    pub fn add_chain(&mut self, chain: Chain<MAX_RULES, MAX_MATCHES>) -> Option<usize> {
        if self.chain_count >= MAX_CHAINS {
            return None;
        }
        let idx = self.chain_count;
        self.chains[idx] = chain;
        self.chain_present[idx] = true;
        self.chain_count += 1;
        Some(idx)
    }

    /// Returns an immutable reference to chain `idx`.
    #[inline]
    pub fn chain(&self, idx: usize) -> Option<&Chain<MAX_RULES, MAX_MATCHES>> {
        if idx < MAX_CHAINS && self.chain_present[idx] {
            Some(&self.chains[idx])
        } else {
            None
        }
    }

    /// Returns a mutable reference to chain `idx`.
    #[inline]
    pub fn chain_mut(&mut self, idx: usize) -> Option<&mut Chain<MAX_RULES, MAX_MATCHES>> {
        if idx < MAX_CHAINS && self.chain_present[idx] {
            Some(&mut self.chains[idx])
        } else {
            None
        }
    }

    /// Returns the number of chains in this table.
    #[inline]
    pub const fn chain_count(&self) -> usize {
        self.chain_count
    }

    /// Finds an active chain index by exact name bytes.
    pub fn find_chain_by_name(&self, name: &[u8]) -> Option<usize> {
        let mut i = 0;
        while i < self.chain_count {
            if self.chain_present[i] && self.chains[i].name_bytes() == name {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Returns `true` if any active rule in any chain targets `chain_idx` via `Jump` or `Goto`.
    pub fn is_chain_referenced(&self, chain_idx: usize) -> bool {
        let mut ci = 0;
        while ci < self.chain_count {
            if self.chain_present[ci] {
                let ch = &self.chains[ci];
                let mut ri = 0;
                while ri < ch.rule_count {
                    if let Some(rule) = &ch.rules[ri]
                        && matches!(rule.action, Verdict::Jump(t) | Verdict::Goto(t) if t == chain_idx)
                    {
                        return true;
                    }
                    ri += 1;
                }
            }
            ci += 1;
        }
        false
    }

    /// Removes the chain at `idx` unless referenced by a `Jump`/`Goto` rule.
    pub fn remove_chain(&mut self, idx: usize) -> bool {
        if idx >= self.chain_count || !self.chain_present[idx] || self.is_chain_referenced(idx) {
            return false;
        }
        self.chain_present[idx] = false;
        true
    }

    /// Clears all chains and sets in place with minimal stack usage.
    pub fn clear_in_place(&mut self) {
        let mut ci = 0;
        while ci < MAX_CHAINS {
            self.chain_present[ci] = false;
            ci += 1;
        }
        self.chain_count = 0;
        let mut si = 0;
        while si < MAX_SETS {
            self.sets[si] = None;
            si += 1;
        }
        self.set_count = 0;
    }

    /// Adds a chain in place, avoiding large stack temporaries on constrained kernel stacks.
    pub fn add_chain_in_place(
        &mut self,
        name: &str,
        hook: Option<Hook>,
        priority: i32,
        policy: Policy,
    ) -> Option<usize> {
        if self.chain_count >= MAX_CHAINS {
            return None;
        }
        let idx = self.chain_count;
        self.chains[idx].reinit_in_place(name, hook, priority, policy);
        self.chain_present[idx] = true;
        self.chain_count += 1;
        Some(idx)
    }

    /// Copies all chains and sets from `src` into `self` element-by-element.
    ///
    /// Avoids cloning a full [`Table`] onto small kernel stacks (such as `arm64`'s 32 KiB stack).
    pub fn copy_from_in_place(&mut self, src: &Self) {
        self.chain_count = src.chain_count;
        let mut ci = 0;
        while ci < MAX_CHAINS {
            self.chain_present[ci] = src.chain_present[ci];
            if src.chain_present[ci] {
                self.chains[ci].copy_from_in_place(&src.chains[ci]);
            }
            ci += 1;
        }
        self.set_count = src.set_count;
        let mut si = 0;
        while si < MAX_SETS {
            match (&mut self.sets[si], &src.sets[si]) {
                (Some(dst), Some(s)) => dst.copy_from_in_place(s),
                (None, Some(s)) => {
                    let mut set = IpSet::new();
                    set.copy_from_in_place(s);
                    self.sets[si] = Some(set);
                }
                (dst, None) => *dst = None,
            }
            si += 1;
        }
    }

    /// Swaps all chains and sets with `other` element-by-element.
    ///
    /// Avoids swapping a full [`Table`] through a stack temporary on constrained kernel stacks.
    pub fn swap_in_place(&mut self, other: &mut Self) {
        core::mem::swap(&mut self.chain_count, &mut other.chain_count);
        let mut ci = 0;
        while ci < MAX_CHAINS {
            let need_swap = self.chain_present[ci] || other.chain_present[ci];
            core::mem::swap(&mut self.chain_present[ci], &mut other.chain_present[ci]);
            if need_swap {
                self.chains[ci].swap_in_place(&mut other.chains[ci]);
            }
            ci += 1;
        }
        core::mem::swap(&mut self.set_count, &mut other.set_count);
        let mut si = 0;
        while si < MAX_SETS {
            match (&mut self.sets[si], &mut other.sets[si]) {
                (Some(a), Some(b)) => a.swap_in_place(b),
                (a, b) => core::mem::swap(a, b),
            }
            si += 1;
        }
    }

    /// Adds an IP prefix set and returns its index, or `None` if full.
    pub fn add_set(&mut self, set: IpSet<SET_CAP>) -> Option<usize> {
        if self.set_count >= MAX_SETS {
            return None;
        }
        let idx = self.set_count;
        self.sets[idx] = Some(set);
        self.set_count += 1;
        Some(idx)
    }

    /// Returns a reference to IP set `idx`.
    #[inline]
    pub fn set(&self, idx: usize) -> Option<&IpSet<SET_CAP>> {
        self.sets.get(idx).and_then(|s| s.as_ref())
    }

    /// Returns a mutable reference to IP set `idx`.
    #[inline]
    pub fn set_mut(&mut self, idx: usize) -> Option<&mut IpSet<SET_CAP>> {
        self.sets.get_mut(idx).and_then(|s| s.as_mut())
    }

    /// Evaluates all base chains attached to `hook` in ascending priority order.
    ///
    /// Guarantees termination via [`MAX_JUMP_DEPTH`] and [`MAX_EVAL_STEPS`].
    /// Fails closed to [`EvalVerdict::Drop`] on cycles, depth exhaustion, step
    /// exhaustion, or invalid jump/goto targets.
    pub fn evaluate_hook(
        &mut self,
        hook: Hook,
        pkt: &ParsedPacket,
        in_if: IfName,
        out_if: IfName,
        ct_state: CtState,
    ) -> EvalTrace {
        self.evaluate_hook_with_step_limit(hook, pkt, in_if, out_if, ct_state, MAX_EVAL_STEPS)
    }

    /// Evaluates all base chains attached to `hook` with an explicit step budget
    /// (capped at [`MAX_EVAL_STEPS`]).
    pub fn evaluate_hook_with_step_limit(
        &mut self,
        hook: Hook,
        pkt: &ParsedPacket,
        in_if: IfName,
        out_if: IfName,
        ct_state: CtState,
        step_limit: usize,
    ) -> EvalTrace {
        let effective_limit = if step_limit < MAX_EVAL_STEPS {
            step_limit
        } else {
            MAX_EVAL_STEPS
        };
        // Collect base chains for this hook sorted by ascending priority.
        let mut base_order = [0usize; MAX_CHAINS];
        let mut base_count = 0usize;
        let mut ci = 0;
        while ci < self.chain_count {
            if self.chain_present[ci] && self.chains[ci].hook == Some(hook) {
                let ch_prio = self.chains[ci].priority;
                let mut pos = base_count;
                while pos > 0 {
                    let prev_idx = base_order[pos - 1];
                    let prev_prio = if self.chain_present[prev_idx] {
                        self.chains[prev_idx].priority
                    } else {
                        0
                    };
                    if ch_prio < prev_prio {
                        base_order[pos] = prev_idx;
                        pos -= 1;
                    } else {
                        break;
                    }
                }
                base_order[pos] = ci;
                base_count += 1;
            }
            ci += 1;
        }

        let mut total_steps = 0usize;
        let mut max_depth = 0usize;
        let mut selected_nat: Option<NatAction> = None;
        let mut last_matched: Option<(usize, usize)> = None;

        let mut bi = 0;
        while bi < base_count {
            let base_idx = base_order[bi];
            let trace = self.eval_chain(
                base_idx,
                pkt,
                in_if,
                out_if,
                ct_state,
                effective_limit,
                &mut total_steps,
                &mut max_depth,
                &mut selected_nat,
            );
            if trace.matched_rule.is_some() {
                last_matched = trace.matched_rule;
            }
            if trace.verdict != EvalVerdict::Accept
                || trace.loop_or_depth_exceeded
                || trace.fail_closed
            {
                return trace;
            }
            bi += 1;
        }

        EvalTrace {
            verdict: EvalVerdict::Accept,
            nat: selected_nat,
            rules_evaluated: total_steps,
            max_depth_reached: max_depth,
            matched_rule: last_matched,
            loop_or_depth_exceeded: false,
            fail_closed: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_chain(
        &mut self,
        base_chain_idx: usize,
        pkt: &ParsedPacket,
        in_if: IfName,
        out_if: IfName,
        ct_state: CtState,
        step_limit: usize,
        total_steps: &mut usize,
        max_depth: &mut usize,
        selected_nat: &mut Option<NatAction>,
    ) -> EvalTrace {
        let base_policy = if base_chain_idx < MAX_CHAINS && self.chain_present[base_chain_idx] {
            self.chains[base_chain_idx].policy
        } else {
            Policy::Drop
        };

        let mut stack = [(0usize, 0usize); MAX_JUMP_DEPTH];
        let mut sp = 0usize;
        let mut cur_chain = base_chain_idx;
        let mut cur_rule = 0usize;

        loop {
            if *total_steps >= step_limit {
                return EvalTrace {
                    verdict: EvalVerdict::Drop,
                    nat: None,
                    rules_evaluated: *total_steps,
                    max_depth_reached: *max_depth,
                    matched_rule: None,
                    loop_or_depth_exceeded: true,
                    fail_closed: true,
                };
            }

            let rule_count = if cur_chain < MAX_CHAINS && self.chain_present[cur_chain] {
                self.chains[cur_chain].rule_count
            } else {
                return EvalTrace {
                    verdict: EvalVerdict::Drop,
                    nat: None,
                    rules_evaluated: *total_steps,
                    max_depth_reached: *max_depth,
                    matched_rule: None,
                    loop_or_depth_exceeded: false,
                    fail_closed: true,
                };
            };

            if cur_rule >= rule_count {
                if sp == 0 {
                    let verdict = match base_policy {
                        Policy::Accept => EvalVerdict::Accept,
                        Policy::Drop => EvalVerdict::Drop,
                    };
                    return EvalTrace {
                        verdict,
                        nat: *selected_nat,
                        rules_evaluated: *total_steps,
                        max_depth_reached: *max_depth,
                        matched_rule: None,
                        loop_or_depth_exceeded: false,
                        fail_closed: false,
                    };
                }
                sp -= 1;
                let (ret_chain, ret_rule) = stack[sp];
                cur_chain = ret_chain;
                cur_rule = ret_rule;
                continue;
            }

            *total_steps += 1;

            let rule_opt = if self.chain_present[cur_chain] {
                self.chains[cur_chain].rules[cur_rule]
            } else {
                None
            };
            let Some(rule) = rule_opt else {
                cur_rule += 1;
                continue;
            };
            if !rule.enabled {
                cur_rule += 1;
                continue;
            }

            if !self.rule_matches(&rule, pkt, in_if, out_if, ct_state) {
                cur_rule += 1;
                continue;
            }

            // Update counters on match.
            if self.chain_present[cur_chain]
                && let Some(r_mut) = self.chains[cur_chain].rules[cur_rule].as_mut()
            {
                r_mut.counter_packets = r_mut.counter_packets.saturating_add(1);
                r_mut.counter_bytes = r_mut.counter_bytes.saturating_add(pkt.total_len as u64);
            }

            if let Some(nat) = rule.nat {
                *selected_nat = Some(nat);
            }

            match rule.action {
                Verdict::Accept => {
                    return EvalTrace {
                        verdict: EvalVerdict::Accept,
                        nat: *selected_nat,
                        rules_evaluated: *total_steps,
                        max_depth_reached: *max_depth,
                        matched_rule: Some((cur_chain, cur_rule)),
                        loop_or_depth_exceeded: false,
                        fail_closed: false,
                    };
                }
                Verdict::Drop => {
                    return EvalTrace {
                        verdict: EvalVerdict::Drop,
                        nat: None,
                        rules_evaluated: *total_steps,
                        max_depth_reached: *max_depth,
                        matched_rule: Some((cur_chain, cur_rule)),
                        loop_or_depth_exceeded: false,
                        fail_closed: false,
                    };
                }
                Verdict::Reject(reason) => {
                    return EvalTrace {
                        verdict: EvalVerdict::Reject(reason),
                        nat: None,
                        rules_evaluated: *total_steps,
                        max_depth_reached: *max_depth,
                        matched_rule: Some((cur_chain, cur_rule)),
                        loop_or_depth_exceeded: false,
                        fail_closed: false,
                    };
                }
                Verdict::Jump(target) => {
                    if target >= self.chain_count || target == cur_chain {
                        return EvalTrace {
                            verdict: EvalVerdict::Drop,
                            nat: None,
                            rules_evaluated: *total_steps,
                            max_depth_reached: *max_depth,
                            matched_rule: Some((cur_chain, cur_rule)),
                            loop_or_depth_exceeded: target == cur_chain,
                            fail_closed: true,
                        };
                    }
                    if sp >= MAX_JUMP_DEPTH {
                        return EvalTrace {
                            verdict: EvalVerdict::Drop,
                            nat: None,
                            rules_evaluated: *total_steps,
                            max_depth_reached: *max_depth,
                            matched_rule: Some((cur_chain, cur_rule)),
                            loop_or_depth_exceeded: true,
                            fail_closed: true,
                        };
                    }
                    // Reject direct ancestor cycle on active stack.
                    let mut k = 0;
                    while k < sp {
                        if stack[k].0 == target {
                            return EvalTrace {
                                verdict: EvalVerdict::Drop,
                                nat: None,
                                rules_evaluated: *total_steps,
                                max_depth_reached: *max_depth,
                                matched_rule: Some((cur_chain, cur_rule)),
                                loop_or_depth_exceeded: true,
                                fail_closed: true,
                            };
                        }
                        k += 1;
                    }
                    stack[sp] = (cur_chain, cur_rule + 1);
                    sp += 1;
                    if sp > *max_depth {
                        *max_depth = sp;
                    }
                    cur_chain = target;
                    cur_rule = 0;
                }
                Verdict::Goto(target) => {
                    if target >= self.chain_count || target == cur_chain {
                        return EvalTrace {
                            verdict: EvalVerdict::Drop,
                            nat: None,
                            rules_evaluated: *total_steps,
                            max_depth_reached: *max_depth,
                            matched_rule: Some((cur_chain, cur_rule)),
                            loop_or_depth_exceeded: target == cur_chain,
                            fail_closed: true,
                        };
                    }
                    let mut k = 0;
                    while k < sp {
                        if stack[k].0 == target {
                            return EvalTrace {
                                verdict: EvalVerdict::Drop,
                                nat: None,
                                rules_evaluated: *total_steps,
                                max_depth_reached: *max_depth,
                                matched_rule: Some((cur_chain, cur_rule)),
                                loop_or_depth_exceeded: true,
                                fail_closed: true,
                            };
                        }
                        k += 1;
                    }
                    cur_chain = target;
                    cur_rule = 0;
                }
                Verdict::Return => {
                    if sp == 0 {
                        let verdict = match base_policy {
                            Policy::Accept => EvalVerdict::Accept,
                            Policy::Drop => EvalVerdict::Drop,
                        };
                        return EvalTrace {
                            verdict,
                            nat: *selected_nat,
                            rules_evaluated: *total_steps,
                            max_depth_reached: *max_depth,
                            matched_rule: Some((cur_chain, cur_rule)),
                            loop_or_depth_exceeded: false,
                            fail_closed: false,
                        };
                    }
                    sp -= 1;
                    let (ret_chain, ret_rule) = stack[sp];
                    cur_chain = ret_chain;
                    cur_rule = ret_rule;
                }
                Verdict::Continue => {
                    cur_rule += 1;
                }
            }
        }
    }

    fn rule_matches(
        &self,
        rule: &Rule<MAX_MATCHES>,
        pkt: &ParsedPacket,
        in_if: IfName,
        out_if: IfName,
        ct_state: CtState,
    ) -> bool {
        let mut i = 0;
        while i < rule.match_count {
            let Some(pred) = rule.matches[i] else {
                i += 1;
                continue;
            };
            let ok = match pred {
                Match::Any => true,
                Match::Proto(p) => pkt.proto == p,
                Match::InIf(pat) => pat.matches(in_if),
                Match::OutIf(pat) => pat.matches(out_if),
                Match::OutIfNot(pat) => !pat.matches(out_if),
                Match::SrcCidr(prefix) => prefix.contains(pkt.src_ip),
                Match::DstCidr(prefix) => prefix.contains(pkt.dst_ip),
                Match::SrcPort(range) => {
                    matches!(pkt.proto, L4Proto::Tcp | L4Proto::Udp) && range.contains(pkt.src_port)
                }
                Match::DstPort(range) => {
                    matches!(pkt.proto, L4Proto::Tcp | L4Proto::Udp) && range.contains(pkt.dst_port)
                }
                Match::CtState(mask) => mask.matches(ct_state),
                Match::SrcInSet(idx) => self.set(idx).is_some_and(|s| s.contains(pkt.src_ip)),
                Match::DstInSet(idx) => self.set(idx).is_some_and(|s| s.contains(pkt.dst_ip)),
                Match::SrcNotInSet(idx) => self.set(idx).is_some_and(|s| !s.contains(pkt.src_ip)),
                Match::TcpFlags { mask, value } => {
                    pkt.proto == L4Proto::Tcp && ((pkt.tcp_flags.0 & mask) == value)
                }
                Match::IsFragment(expected) => pkt.is_fragment == expected,
            };
            if !ok {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Default Cyrene service port exposed exclusively on `tailscale0`.
pub const CYRENE_TAILSCALE_TCP_PORT: u16 = 6768;

/// Builds the default Cyrene stateful firewall table:
/// - `input` (default `Drop`): allows `lo`, `Established|Related`, drops `Invalid`,
///   allows TCP port `6768` on `tailscale0`, and isolates sandbox `veth*` from host input.
/// - `forward` (default `Drop`): allows `Established|Related`, drops `Invalid`,
///   blocks sandbox `veth*` lateral traffic and `veth*` -> `tailscale0` cross-plane access.
/// - `output` (default `Accept`): drops `Invalid`.
/// - `postrouting` (default `Accept`): masquerades outbound `veth*` traffic leaving non-`veth*`
///   interfaces (when an egress masquerade IP is configured).
pub fn build_cyrene_table() -> Table<8, 16, 4, 4, 8> {
    let mut table: Table<8, 16, 4, 4, 8> = Table::new();
    init_cyrene_table_in_place(&mut table);
    table
}

/// Initializes an existing table in place with the default Cyrene stateful firewall policy,
/// keeping stack usage minimal on constrained kernel stacks.
pub fn init_cyrene_table_in_place(table: &mut Table<8, 16, 4, 4, 8>) {
    table.clear_in_place();

    let pat_lo = IfPattern::from_str("lo").unwrap();
    let pat_ts0 = IfPattern::from_str("tailscale0").unwrap();
    let pat_veth = IfPattern::from_str("veth*").unwrap();

    // Base chain: input (default drop)
    if let Some(idx) = table.add_chain_in_place("input", Some(Hook::Input), 0, Policy::Drop)
        && let Some(input) = table.chain_mut(idx)
    {
        input.add_rule(
            Rule::new(Verdict::Drop).with_matches(&[Match::CtState(CtStateMask::INVALID)]),
        );
        input.add_rule(
            Rule::new(Verdict::Accept)
                .with_matches(&[Match::CtState(CtStateMask::ESTABLISHED_RELATED)]),
        );
        input.add_rule(Rule::new(Verdict::Accept).with_matches(&[Match::InIf(pat_lo)]));
        input.add_rule(Rule::new(Verdict::Accept).with_matches(&[
            Match::InIf(pat_ts0),
            Match::Proto(L4Proto::Tcp),
            Match::DstPort(PortRange::exact(CYRENE_TAILSCALE_TCP_PORT)),
        ]));
        // Explicit fail-closed drop for sandbox veth* reaching host services.
        input.add_rule(Rule::new(Verdict::Drop).with_matches(&[Match::InIf(pat_veth)]));
    }

    // Base chain: forward (default drop, sandbox veth isolation)
    if let Some(idx) = table.add_chain_in_place("forward", Some(Hook::Forward), 0, Policy::Drop)
        && let Some(forward) = table.chain_mut(idx)
    {
        forward.add_rule(
            Rule::new(Verdict::Drop).with_matches(&[Match::CtState(CtStateMask::INVALID)]),
        );
        forward.add_rule(
            Rule::new(Verdict::Accept)
                .with_matches(&[Match::CtState(CtStateMask::ESTABLISHED_RELATED)]),
        );
        // Block sandbox-to-sandbox lateral movement.
        forward.add_rule(
            Rule::new(Verdict::Drop).with_matches(&[Match::InIf(pat_veth), Match::OutIf(pat_veth)]),
        );
        // Block sandbox-to-tailscale0 cross-plane access.
        forward.add_rule(
            Rule::new(Verdict::Drop).with_matches(&[Match::InIf(pat_veth), Match::OutIf(pat_ts0)]),
        );
    }

    // Base chain: output (default accept, drop invalid)
    if let Some(idx) = table.add_chain_in_place("output", Some(Hook::Output), 0, Policy::Accept)
        && let Some(output) = table.chain_mut(idx)
    {
        output.add_rule(
            Rule::new(Verdict::Drop).with_matches(&[Match::CtState(CtStateMask::INVALID)]),
        );
    }

    // Base chain: postrouting (masquerade egress for non-tailscale sandbox traffic)
    if let Some(idx) =
        table.add_chain_in_place("postrouting", Some(Hook::Postrouting), 100, Policy::Accept)
        && let Some(postrouting) = table.chain_mut(idx)
    {
        postrouting.add_rule(
            Rule::new(Verdict::Continue)
                .with_matches(&[Match::InIf(pat_veth), Match::OutIfNot(pat_ts0)])
                .with_nat(NatAction::Masquerade),
        );
    }
}
