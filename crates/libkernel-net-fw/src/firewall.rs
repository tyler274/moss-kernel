//! Integrated stateful firewall engine combining packet parsing, `rpfilter`,
//! `RT-M3` conntrack, `nftables` rule evaluation, and NAT rewriting.

use crate::conntrack::{ConntrackTable, CtError, CtQuota, CtState};
use crate::nat::{
    CtDir, MasqueradeTable, NatBinding, NatError, apply_nat_to_packet, create_nat_binding,
};
use crate::packet::{IfName, PacketError, ParsedPacket, parse_ip_packet};
use crate::rpfilter::{RouteTable, RpFilterMode, RpFilterResult, check_rpfilter};
use crate::rules::{EvalVerdict, Hook, Table};

/// Complete decision returned by [`FirewallEngine::process_packet_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirewallDecision {
    /// Final packet verdict (always [`EvalVerdict::Drop`] on malformed/error paths).
    pub verdict: EvalVerdict,
    /// Classified conntrack state.
    pub ct_state: CtState,
    /// Active NAT binding to apply (if any).
    pub nat: Option<NatBinding>,
    /// Flow direction for NAT rewriting.
    pub dir: CtDir,
    /// True if dropped because packet bytes failed validation.
    pub malformed: bool,
    /// Parse error when `malformed == true`.
    pub parse_error: Option<PacketError>,
    /// Reverse-path filter outcome.
    pub rpfilter: RpFilterResult,
    /// True if dropped due to conntrack quota exhaustion.
    pub ct_error: Option<CtError>,
    /// True if dropped due to NAT error (e.g., missing masquerade IP).
    pub nat_error: Option<NatError>,
    /// True if rule evaluator hit a loop/depth limit.
    pub loop_or_depth_exceeded: bool,
}

impl FirewallDecision {
    const fn drop_malformed(err: PacketError) -> Self {
        Self {
            verdict: EvalVerdict::Drop,
            ct_state: CtState::Invalid,
            nat: None,
            dir: CtDir::Original,
            malformed: true,
            parse_error: Some(err),
            rpfilter: RpFilterResult::Pass,
            ct_error: None,
            nat_error: None,
            loop_or_depth_exceeded: false,
        }
    }
}

/// Complete stateful firewall instance parameterized by static arena capacities.
#[derive(Debug, Clone)]
pub struct FirewallEngine<
    const MAX_CHAINS: usize,
    const MAX_RULES: usize,
    const MAX_MATCHES: usize,
    const MAX_SETS: usize,
    const SET_CAP: usize,
    const CT_CAP: usize,
    const RT_CAP: usize,
    const MASQ_CAP: usize,
> {
    /// `nftables`-style table of chains and IP sets.
    pub table: Table<MAX_CHAINS, MAX_RULES, MAX_MATCHES, MAX_SETS, SET_CAP>,
    /// `RT-M3` quota-bounded 5-tuple connection tracking table.
    pub conntrack: ConntrackTable<CT_CAP>,
    /// Reverse-path routing table.
    pub routes: RouteTable<RT_CAP>,
    /// Active reverse-path filter mode.
    pub rpfilter_mode: RpFilterMode,
    /// Interface-to-IP mapping for `Masquerade` actions.
    pub masq: MasqueradeTable<MASQ_CAP>,
}

impl<
    const MAX_CHAINS: usize,
    const MAX_RULES: usize,
    const MAX_MATCHES: usize,
    const MAX_SETS: usize,
    const SET_CAP: usize,
    const CT_CAP: usize,
    const RT_CAP: usize,
    const MASQ_CAP: usize,
> FirewallEngine<MAX_CHAINS, MAX_RULES, MAX_MATCHES, MAX_SETS, SET_CAP, CT_CAP, RT_CAP, MASQ_CAP>
{
    /// Constructs a new firewall engine with the supplied table, conntrack quota,
    /// and reverse-path filter mode.
    pub const fn new(
        table: Table<MAX_CHAINS, MAX_RULES, MAX_MATCHES, MAX_SETS, SET_CAP>,
        ct_quota: CtQuota,
        rpfilter_mode: RpFilterMode,
    ) -> Self {
        Self {
            table,
            conntrack: ConntrackTable::new(ct_quota),
            routes: RouteTable::new(),
            rpfilter_mode,
            masq: MasqueradeTable::new(),
        }
    }

    /// Evaluates an untrusted raw IP packet slice at `hook`.
    ///
    /// Always fails closed to [`EvalVerdict::Drop`] on malformed packets, reverse-path
    /// failures, rule loop/depth exhaustion, conntrack quota exhaustion, or NAT errors.
    pub fn process_packet_bytes(
        &mut self,
        hook: Hook,
        in_if: IfName,
        out_if: IfName,
        pkt_bytes: &[u8],
        now_ms: u64,
    ) -> FirewallDecision {
        let parsed = match parse_ip_packet(pkt_bytes) {
            Ok(p) => p,
            Err(e) => return FirewallDecision::drop_malformed(e),
        };
        self.process_parsed(hook, in_if, out_if, &parsed, now_ms)
    }

    /// Evaluates a parsed packet at `hook` and updates conntrack if accepted.
    pub fn process_parsed(
        &mut self,
        hook: Hook,
        in_if: IfName,
        out_if: IfName,
        parsed: &ParsedPacket,
        now_ms: u64,
    ) -> FirewallDecision {
        // Enforce rpfilter on ingress hooks.
        let rpf = if matches!(hook, Hook::Prerouting | Hook::Input | Hook::Forward)
            && !in_if.is_empty()
        {
            check_rpfilter(self.rpfilter_mode, &self.routes, parsed.src_ip, in_if)
        } else {
            RpFilterResult::Pass
        };
        if rpf != RpFilterResult::Pass {
            return FirewallDecision {
                verdict: EvalVerdict::Drop,
                ct_state: CtState::Invalid,
                nat: None,
                dir: CtDir::Original,
                malformed: false,
                parse_error: None,
                rpfilter: rpf,
                ct_error: None,
                nat_error: None,
                loop_or_depth_exceeded: false,
            };
        }

        let ct_lookup = self.conntrack.classify(parsed, now_ms);
        let trace = self
            .table
            .evaluate_hook(hook, parsed, in_if, out_if, ct_lookup.state);

        if trace.verdict != EvalVerdict::Accept {
            return FirewallDecision {
                verdict: trace.verdict,
                ct_state: ct_lookup.state,
                nat: None,
                dir: ct_lookup.dir,
                malformed: false,
                parse_error: None,
                rpfilter: rpf,
                ct_error: None,
                nat_error: None,
                loop_or_depth_exceeded: trace.loop_or_depth_exceeded,
            };
        }

        // Compute new NAT binding if this flow doesn't already have one and rule requested NAT.
        let mut active_nat = ct_lookup.nat;
        let mut custom_reply = None;
        if active_nat.is_none()
            && ct_lookup.state == CtState::New
            && let Some(nat_action) = trace.nat
        {
            let masq_ip = self.masq.lookup(out_if, parsed.src_ip);
            match create_nat_binding(parsed.tuple(), nat_action, masq_ip) {
                Ok((binding, reply_tuple)) => {
                    active_nat = Some(binding);
                    custom_reply = Some(reply_tuple);
                    if let Some(idx) = ct_lookup.index {
                        let _ = self.conntrack.attach_nat(idx, binding, reply_tuple);
                    }
                }
                Err(e) => {
                    return FirewallDecision {
                        verdict: EvalVerdict::Drop,
                        ct_state: ct_lookup.state,
                        nat: None,
                        dir: ct_lookup.dir,
                        malformed: false,
                        parse_error: None,
                        rpfilter: rpf,
                        ct_error: None,
                        nat_error: Some(e),
                        loop_or_depth_exceeded: false,
                    };
                }
            }
        }

        match self
            .conntrack
            .track_accepted(parsed, now_ms, active_nat, custom_reply)
        {
            Ok(updated) => FirewallDecision {
                verdict: EvalVerdict::Accept,
                ct_state: updated.state,
                nat: updated.nat.or(active_nat),
                dir: updated.dir,
                malformed: false,
                parse_error: None,
                rpfilter: rpf,
                ct_error: None,
                nat_error: None,
                loop_or_depth_exceeded: false,
            },
            Err(e) => FirewallDecision {
                verdict: EvalVerdict::Drop,
                ct_state: ct_lookup.state,
                nat: None,
                dir: ct_lookup.dir,
                malformed: false,
                parse_error: None,
                rpfilter: rpf,
                ct_error: Some(e),
                nat_error: None,
                loop_or_depth_exceeded: false,
            },
        }
    }

    /// Evaluates a mutable raw IP packet buffer and applies any active NAT translation in place.
    pub fn process_and_rewrite(
        &mut self,
        hook: Hook,
        in_if: IfName,
        out_if: IfName,
        pkt_bytes: &mut [u8],
        now_ms: u64,
    ) -> FirewallDecision {
        let parsed = match parse_ip_packet(pkt_bytes) {
            Ok(p) => p,
            Err(e) => return FirewallDecision::drop_malformed(e),
        };
        let mut decision = self.process_parsed(hook, in_if, out_if, &parsed, now_ms);
        if decision.verdict == EvalVerdict::Accept
            && let Some(binding) = decision.nat
            && let Err(e) = apply_nat_to_packet(pkt_bytes, &parsed, &binding, decision.dir)
        {
            decision.verdict = EvalVerdict::Drop;
            decision.nat = None;
            decision.nat_error = Some(e);
        }
        decision
    }
}
