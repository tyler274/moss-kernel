//! Pure-safe `#![no_std]` stateful firewall core for Moss (`M6.8b.1`).
//!
//! Zero-dependency, allocation-free implementation of:
//! - [`packet`]: Malformed-safe IPv4/IPv6 + TCP/UDP/ICMP(v6) parser, CIDR matching,
//!   and RFC 1071 checksum helpers.
//! - [`conntrack`]: `RT-M3` quota-bounded 5-tuple connection tracking (TCP/UDP/ICMP
//!   state machines, per-source & SYN flood quotas, unassured eviction).
//! - [`rules`]: `nftables`-style table/chain/rule/set evaluator across all five hooks
//!   (`prerouting`, `input`, `forward`, `output`, `postrouting`) with `accept`, `drop`,
//!   `reject`, `jump`, `goto`, `return`, `continue`, bounded depth/step limits, and
//!   Cyrene per-interface policy presets.
//! - [`nat`]: SNAT, DNAT, and masquerade bindings with in-place header/checksum rewrites.
//! - [`rpfilter`]: `strict`, `loose`, and `disabled` reverse-path filtering.
//! - [`netlink`]: `NFNL_SUBSYS_NFTABLES` wire codec and bounds-checked attribute parser.
//! - [`firewall`]: Integrated [`FirewallEngine`] enforcing fail-closed `Drop` on
//!   malformed packets, reverse-path failures, loop/depth limits, and quota exhaustion.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod conntrack;
pub mod control;
pub mod firewall;
pub mod nat;
pub mod netlink;
pub mod packet;
pub mod rpfilter;
pub mod rules;
pub mod vnet;

#[cfg(kani)]
mod kani_proofs;

#[cfg(test)]
mod tests;

pub use conntrack::{
    ConntrackTable, CtEntry, CtError, CtLookup, CtQuota, CtState, CtStateMask, CtStats, IcmpState,
    ProtoState, TcpState, UdpState, transition_tcp,
};
pub use control::{
    ControlError, ControlStats, CyreneEngine, CyreneTable, MAX_NLMSG_BYTES, MAX_OBJ_NAME,
    MAX_PENDING_REPLIES, MAX_RULE_HANDLES, MAX_SETS_REGISTRY, MAX_TABLES, NLM_F_ACK, NLM_F_CREATE,
    NLM_F_EXCL, NLM_F_REQUEST, NLMSG_ERROR, NLMSG_ERROR_LEN, NftControlPlane, encode_batch_msg,
    encode_nlmsg_error, errno, is_batch_begin, is_batch_end, validate_nlmsg_len,
};
pub use firewall::{FirewallDecision, FirewallEngine};
pub use nat::{
    CtDir, MasqueradeTable, NatAction, NatBinding, NatError, NatKind, apply_nat_to_packet,
    create_nat_binding,
};
pub use netlink::{
    NFGENMSG_LEN, NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFNL_SUBSYS_NFTABLES, NFNL_SUBSYS_NONE,
    NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NFPROTO_UNSPEC, NFTA_CHAIN_HOOK, NFTA_CHAIN_NAME,
    NFTA_CHAIN_POLICY, NFTA_CHAIN_TABLE, NFTA_CHAIN_TYPE, NFTA_HOOK_HOOKNUM, NFTA_HOOK_PRIORITY,
    NFTA_RULE_CHAIN, NFTA_RULE_EXPRESSIONS, NFTA_RULE_HANDLE, NFTA_RULE_TABLE, NFTA_SET_FLAGS,
    NFTA_SET_KEY_LEN, NFTA_SET_KEY_TYPE, NFTA_SET_NAME, NFTA_SET_TABLE, NFTA_TABLE_FLAGS,
    NFTA_TABLE_NAME, NLA_ALIGN, NLA_F_NESTED, NLA_F_NET_BYTEORDER, NLA_HDRLEN, NLA_TYPE_MASK,
    NLMSG_HDRLEN, NetlinkError, NfGenMsg, NftMessage, NftMsgBuilder, NftMsgType, NlAttr,
    NlAttrIter, NlMsgHdr, nla_align4, parse_nft_message,
};
pub use packet::{
    FiveTuple, IFNAMSIZ, IfName, IpAddr, IpPrefix, L4Proto, MAX_IPV6_EXT_HDRS, PacketError,
    ParsedPacket, TcpFlags, fold_checksum, internet_checksum, parse_ip_packet, sum_ones_complement,
    update_ipv4_header_checksum, update_l4_checksum,
};
pub use rpfilter::{RouteEntry, RouteTable, RpFilterMode, RpFilterResult, check_rpfilter};
pub use rules::{
    CYRENE_TAILSCALE_TCP_PORT, Chain, EvalTrace, EvalVerdict, Hook, IfPattern, IpSet,
    MAX_CHAIN_NAME, MAX_EVAL_STEPS, MAX_JUMP_DEPTH, Match, Policy, PortRange, RejectReason, Rule,
    Table, Verdict, build_cyrene_table, init_cyrene_table_in_place,
};
pub use vnet::{
    BridgeFdbEntry, CarrierState, DEFAULT_MTU, IF_FLAG_LOWER_UP, IF_FLAG_MULTICAST, IF_FLAG_NOARP,
    IF_FLAG_PROMISC, IF_FLAG_RUNNING, IF_FLAG_UP, IFF_MULTI_QUEUE, IFF_NO_PI, IFF_TAP, IFF_TUN,
    IFF_TUN_EXCL, IFF_VNET_HDR, MAX_MTU, MIN_MTU, TUN_FEATURES_SUPPORTED, TUNGETFEATURES,
    TUNGETIFF, TUNSETGROUP, TUNSETIFF, TUNSETOWNER, TUNSETPERSIST, TunConfig, VnetError, VnetIf,
    VnetKind, VnetTable, validate_mtu, validate_tunsetiff,
};
