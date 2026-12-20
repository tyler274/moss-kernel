//! Pure-safe `#![no_std]` WireGuard protocol core for Moss:
//! - `Noise_IKpsk2` handshake state machine, key-slot rotation, and rekey /
//!   keepalive timers (`noise`),
//! - Stateless cookie `MAC1` / `MAC2` DoS mitigation and token-bucket rate
//!   limiting (`cookie`),
//! - RFC 6479 64-bit sliding anti-replay window (`replay`),
//! - Dual-stack IPv4 / IPv6 `AllowedIPs` compressed radix trie with
//!   longest-prefix match (`allowed_ips`),
//! - Explicit key zeroization on drop and pluggable crypto trait (`crypto`),
//! - WireGuard wire-format message codecs (`wire`),
//! - Generic Netlink (`genetlink`) WireGuard family, `RTNETLINK` `wg*` link
//!   attribute codecs, and `tailscale0` coexistence metadata (`netlink`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod allowed_ips;
pub mod cookie;
pub mod crypto;
pub mod netlink;
pub mod noise;
pub mod replay;
pub mod rfc_crypto;
pub mod wire;

#[cfg(kani)]
mod kani_proofs;

pub use allowed_ips::{
    AllowedIps, DEFAULT_MAX_ALLOWED_IPS, IpAddr, IpPrefix, PeerId, StackAllowedIpsV4,
};
pub use cookie::{
    COOKIE_LIFETIME_SECS, COOKIE_SECRET_ROTATION_SECS, CookieCheckResult, CookieChecker,
    DEFAULT_UNDER_LOAD_THRESHOLD, HandshakeRateLimiter, LABEL_COOKIE, LABEL_MAC1, PeerCookieState,
    derive_cookie_keys, is_under_load,
};
pub use crypto::{
    COOKIE_LEN, ChainingKey, CookieKey, DeterministicTestCrypto, HASH_LEN, KEY_LEN, Keypair,
    MAC_LEN, PresharedKey, PrivateKey, PublicKey, SecretBytes, SymmetricKey, TAG_LEN,
    TIMESTAMP_LEN, Tai64n, WireGuardCrypto, XNONCE_LEN, aead_open_strict, ct_eq, xaead_open_strict,
    zeroize_bytes,
};
pub use netlink::{
    AF_INET, AF_INET6, AF_NETLINK, CTRL_ATTR_FAMILY_ID, CTRL_ATTR_FAMILY_NAME, CTRL_ATTR_VERSION,
    CTRL_CMD_GETFAMILY, CYRENE_CONTROL_TCP_PORT, CoexistenceStatus, DEFAULT_WG_MTU, GENL_ID_CTRL,
    GenlHeader, IFLA_IFNAME, IFLA_INFO_DATA, IFLA_INFO_KIND, IFLA_LINKINFO, IFLA_MTU,
    MAX_IFNAME_LEN, NETLINK_GENERIC, NLA_F_NESTED, NLA_F_NET_BYTEORDER, NLA_HDR_LEN, NLA_TYPE_MASK,
    NLM_F_ACK, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, NLMSG_HDR_LEN, NlAttr, NlAttrIter,
    NlAttrWriter, NlMsgHeader, TAILSCALE_DEFAULT_FWMARK, TAILSCALE_DEFAULT_MTU,
    TAILSCALE_DEFAULT_PORT, TAILSCALE_DEFAULT_ROUTE_TABLE, TAILSCALE_IFNAME, TailscaleCoexistence,
    WG_CMD_GET_DEVICE, WG_CMD_SET_DEVICE, WG_GENL_FAMILY_ID, WG_GENL_NAME, WG_GENL_VERSION,
    WG_LINK_KIND, WGALLOWEDIP_A_CIDR_MASK, WGALLOWEDIP_A_FAMILY, WGALLOWEDIP_A_IPADDR,
    WGDEVICE_A_FLAGS, WGDEVICE_A_FWMARK, WGDEVICE_A_IFINDEX, WGDEVICE_A_IFNAME,
    WGDEVICE_A_LISTEN_PORT, WGDEVICE_A_PEERS, WGDEVICE_A_PRIVATE_KEY, WGDEVICE_A_PUBLIC_KEY,
    WGDEVICE_F_REPLACE_PEERS, WGPEER_A_ALLOWEDIPS, WGPEER_A_ENDPOINT, WGPEER_A_FLAGS,
    WGPEER_A_LAST_HANDSHAKE_TIME, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, WGPEER_A_PRESHARED_KEY,
    WGPEER_A_PROTOCOL_VERSION, WGPEER_A_PUBLIC_KEY, WGPEER_A_RX_BYTES, WGPEER_A_TX_BYTES,
    WGPEER_F_REMOVE_ME, WGPEER_F_REPLACE_ALLOWEDIPS, WGPEER_F_UPDATE_ONLY, WgDeviceConfig,
    WgEndpoint, WgLinkInfo, WgPeerConfig, decode_ctrl_getfamily_name, decode_genl_device_cmd,
    decode_rtnetlink_linkinfo, encode_ctrl_family_reply, encode_genl_device_cmd, encode_genl_nlmsg,
    encode_nlmsg_error, encode_rtnetlink_linkinfo, is_wg_ifname, nla_align,
};
pub use noise::{
    HandshakeEvent, HandshakePhase, HandshakeState, HandshakeTimers, KEEPALIVE_TIMEOUT_SECS,
    KeySlotManager, MAX_HANDSHAKE_INITIATIONS_PER_ATTEMPT, NOISE_CONSTRUCTION, NOISE_IDENTIFIER,
    REJECT_AFTER_TIME_SECS, REKEY_AFTER_MESSAGES, REKEY_AFTER_TIME_SECS, REKEY_ATTEMPT_TIME_SECS,
    REKEY_TIMEOUT_SECS, SessionKeypair, TimerAction, can_transition, step_phase,
};
pub use replay::{REPLAY_WINDOW_BITS, ReplayError, ReplayWindow};
pub use rfc_crypto::{
    Blake2s, RealWireGuardCrypto, X25519_BASEPOINT, blake2s_128_mac, blake2s_256, blake2s_256_2,
    chacha20_block, chacha20_poly1305_open, chacha20_poly1305_seal, clamp_x25519_scalar, hchacha20,
    hmac_blake2s, poly1305_mac, x25519_dh, x25519_raw, xchacha20_poly1305_open,
    xchacha20_poly1305_seal,
};
pub use wire::{
    COOKIE_REPLY_LEN, CookieReply, ENC_COOKIE_LEN, ENC_STATIC_LEN, ENC_TIMESTAMP_LEN,
    HANDSHAKE_INIT_LEN, HANDSHAKE_INIT_MAC1_OFFSET, HANDSHAKE_RESP_LEN, HANDSHAKE_RESP_MAC1_OFFSET,
    HandshakeInitiation, HandshakeResponse, MSG_TYPE_COOKIE_REPLY, MSG_TYPE_HANDSHAKE_INIT,
    MSG_TYPE_HANDSHAKE_RESP, MSG_TYPE_TRANSPORT_DATA, TRANSPORT_HEADER_LEN, TRANSPORT_MIN_LEN,
    TRANSPORT_PAD_ALIGNMENT, TransportHeader, pad_transport_len, peek_message_type,
};

/// Errors produced by `libkernel-net-wg` codecs, validation, and state machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WgError {
    /// Input or message length did not match protocol framing requirements.
    InvalidLength,
    /// Caller-supplied output buffer was too small.
    BufferTooSmall,
    /// Unknown message type or non-zero reserved header bytes.
    InvalidMessageType,
    /// Public or Diffie-Hellman key was invalid (for example, all zeros).
    InvalidKey,
    /// AEAD authentication, peer identity check, or cookie decryption failed.
    AuthFailed,
    /// Packet counter or handshake timestamp failed replay checks.
    ReplayRejected,
    /// Transport keypair exceeded `REJECT-AFTER-TIME` or `REJECT-AFTER-MESSAGES`.
    KeyExpired,
    /// Referenced local session index was not found.
    UnknownIndex,
    /// Operation is illegal in the current handshake phase.
    InvalidState,
    /// Handshake initiation retries exceeded `REKEY-ATTEMPT-TIME`.
    RetryExhausted,
    /// CIDR prefix length exceeded address width (`32` / `128`).
    InvalidPrefix,
    /// Configured `AllowedIPs` quota would be exceeded.
    QuotaExceeded,
    /// Malformed netlink header, length, family, or attribute payload.
    InvalidNetlink,
    /// Invalid Linux interface name.
    InvalidIfname,
}
