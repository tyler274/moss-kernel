//! Pure-safe WireGuard wire-format message codecs.
//!
//! Layouts match the WireGuard protocol specification:
//! - Type `1`: Handshake Initiation (`148` bytes)
//! - Type `2`: Handshake Response (`92` bytes)
//! - Type `3`: Cookie Reply (`64` bytes)
//! - Type `4`: Transport Data (`16`-byte header + ciphertext + `16`-byte tag)

use crate::WgError;
use crate::crypto::{KEY_LEN, MAC_LEN, TAG_LEN, XNONCE_LEN};

/// WireGuard message type: handshake initiation.
pub const MSG_TYPE_HANDSHAKE_INIT: u32 = 1;
/// WireGuard message type: handshake response.
pub const MSG_TYPE_HANDSHAKE_RESP: u32 = 2;
/// WireGuard message type: cookie reply.
pub const MSG_TYPE_COOKIE_REPLY: u32 = 3;
/// WireGuard message type: transport data.
pub const MSG_TYPE_TRANSPORT_DATA: u32 = 4;

/// Exact encoded size of a Handshake Initiation message.
pub const HANDSHAKE_INIT_LEN: usize = 148;
/// Byte offset of `mac1` inside a Handshake Initiation message.
pub const HANDSHAKE_INIT_MAC1_OFFSET: usize = 116;
/// Exact encoded size of a Handshake Response message.
pub const HANDSHAKE_RESP_LEN: usize = 92;
/// Byte offset of `mac1` inside a Handshake Response message.
pub const HANDSHAKE_RESP_MAC1_OFFSET: usize = 60;
/// Exact encoded size of a Cookie Reply message.
pub const COOKIE_REPLY_LEN: usize = 64;
/// Exact encoded size of a Transport Data header.
pub const TRANSPORT_HEADER_LEN: usize = 16;
/// Minimum encoded size of a Transport Data packet (header + empty payload + tag).
pub const TRANSPORT_MIN_LEN: usize = TRANSPORT_HEADER_LEN + TAG_LEN;

/// Size of the encrypted static public key field (32 + 16 tag).
pub const ENC_STATIC_LEN: usize = KEY_LEN + TAG_LEN;
/// Size of the encrypted TAI64N timestamp field (12 + 16 tag).
pub const ENC_TIMESTAMP_LEN: usize = 12 + TAG_LEN;
/// Size of the encrypted cookie field (16 + 16 tag).
pub const ENC_COOKIE_LEN: usize = 16 + TAG_LEN;

/// Padding quantum required for WireGuard transport payloads.
pub const TRANSPORT_PAD_ALIGNMENT: usize = 16;

/// Decoded Handshake Initiation message (`type = 1`, `148` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeInitiation {
    /// Initiator's local session index.
    pub sender_index: u32,
    /// Initiator's unencrypted ephemeral public key.
    pub unencrypted_ephemeral: [u8; KEY_LEN],
    /// AEAD-encrypted initiator static public key (`32 + 16` bytes).
    pub encrypted_static: [u8; ENC_STATIC_LEN],
    /// AEAD-encrypted TAI64N timestamp (`12 + 16` bytes).
    pub encrypted_timestamp: [u8; ENC_TIMESTAMP_LEN],
    /// DoS mitigation `MAC1`.
    pub mac1: [u8; MAC_LEN],
    /// Cookie-bound `MAC2`.
    pub mac2: [u8; MAC_LEN],
}

impl HandshakeInitiation {
    /// Encodes this message into a 148-byte wire buffer.
    pub fn encode(&self) -> [u8; HANDSHAKE_INIT_LEN] {
        let mut out = [0u8; HANDSHAKE_INIT_LEN];
        out[0..4].copy_from_slice(&MSG_TYPE_HANDSHAKE_INIT.to_le_bytes());
        out[4..8].copy_from_slice(&self.sender_index.to_le_bytes());
        out[8..40].copy_from_slice(&self.unencrypted_ephemeral);
        out[40..88].copy_from_slice(&self.encrypted_static);
        out[88..116].copy_from_slice(&self.encrypted_timestamp);
        out[116..132].copy_from_slice(&self.mac1);
        out[132..148].copy_from_slice(&self.mac2);
        out
    }

    /// Decodes a 148-byte wire buffer, rejecting wrong length, type, or
    /// non-zero reserved bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, WgError> {
        if buf.len() != HANDSHAKE_INIT_LEN {
            return Err(WgError::InvalidLength);
        }
        let msg_type = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if msg_type != MSG_TYPE_HANDSHAKE_INIT {
            return Err(WgError::InvalidMessageType);
        }
        let sender_index = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let mut unencrypted_ephemeral = [0u8; KEY_LEN];
        unencrypted_ephemeral.copy_from_slice(&buf[8..40]);
        let mut encrypted_static = [0u8; ENC_STATIC_LEN];
        encrypted_static.copy_from_slice(&buf[40..88]);
        let mut encrypted_timestamp = [0u8; ENC_TIMESTAMP_LEN];
        encrypted_timestamp.copy_from_slice(&buf[88..116]);
        let mut mac1 = [0u8; MAC_LEN];
        mac1.copy_from_slice(&buf[116..132]);
        let mut mac2 = [0u8; MAC_LEN];
        mac2.copy_from_slice(&buf[132..148]);
        Ok(Self {
            sender_index,
            unencrypted_ephemeral,
            encrypted_static,
            encrypted_timestamp,
            mac1,
            mac2,
        })
    }
}

/// Decoded Handshake Response message (`type = 2`, `92` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeResponse {
    /// Responder's local session index.
    pub sender_index: u32,
    /// Initiator's session index echoed back.
    pub receiver_index: u32,
    /// Responder's unencrypted ephemeral public key.
    pub unencrypted_ephemeral: [u8; KEY_LEN],
    /// AEAD tag authenticating an empty plaintext (`16` bytes).
    pub encrypted_nothing: [u8; TAG_LEN],
    /// DoS mitigation `MAC1`.
    pub mac1: [u8; MAC_LEN],
    /// Cookie-bound `MAC2`.
    pub mac2: [u8; MAC_LEN],
}

impl HandshakeResponse {
    /// Encodes this message into a 92-byte wire buffer.
    pub fn encode(&self) -> [u8; HANDSHAKE_RESP_LEN] {
        let mut out = [0u8; HANDSHAKE_RESP_LEN];
        out[0..4].copy_from_slice(&MSG_TYPE_HANDSHAKE_RESP.to_le_bytes());
        out[4..8].copy_from_slice(&self.sender_index.to_le_bytes());
        out[8..12].copy_from_slice(&self.receiver_index.to_le_bytes());
        out[12..44].copy_from_slice(&self.unencrypted_ephemeral);
        out[44..60].copy_from_slice(&self.encrypted_nothing);
        out[60..76].copy_from_slice(&self.mac1);
        out[76..92].copy_from_slice(&self.mac2);
        out
    }

    /// Decodes a 92-byte wire buffer, rejecting wrong length, type, or
    /// non-zero reserved bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, WgError> {
        if buf.len() != HANDSHAKE_RESP_LEN {
            return Err(WgError::InvalidLength);
        }
        let msg_type = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if msg_type != MSG_TYPE_HANDSHAKE_RESP {
            return Err(WgError::InvalidMessageType);
        }
        let sender_index = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let receiver_index = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let mut unencrypted_ephemeral = [0u8; KEY_LEN];
        unencrypted_ephemeral.copy_from_slice(&buf[12..44]);
        let mut encrypted_nothing = [0u8; TAG_LEN];
        encrypted_nothing.copy_from_slice(&buf[44..60]);
        let mut mac1 = [0u8; MAC_LEN];
        mac1.copy_from_slice(&buf[60..76]);
        let mut mac2 = [0u8; MAC_LEN];
        mac2.copy_from_slice(&buf[76..92]);
        Ok(Self {
            sender_index,
            receiver_index,
            unencrypted_ephemeral,
            encrypted_nothing,
            mac1,
            mac2,
        })
    }
}

/// Decoded Cookie Reply message (`type = 3`, `64` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieReply {
    /// Receiver's sender index from the triggering handshake message.
    pub receiver_index: u32,
    /// 24-byte random XChaCha20-Poly1305 nonce.
    pub nonce: [u8; XNONCE_LEN],
    /// Encrypted 16-byte cookie plus 16-byte tag.
    pub encrypted_cookie: [u8; ENC_COOKIE_LEN],
}

impl CookieReply {
    /// Encodes this message into a 64-byte wire buffer.
    pub fn encode(&self) -> [u8; COOKIE_REPLY_LEN] {
        let mut out = [0u8; COOKIE_REPLY_LEN];
        out[0..4].copy_from_slice(&MSG_TYPE_COOKIE_REPLY.to_le_bytes());
        out[4..8].copy_from_slice(&self.receiver_index.to_le_bytes());
        out[8..32].copy_from_slice(&self.nonce);
        out[32..64].copy_from_slice(&self.encrypted_cookie);
        out
    }

    /// Decodes a 64-byte wire buffer, rejecting wrong length, type, or
    /// non-zero reserved bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, WgError> {
        if buf.len() != COOKIE_REPLY_LEN {
            return Err(WgError::InvalidLength);
        }
        let msg_type = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if msg_type != MSG_TYPE_COOKIE_REPLY {
            return Err(WgError::InvalidMessageType);
        }
        let receiver_index = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let mut nonce = [0u8; XNONCE_LEN];
        nonce.copy_from_slice(&buf[8..32]);
        let mut encrypted_cookie = [0u8; ENC_COOKIE_LEN];
        encrypted_cookie.copy_from_slice(&buf[32..64]);
        Ok(Self {
            receiver_index,
            nonce,
            encrypted_cookie,
        })
    }
}

/// Decoded Transport Data header (`type = 4`, `16` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportHeader {
    /// Receiver's local session index.
    pub receiver_index: u32,
    /// Per-session monotonic packet counter (nonce).
    pub counter: u64,
}

impl TransportHeader {
    /// Encodes the 16-byte transport header.
    pub fn encode(&self) -> [u8; TRANSPORT_HEADER_LEN] {
        let mut out = [0u8; TRANSPORT_HEADER_LEN];
        out[0..4].copy_from_slice(&MSG_TYPE_TRANSPORT_DATA.to_le_bytes());
        out[4..8].copy_from_slice(&self.receiver_index.to_le_bytes());
        out[8..16].copy_from_slice(&self.counter.to_le_bytes());
        out
    }

    /// Decodes a transport header from a full transport packet buffer (must be
    /// at least [`TRANSPORT_MIN_LEN`] bytes so the AEAD tag is present).
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), WgError> {
        if buf.len() < TRANSPORT_MIN_LEN {
            return Err(WgError::InvalidLength);
        }
        let msg_type = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if msg_type != MSG_TYPE_TRANSPORT_DATA {
            return Err(WgError::InvalidMessageType);
        }
        let receiver_index = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let counter = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        Ok((
            Self {
                receiver_index,
                counter,
            },
            &buf[TRANSPORT_HEADER_LEN..],
        ))
    }
}

/// Computes the 16-byte aligned padded plaintext length capped at `mtu`.
pub fn pad_transport_len(len: usize, mtu: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let rem = len % TRANSPORT_PAD_ALIGNMENT;
    let padded = if rem == 0 {
        len
    } else {
        len.saturating_add(TRANSPORT_PAD_ALIGNMENT - rem)
    };
    if mtu > 0 && padded > mtu { mtu } else { padded }
}

/// Identifies the WireGuard message type from the first 4 bytes of a packet.
pub fn peek_message_type(buf: &[u8]) -> Result<u32, WgError> {
    if buf.len() < 4 {
        return Err(WgError::InvalidLength);
    }
    let ty = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    match ty {
        MSG_TYPE_HANDSHAKE_INIT
        | MSG_TYPE_HANDSHAKE_RESP
        | MSG_TYPE_COOKIE_REPLY
        | MSG_TYPE_TRANSPORT_DATA => Ok(ty),
        _ => Err(WgError::InvalidMessageType),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_message_types() {
        let init = HandshakeInitiation {
            sender_index: 0x1122_3344,
            unencrypted_ephemeral: [1; KEY_LEN],
            encrypted_static: [2; ENC_STATIC_LEN],
            encrypted_timestamp: [3; ENC_TIMESTAMP_LEN],
            mac1: [4; MAC_LEN],
            mac2: [5; MAC_LEN],
        };
        let bytes = init.encode();
        assert_eq!(peek_message_type(&bytes), Ok(MSG_TYPE_HANDSHAKE_INIT));
        assert_eq!(HandshakeInitiation::decode(&bytes), Ok(init));

        let resp = HandshakeResponse {
            sender_index: 0x55,
            receiver_index: 0x1122_3344,
            unencrypted_ephemeral: [6; KEY_LEN],
            encrypted_nothing: [7; TAG_LEN],
            mac1: [8; MAC_LEN],
            mac2: [9; MAC_LEN],
        };
        let rbytes = resp.encode();
        assert_eq!(peek_message_type(&rbytes), Ok(MSG_TYPE_HANDSHAKE_RESP));
        assert_eq!(HandshakeResponse::decode(&rbytes), Ok(resp));

        let cookie = CookieReply {
            receiver_index: 0x99,
            nonce: [10; XNONCE_LEN],
            encrypted_cookie: [11; ENC_COOKIE_LEN],
        };
        let cbytes = cookie.encode();
        assert_eq!(peek_message_type(&cbytes), Ok(MSG_TYPE_COOKIE_REPLY));
        assert_eq!(CookieReply::decode(&cbytes), Ok(cookie));

        let hdr = TransportHeader {
            receiver_index: 0x77,
            counter: 42,
        };
        let mut pkt = [0u8; TRANSPORT_HEADER_LEN + TAG_LEN + 4];
        pkt[..TRANSPORT_HEADER_LEN].copy_from_slice(&hdr.encode());
        let (decoded, payload) = TransportHeader::decode(&pkt).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(payload.len(), TAG_LEN + 4);
    }

    #[test]
    fn rejects_reserved_bits_and_short_buffers() {
        let mut bad = [0u8; HANDSHAKE_INIT_LEN];
        bad[0] = MSG_TYPE_HANDSHAKE_INIT as u8;
        bad[1] = 1; // Non-zero reserved byte.
        assert_eq!(
            HandshakeInitiation::decode(&bad),
            Err(WgError::InvalidMessageType)
        );
        assert_eq!(
            TransportHeader::decode(&[4, 0, 0, 0, 0, 0, 0, 0]),
            Err(WgError::InvalidLength)
        );
        assert_eq!(pad_transport_len(0, 1420), 0);
        assert_eq!(pad_transport_len(1, 1420), 16);
        assert_eq!(pad_transport_len(16, 1420), 16);
        assert_eq!(pad_transport_len(1415, 1420), 1420);
    }
}
