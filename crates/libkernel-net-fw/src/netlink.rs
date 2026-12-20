//! `NFNL_SUBSYS_NFTABLES` netlink wire codec and bounds-checked parser.

/// Size of `struct nlmsghdr` in bytes.
pub const NLMSG_HDRLEN: usize = 16;
/// Size of `struct nfgenmsg` in bytes.
pub const NFGENMSG_LEN: usize = 4;
/// Size of `struct nlattr` header in bytes.
pub const NLA_HDRLEN: usize = 4;
/// Alignment unit for netlink messages and attributes.
pub const NLA_ALIGN: usize = 4;

/// Netlink subsystem ID for `nftables` (`NFNL_SUBSYS_NFTABLES`).
pub const NFNL_SUBSYS_NFTABLES: u8 = 10;
/// Netlink subsystem ID for generic batch framing (`NFNL_SUBSYS_NONE`).
pub const NFNL_SUBSYS_NONE: u8 = 0;

/// Netfilter batch begin message type (`NFNL_MSG_BATCH_BEGIN = 0x10`).
pub const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
/// Netfilter batch end message type (`NFNL_MSG_BATCH_END = 0x11`).
pub const NFNL_MSG_BATCH_END: u16 = 0x11;

/// `nlattr` flag indicating nested attributes.
pub const NLA_F_NESTED: u16 = 1 << 15;
/// `nlattr` flag indicating network byte order payload.
pub const NLA_F_NET_BYTEORDER: u16 = 1 << 14;
/// Mask extracting the raw attribute type ID.
pub const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | NLA_F_NET_BYTEORDER);

/// Netfilter protocol families (`NFPROTO_*`).
pub const NFPROTO_UNSPEC: u8 = 0;
/// Combined IPv4/IPv6 inet family.
pub const NFPROTO_INET: u8 = 1;
/// IPv4 family.
pub const NFPROTO_IPV4: u8 = 2;
/// IPv6 family.
pub const NFPROTO_IPV6: u8 = 10;

/// `NFTA_TABLE_NAME` attribute type.
pub const NFTA_TABLE_NAME: u16 = 1;
/// `NFTA_TABLE_FLAGS` attribute type.
pub const NFTA_TABLE_FLAGS: u16 = 2;

/// `NFTA_CHAIN_TABLE` attribute type.
pub const NFTA_CHAIN_TABLE: u16 = 1;
/// `NFTA_CHAIN_NAME` attribute type.
pub const NFTA_CHAIN_NAME: u16 = 3;
/// `NFTA_CHAIN_HOOK` nested attribute type.
pub const NFTA_CHAIN_HOOK: u16 = 4;
/// `NFTA_CHAIN_POLICY` attribute type.
pub const NFTA_CHAIN_POLICY: u16 = 5;
/// `NFTA_CHAIN_TYPE` attribute type.
pub const NFTA_CHAIN_TYPE: u16 = 7;

/// `NFTA_HOOK_HOOKNUM` attribute type (inside `NFTA_CHAIN_HOOK`).
pub const NFTA_HOOK_HOOKNUM: u16 = 1;
/// `NFTA_HOOK_PRIORITY` attribute type (inside `NFTA_CHAIN_HOOK`).
pub const NFTA_HOOK_PRIORITY: u16 = 2;

/// `NFTA_RULE_TABLE` attribute type.
pub const NFTA_RULE_TABLE: u16 = 1;
/// `NFTA_RULE_CHAIN` attribute type.
pub const NFTA_RULE_CHAIN: u16 = 2;
/// `NFTA_RULE_HANDLE` attribute type.
pub const NFTA_RULE_HANDLE: u16 = 3;
/// `NFTA_RULE_EXPRESSIONS` nested attribute type.
pub const NFTA_RULE_EXPRESSIONS: u16 = 4;

/// `NFTA_SET_TABLE` attribute type.
pub const NFTA_SET_TABLE: u16 = 1;
/// `NFTA_SET_NAME` attribute type.
pub const NFTA_SET_NAME: u16 = 2;
/// `NFTA_SET_FLAGS` attribute type.
pub const NFTA_SET_FLAGS: u16 = 3;
/// `NFTA_SET_KEY_TYPE` attribute type.
pub const NFTA_SET_KEY_TYPE: u16 = 4;
/// `NFTA_SET_KEY_LEN` attribute type.
pub const NFTA_SET_KEY_LEN: u16 = 5;

/// `nftables` netlink message command IDs (`enum nf_tables_msg_types`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NftMsgType {
    /// `NFT_MSG_NEWTABLE` (`0`).
    NewTable = 0,
    /// `NFT_MSG_GETTABLE` (`1`).
    GetTable = 1,
    /// `NFT_MSG_DELTABLE` (`2`).
    DelTable = 2,
    /// `NFT_MSG_NEWCHAIN` (`3`).
    NewChain = 3,
    /// `NFT_MSG_GETCHAIN` (`4`).
    GetChain = 4,
    /// `NFT_MSG_DELCHAIN` (`5`).
    DelChain = 5,
    /// `NFT_MSG_NEWRULE` (`6`).
    NewRule = 6,
    /// `NFT_MSG_GETRULE` (`7`).
    GetRule = 7,
    /// `NFT_MSG_DELRULE` (`8`).
    DelRule = 8,
    /// `NFT_MSG_NEWSET` (`9`).
    NewSet = 9,
    /// `NFT_MSG_GETSET` (`10`).
    GetSet = 10,
    /// `NFT_MSG_DELSET` (`11`).
    DelSet = 11,
    /// `NFT_MSG_NEWSETELEM` (`12`).
    NewSetElem = 12,
    /// `NFT_MSG_GETSETELEM` (`13`).
    GetSetElem = 13,
    /// `NFT_MSG_DELSETELEM` (`14`).
    DelSetElem = 14,
}

impl NftMsgType {
    /// Converts a raw message ID (low byte of `nlmsg_type`) into [`NftMsgType`].
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::NewTable),
            1 => Some(Self::GetTable),
            2 => Some(Self::DelTable),
            3 => Some(Self::NewChain),
            4 => Some(Self::GetChain),
            5 => Some(Self::DelChain),
            6 => Some(Self::NewRule),
            7 => Some(Self::GetRule),
            8 => Some(Self::DelRule),
            9 => Some(Self::NewSet),
            10 => Some(Self::GetSet),
            11 => Some(Self::DelSet),
            12 => Some(Self::NewSetElem),
            13 => Some(Self::GetSetElem),
            14 => Some(Self::DelSetElem),
            _ => None,
        }
    }

    /// Combines `NFNL_SUBSYS_NFTABLES` and `self` into the wire `nlmsg_type`.
    #[inline]
    pub const fn nlmsg_type(self) -> u16 {
        ((NFNL_SUBSYS_NFTABLES as u16) << 8) | (self as u16)
    }
}

/// Errors produced when decoding or encoding `NFNL_SUBSYS_NFTABLES` messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetlinkError {
    /// Input buffer is shorter than the header or declared length.
    Truncated,
    /// `nlmsg_len` is smaller than header length or exceeds buffer bounds.
    InvalidLength,
    /// Subsystem ID is not `NFNL_SUBSYS_NFTABLES` (or batch framing where applicable).
    WrongSubsystem,
    /// Unknown `NFT_MSG_*` command ID.
    UnknownMsgType,
    /// `nla_len` is smaller than [`NLA_HDRLEN`] or exceeds remaining attribute bytes.
    InvalidAttrLength,
    /// Missing required netlink attribute for this message.
    MissingAttr,
    /// Output buffer does not have enough remaining capacity.
    BufferTooSmall,
    /// Arithmetic overflow when computing aligned lengths.
    LengthOverflow,
}

/// Rounds `len` up to a 4-byte boundary without overflowing.
#[inline]
pub const fn nla_align4(len: usize) -> Result<usize, NetlinkError> {
    match len.checked_add(NLA_ALIGN - 1) {
        Some(v) => Ok(v & !(NLA_ALIGN - 1)),
        None => Err(NetlinkError::LengthOverflow),
    }
}

/// Parsed `struct nlmsghdr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NlMsgHdr {
    /// Total message length including header.
    pub len: u32,
    /// `(subsystem << 8) | msg_type`.
    pub msg_type: u16,
    /// Netlink request flags (`NLM_F_*`).
    pub flags: u16,
    /// Sequence number.
    pub seq: u32,
    /// Sender port ID.
    pub pid: u32,
}

impl NlMsgHdr {
    /// Parses a `struct nlmsghdr` from the start of `buf` (little-endian host order).
    pub fn parse(buf: &[u8]) -> Result<Self, NetlinkError> {
        if buf.len() < NLMSG_HDRLEN {
            return Err(NetlinkError::Truncated);
        }
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        let flags = u16::from_ne_bytes([buf[6], buf[7]]);
        let seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let pid = u32::from_ne_bytes([buf[12], buf[13], buf[14], buf[15]]);
        if (len as usize) < NLMSG_HDRLEN || (len as usize) > buf.len() {
            return Err(NetlinkError::InvalidLength);
        }
        Ok(Self {
            len,
            msg_type,
            flags,
            seq,
            pid,
        })
    }

    /// Encodes `self` into the first 16 bytes of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), NetlinkError> {
        if out.len() < NLMSG_HDRLEN {
            return Err(NetlinkError::BufferTooSmall);
        }
        out[0..4].copy_from_slice(&self.len.to_ne_bytes());
        out[4..6].copy_from_slice(&self.msg_type.to_ne_bytes());
        out[6..8].copy_from_slice(&self.flags.to_ne_bytes());
        out[8..12].copy_from_slice(&self.seq.to_ne_bytes());
        out[12..16].copy_from_slice(&self.pid.to_ne_bytes());
        Ok(())
    }

    /// Extracts the netlink subsystem ID (`msg_type >> 8`).
    #[inline]
    pub const fn subsystem(self) -> u8 {
        (self.msg_type >> 8) as u8
    }

    /// Extracts the subsystem-local command ID (`msg_type & 0xFF`).
    #[inline]
    pub const fn cmd(self) -> u8 {
        (self.msg_type & 0xFF) as u8
    }
}

/// Parsed `struct nfgenmsg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NfGenMsg {
    /// Netfilter protocol family (`NFPROTO_*`).
    pub family: u8,
    /// Protocol version (`NFNETLINK_V0 = 0`).
    pub version: u8,
    /// Resource ID (big-endian on wire).
    pub res_id: u16,
}

impl NfGenMsg {
    /// Parses a `struct nfgenmsg` from `buf`.
    pub fn parse(buf: &[u8]) -> Result<Self, NetlinkError> {
        if buf.len() < NFGENMSG_LEN {
            return Err(NetlinkError::Truncated);
        }
        Ok(Self {
            family: buf[0],
            version: buf[1],
            res_id: u16::from_be_bytes([buf[2], buf[3]]),
        })
    }

    /// Encodes `self` into the first 4 bytes of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), NetlinkError> {
        if out.len() < NFGENMSG_LEN {
            return Err(NetlinkError::BufferTooSmall);
        }
        out[0] = self.family;
        out[1] = self.version;
        out[2..4].copy_from_slice(&self.res_id.to_be_bytes());
        Ok(())
    }
}

/// A single validated netlink attribute (`struct nlattr` + payload slice).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NlAttr<'a> {
    /// Raw `nla_type` field including flags.
    pub raw_type: u16,
    /// Attribute payload bytes (excluding padding).
    pub payload: &'a [u8],
}

impl<'a> NlAttr<'a> {
    /// Returns the attribute type ID with `NLA_F_*` flags masked off.
    #[inline]
    pub const fn attr_type(&self) -> u16 {
        self.raw_type & NLA_TYPE_MASK
    }

    /// Returns `true` if `NLA_F_NESTED` is set.
    #[inline]
    pub const fn is_nested(&self) -> bool {
        (self.raw_type & NLA_F_NESTED) != 0
    }

    /// Interprets the payload as a big-endian `u32`.
    pub fn as_be_u32(&self) -> Result<u32, NetlinkError> {
        if self.payload.len() < 4 {
            return Err(NetlinkError::InvalidAttrLength);
        }
        Ok(u32::from_be_bytes([
            self.payload[0],
            self.payload[1],
            self.payload[2],
            self.payload[3],
        ]))
    }

    /// Interprets the payload as a big-endian `u64`.
    pub fn as_be_u64(&self) -> Result<u64, NetlinkError> {
        if self.payload.len() < 8 {
            return Err(NetlinkError::InvalidAttrLength);
        }
        Ok(u64::from_be_bytes([
            self.payload[0],
            self.payload[1],
            self.payload[2],
            self.payload[3],
            self.payload[4],
            self.payload[5],
            self.payload[6],
            self.payload[7],
        ]))
    }

    /// Strips a single trailing NUL byte (if present) for C-string attributes.
    pub fn as_cstr_bytes(&self) -> &'a [u8] {
        if let Some(stripped) = self.payload.strip_suffix(&[0]) {
            stripped
        } else {
            self.payload
        }
    }
}

/// Bounds-checked, strictly terminating iterator over `nlattr` entries.
#[derive(Debug, Clone)]
pub struct NlAttrIter<'a> {
    rest: &'a [u8],
}

impl<'a> NlAttrIter<'a> {
    /// Creates an attribute iterator over `bytes`.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }
}

impl<'a> Iterator for NlAttrIter<'a> {
    type Item = Result<NlAttr<'a>, NetlinkError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        if self.rest.len() < NLA_HDRLEN {
            self.rest = &[];
            return Some(Err(NetlinkError::InvalidAttrLength));
        }
        let nla_len = u16::from_ne_bytes([self.rest[0], self.rest[1]]) as usize;
        let raw_type = u16::from_ne_bytes([self.rest[2], self.rest[3]]);
        if nla_len < NLA_HDRLEN || nla_len > self.rest.len() {
            self.rest = &[];
            return Some(Err(NetlinkError::InvalidAttrLength));
        }
        let aligned = match nla_align4(nla_len) {
            Ok(a) => a,
            Err(e) => {
                self.rest = &[];
                return Some(Err(e));
            }
        };
        let payload = &self.rest[NLA_HDRLEN..nla_len];
        if aligned >= self.rest.len() {
            self.rest = &[];
        } else {
            self.rest = &self.rest[aligned..];
        }
        Some(Ok(NlAttr { raw_type, payload }))
    }
}

/// Structured decoded `NFNL_SUBSYS_NFTABLES` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NftMessage<'a> {
    /// Outer netlink header.
    pub nlmsg: NlMsgHdr,
    /// Netfilter generic header.
    pub nfgen: NfGenMsg,
    /// Decoded `NFT_MSG_*` command type.
    pub msg_type: NftMsgType,
    /// Table name attribute (`NFTA_TABLE_NAME` / `NFTA_*_TABLE`).
    pub table_name: Option<&'a [u8]>,
    /// Chain name attribute (`NFTA_CHAIN_NAME` / `NFTA_RULE_CHAIN`).
    pub chain_name: Option<&'a [u8]>,
    /// Set name attribute (`NFTA_SET_NAME`).
    pub set_name: Option<&'a [u8]>,
    /// Hook number from nested `NFTA_CHAIN_HOOK / NFTA_HOOK_HOOKNUM`.
    pub hook_num: Option<u32>,
    /// Hook priority from nested `NFTA_CHAIN_HOOK / NFTA_HOOK_PRIORITY`.
    pub hook_priority: Option<i32>,
    /// Chain policy (`NF_DROP = 0`, `NF_ACCEPT = 1`).
    pub chain_policy: Option<u32>,
    /// Rule handle (`NFTA_RULE_HANDLE`).
    pub rule_handle: Option<u64>,
    /// Table or set flags (`NFTA_TABLE_FLAGS` / `NFTA_SET_FLAGS`).
    pub flags: Option<u32>,
    /// Raw attribute payload slice.
    pub attrs: &'a [u8],
}

/// Parses and validates a single `NFNL_SUBSYS_NFTABLES` message from `buf`.
pub fn parse_nft_message(buf: &[u8]) -> Result<NftMessage<'_>, NetlinkError> {
    let nlmsg = NlMsgHdr::parse(buf)?;
    if nlmsg.subsystem() != NFNL_SUBSYS_NFTABLES {
        return Err(NetlinkError::WrongSubsystem);
    }
    let msg_type = NftMsgType::from_u8(nlmsg.cmd()).ok_or(NetlinkError::UnknownMsgType)?;
    let msg_end = nlmsg.len as usize;
    if msg_end < NLMSG_HDRLEN + NFGENMSG_LEN {
        return Err(NetlinkError::Truncated);
    }
    let nfgen = NfGenMsg::parse(&buf[NLMSG_HDRLEN..NLMSG_HDRLEN + NFGENMSG_LEN])?;
    let attrs = &buf[NLMSG_HDRLEN + NFGENMSG_LEN..msg_end];

    let mut table_name = None;
    let mut chain_name = None;
    let mut set_name = None;
    let mut hook_num = None;
    let mut hook_priority = None;
    let mut chain_policy = None;
    let mut rule_handle = None;
    let mut flags = None;

    for attr_res in NlAttrIter::new(attrs) {
        let attr = attr_res?;
        let atype = attr.attr_type();
        match msg_type {
            NftMsgType::NewTable | NftMsgType::GetTable | NftMsgType::DelTable => match atype {
                NFTA_TABLE_NAME => table_name = Some(attr.as_cstr_bytes()),
                NFTA_TABLE_FLAGS => flags = Some(attr.as_be_u32()?),
                _ => {}
            },
            NftMsgType::NewChain | NftMsgType::GetChain | NftMsgType::DelChain => match atype {
                NFTA_CHAIN_TABLE => table_name = Some(attr.as_cstr_bytes()),
                NFTA_CHAIN_NAME => chain_name = Some(attr.as_cstr_bytes()),
                NFTA_CHAIN_POLICY => chain_policy = Some(attr.as_be_u32()?),
                NFTA_CHAIN_HOOK => {
                    for sub_res in NlAttrIter::new(attr.payload) {
                        let sub = sub_res?;
                        match sub.attr_type() {
                            NFTA_HOOK_HOOKNUM => hook_num = Some(sub.as_be_u32()?),
                            NFTA_HOOK_PRIORITY => hook_priority = Some(sub.as_be_u32()? as i32),
                            _ => {}
                        }
                    }
                }
                _ => {}
            },
            NftMsgType::NewRule | NftMsgType::GetRule | NftMsgType::DelRule => match atype {
                NFTA_RULE_TABLE => table_name = Some(attr.as_cstr_bytes()),
                NFTA_RULE_CHAIN => chain_name = Some(attr.as_cstr_bytes()),
                NFTA_RULE_HANDLE => rule_handle = Some(attr.as_be_u64()?),
                _ => {}
            },
            NftMsgType::NewSet
            | NftMsgType::GetSet
            | NftMsgType::DelSet
            | NftMsgType::NewSetElem
            | NftMsgType::GetSetElem
            | NftMsgType::DelSetElem => match atype {
                NFTA_SET_TABLE => table_name = Some(attr.as_cstr_bytes()),
                NFTA_SET_NAME => set_name = Some(attr.as_cstr_bytes()),
                NFTA_SET_FLAGS => flags = Some(attr.as_be_u32()?),
                _ => {}
            },
        }
    }

    Ok(NftMessage {
        nlmsg,
        nfgen,
        msg_type,
        table_name,
        chain_name,
        set_name,
        hook_num,
        hook_priority,
        chain_policy,
        rule_handle,
        flags,
        attrs,
    })
}

/// Bounds-checked encoder for `NFNL_SUBSYS_NFTABLES` wire messages.
pub struct NftMsgBuilder<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> NftMsgBuilder<'a> {
    /// Initializes a builder starting with `nlmsghdr` and `nfgenmsg`.
    pub fn start(
        buf: &'a mut [u8],
        msg_type: NftMsgType,
        family: u8,
        nlmsg_flags: u16,
        seq: u32,
        pid: u32,
    ) -> Result<Self, NetlinkError> {
        if buf.len() < NLMSG_HDRLEN + NFGENMSG_LEN {
            return Err(NetlinkError::BufferTooSmall);
        }
        let hdr = NlMsgHdr {
            len: (NLMSG_HDRLEN + NFGENMSG_LEN) as u32,
            msg_type: msg_type.nlmsg_type(),
            flags: nlmsg_flags,
            seq,
            pid,
        };
        hdr.encode(buf)?;
        let nfgen = NfGenMsg {
            family,
            version: 0,
            res_id: 0,
        };
        nfgen.encode(&mut buf[NLMSG_HDRLEN..])?;
        Ok(Self {
            buf,
            pos: NLMSG_HDRLEN + NFGENMSG_LEN,
        })
    }

    /// Appends a raw attribute with 4-byte alignment padding.
    pub fn put_attr(&mut self, raw_type: u16, payload: &[u8]) -> Result<(), NetlinkError> {
        let nla_len = NLA_HDRLEN
            .checked_add(payload.len())
            .ok_or(NetlinkError::LengthOverflow)?;
        if nla_len > u16::MAX as usize {
            return Err(NetlinkError::LengthOverflow);
        }
        let aligned = nla_align4(nla_len)?;
        let end = self
            .pos
            .checked_add(aligned)
            .ok_or(NetlinkError::LengthOverflow)?;
        if end > self.buf.len() {
            return Err(NetlinkError::BufferTooSmall);
        }
        self.buf[self.pos..self.pos + 2].copy_from_slice(&(nla_len as u16).to_ne_bytes());
        self.buf[self.pos + 2..self.pos + 4].copy_from_slice(&raw_type.to_ne_bytes());
        self.buf[self.pos + 4..self.pos + 4 + payload.len()].copy_from_slice(payload);
        for b in &mut self.buf[self.pos + 4 + payload.len()..end] {
            *b = 0;
        }
        self.pos = end;
        Ok(())
    }

    /// Appends a NUL-terminated string attribute.
    pub fn put_cstr(&mut self, attr_type: u16, value: &str) -> Result<(), NetlinkError> {
        let bytes = value.as_bytes();
        let nla_len = NLA_HDRLEN
            .checked_add(bytes.len())
            .and_then(|v| v.checked_add(1))
            .ok_or(NetlinkError::LengthOverflow)?;
        if nla_len > u16::MAX as usize {
            return Err(NetlinkError::LengthOverflow);
        }
        let aligned = nla_align4(nla_len)?;
        let end = self
            .pos
            .checked_add(aligned)
            .ok_or(NetlinkError::LengthOverflow)?;
        if end > self.buf.len() {
            return Err(NetlinkError::BufferTooSmall);
        }
        self.buf[self.pos..self.pos + 2].copy_from_slice(&(nla_len as u16).to_ne_bytes());
        self.buf[self.pos + 2..self.pos + 4].copy_from_slice(&attr_type.to_ne_bytes());
        self.buf[self.pos + 4..self.pos + 4 + bytes.len()].copy_from_slice(bytes);
        for b in &mut self.buf[self.pos + 4 + bytes.len()..end] {
            *b = 0;
        }
        self.pos = end;
        Ok(())
    }

    /// Appends a big-endian `u32` attribute.
    pub fn put_be_u32(&mut self, attr_type: u16, value: u32) -> Result<(), NetlinkError> {
        self.put_attr(attr_type | NLA_F_NET_BYTEORDER, &value.to_be_bytes())
    }

    /// Appends a big-endian `u64` attribute.
    pub fn put_be_u64(&mut self, attr_type: u16, value: u64) -> Result<(), NetlinkError> {
        self.put_attr(attr_type | NLA_F_NET_BYTEORDER, &value.to_be_bytes())
    }

    /// Appends a nested `NFTA_CHAIN_HOOK` attribute containing hook number and priority.
    pub fn put_chain_hook(&mut self, hook_num: u32, priority: i32) -> Result<(), NetlinkError> {
        let mut inner = [0u8; 16];
        // NFTA_HOOK_HOOKNUM (8 bytes)
        inner[0..2].copy_from_slice(&8u16.to_ne_bytes());
        inner[2..4].copy_from_slice(&(NFTA_HOOK_HOOKNUM | NLA_F_NET_BYTEORDER).to_ne_bytes());
        inner[4..8].copy_from_slice(&hook_num.to_be_bytes());
        // NFTA_HOOK_PRIORITY (8 bytes)
        inner[8..10].copy_from_slice(&8u16.to_ne_bytes());
        inner[10..12].copy_from_slice(&(NFTA_HOOK_PRIORITY | NLA_F_NET_BYTEORDER).to_ne_bytes());
        inner[12..16].copy_from_slice(&(priority as u32).to_be_bytes());
        self.put_attr(NFTA_CHAIN_HOOK | NLA_F_NESTED, &inner)
    }

    /// Finalizes `nlmsg_len` and returns the total encoded message length.
    pub fn finish(self) -> usize {
        let len_u32 = self.pos as u32;
        self.buf[0..4].copy_from_slice(&len_u32.to_ne_bytes());
        self.pos
    }
}
