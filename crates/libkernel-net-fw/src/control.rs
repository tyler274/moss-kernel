//! Pure-safe, allocation-free `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`)
//! transaction controller with atomic batch commit/rollback.

use crate::conntrack::CtQuota;
use crate::firewall::FirewallEngine;
use crate::netlink::{
    NFGENMSG_LEN, NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFNL_SUBSYS_NFTABLES, NFNL_SUBSYS_NONE,
    NFTA_RULE_EXPRESSIONS, NLMSG_HDRLEN, NetlinkError, NfGenMsg, NftMsgType, NlAttrIter, NlMsgHdr,
    parse_nft_message,
};
use crate::rpfilter::RpFilterMode;
use crate::rules::{Hook, IpSet, Policy, Rule, Table, Verdict, init_cyrene_table_in_place};

/// Netlink error message type (`NLMSG_ERROR = 2`).
pub const NLMSG_ERROR: u16 = 2;
/// Encoded byte length of an `NLMSG_ERROR` ACK/errno frame (`16 + 4 + 16`).
pub const NLMSG_ERROR_LEN: usize = 36;
/// Netlink request flag (`NLM_F_REQUEST = 0x1`).
pub const NLM_F_REQUEST: u16 = 0x0001;
/// Netlink acknowledgement request flag (`NLM_F_ACK = 0x4`).
pub const NLM_F_ACK: u16 = 0x0004;
/// Netlink exclusive create flag (`NLM_F_EXCL = 0x200`).
pub const NLM_F_EXCL: u16 = 0x0200;
/// Netlink create flag (`NLM_F_CREATE = 0x400`).
pub const NLM_F_CREATE: u16 = 0x0400;

/// Maximum netlink payload length accepted per `send`/`sendto` call.
pub const MAX_NLMSG_BYTES: usize = 4096;
/// Maximum queued `NLMSG_ERROR` replies per open `NETLINK_NETFILTER` socket.
pub const MAX_PENDING_REPLIES: usize = 64;

/// Maximum length of a table or set name stored by [`NftControlPlane`].
pub const MAX_OBJ_NAME: usize = 32;
/// Maximum number of tracked tables.
pub const MAX_TABLES: usize = 4;
/// Maximum number of tracked sets.
pub const MAX_SETS_REGISTRY: usize = 4;
/// Maximum number of tracked rule handles for `DELRULE`.
pub const MAX_RULE_HANDLES: usize = 32;

/// Concrete Cyrene firewall engine sizing used by the control plane.
pub type CyreneEngine = FirewallEngine<8, 16, 4, 4, 8, 64, 16, 8>;
/// Concrete Cyrene `nftables` rule table sizing.
pub type CyreneTable = Table<8, 16, 4, 4, 8>;

/// POSIX errno constants encoded into `NLMSG_ERROR` replies.
pub mod errno {
    /// No such file or directory (`ENOENT = 2`).
    pub const ENOENT: i32 = 2;
    /// Device or resource busy (`EBUSY = 16`).
    pub const EBUSY: i32 = 16;
    /// File exists (`EEXIST = 17`).
    pub const EEXIST: i32 = 17;
    /// Invalid argument (`EINVAL = 22`).
    pub const EINVAL: i32 = 22;
    /// No space left on device (`ENOSPC = 28`).
    pub const ENOSPC: i32 = 28;
    /// Operation not supported (`EOPNOTSUPP = 95`).
    pub const EOPNOTSUPP: i32 = 95;
}

/// Errors produced when processing `NETLINK_NETFILTER` messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlError {
    /// Wire-format parse or bounds error.
    Netlink(NetlinkError),
    /// Referenced table/chain/set/rule was not found.
    NotFound,
    /// Object already exists (`NLM_F_EXCL` or duplicate chain/set).
    AlreadyExists,
    /// Operation conflicts with active state (batch already open, chain still referenced).
    Busy,
    /// Fixed table/chain/rule/set capacity exhausted.
    NoSpace,
    /// Invalid hook, policy, name, or batch sequencing.
    InvalidArg,
    /// Raw rule carries unparsed `NFTA_RULE_EXPRESSIONS` bytecode (fail closed).
    UnsupportedExpression,
}

impl ControlError {
    /// Maps this error to a positive POSIX errno value.
    #[inline]
    pub const fn to_errno(self) -> i32 {
        match self {
            Self::Netlink(_) | Self::InvalidArg => errno::EINVAL,
            Self::NotFound => errno::ENOENT,
            Self::AlreadyExists => errno::EEXIST,
            Self::Busy => errno::EBUSY,
            Self::NoSpace => errno::ENOSPC,
            Self::UnsupportedExpression => errno::EOPNOTSUPP,
        }
    }
}

impl From<NetlinkError> for ControlError {
    fn from(err: NetlinkError) -> Self {
        Self::Netlink(err)
    }
}

/// Fixed-size object name (`table` / `set`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ObjName {
    buf: [u8; MAX_OBJ_NAME],
    len: usize,
}

impl ObjName {
    const EMPTY: Self = Self {
        buf: [0; MAX_OBJ_NAME],
        len: 0,
    };

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > MAX_OBJ_NAME {
            return None;
        }
        let mut buf = [0u8; MAX_OBJ_NAME];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            buf,
            len: bytes.len(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct TableRecord {
    name: ObjName,
    family: u8,
}

#[derive(Debug, Clone, Copy)]
struct SetRecord {
    table: ObjName,
    name: ObjName,
    table_set_idx: usize,
}

#[derive(Debug, Clone, Copy)]
struct RuleHandleRecord {
    table: ObjName,
    chain_idx: usize,
    rule_idx: usize,
    handle: u64,
}

/// Staged metadata snapshot swapped atomically on `NFNL_MSG_BATCH_END`.
#[derive(Debug, Clone)]
struct StagedState {
    table: CyreneTable,
    tables: [Option<TableRecord>; MAX_TABLES],
    sets: [Option<SetRecord>; MAX_SETS_REGISTRY],
    handles: [Option<RuleHandleRecord>; MAX_RULE_HANDLES],
    next_handle: u64,
}

impl StagedState {
    const fn new_empty() -> Self {
        Self {
            table: Table::new(),
            tables: [None; MAX_TABLES],
            sets: [None; MAX_SETS_REGISTRY],
            handles: [None; MAX_RULE_HANDLES],
            next_handle: 1,
        }
    }
}

/// Operational statistics reported by [`NftControlPlane`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ControlStats {
    /// Total netlink messages processed.
    pub netlink_cmds: u64,
    /// Total atomic batches committed.
    pub batches_committed: u64,
    /// Total batches aborted/rolled back.
    pub batches_aborted: u64,
    /// Total netlink commands rejected with errors.
    pub netlink_errors: u64,
    /// Whether a batch transaction is currently active.
    pub batch_active: bool,
}

/// Stateful firewall engine coupled with atomic `NFNL_SUBSYS_NFTABLES` batch control.
#[derive(Debug, Clone)]
pub struct NftControlPlane {
    /// Live packet-filtering engine (conntrack persists across rule-table reloads).
    pub engine: CyreneEngine,
    tables: [Option<TableRecord>; MAX_TABLES],
    sets: [Option<SetRecord>; MAX_SETS_REGISTRY],
    handles: [Option<RuleHandleRecord>; MAX_RULE_HANDLES],
    next_handle: u64,
    // Stored inline rather than behind `Option` so beginning/committing a batch
    // copies and swaps in place without placing a ~18+ KiB table on small kernel stacks.
    staged: StagedState,
    batch_active: bool,
    stats: ControlStats,
}

impl Default for NftControlPlane {
    fn default() -> Self {
        Self::new_cyrene()
    }
}

impl NftControlPlane {
    /// Creates a new control plane initialized with the default Cyrene policy
    /// (`tailscale0` TCP `6768`, sandbox `veth*` isolation, `RpFilterMode::Strict`).
    pub fn new_cyrene() -> Self {
        let mut ctrl = Self::new_empty();
        ctrl.init_cyrene_in_place();
        ctrl
    }

    /// Initializes an existing control plane in place with the default Cyrene policy
    /// (`tailscale0` TCP `6768`, sandbox `veth*` isolation, `RpFilterMode::Strict`).
    ///
    /// Keeps stack usage minimal so callers storing the control plane in `.bss` can
    /// initialize it safely on constrained kernel task stacks (e.g. `arm64` 32 KiB).
    pub fn init_cyrene_in_place(&mut self) {
        init_cyrene_table_in_place(&mut self.engine.table);
        self.engine.rpfilter_mode = RpFilterMode::Strict;
        let mut i = 0;
        while i < MAX_TABLES {
            self.tables[i] = None;
            i += 1;
        }
        if let Some(name) = ObjName::from_bytes(b"cyrene") {
            self.tables[0] = Some(TableRecord {
                name,
                family: crate::netlink::NFPROTO_INET,
            });
        }
        let mut si = 0;
        while si < MAX_SETS_REGISTRY {
            self.sets[si] = None;
            si += 1;
        }
        let mut hi = 0;
        while hi < MAX_RULE_HANDLES {
            self.handles[hi] = None;
            hi += 1;
        }
        self.next_handle = 1;
        self.batch_active = false;
        self.stats = ControlStats {
            netlink_cmds: 0,
            batches_committed: 0,
            batches_aborted: 0,
            netlink_errors: 0,
            batch_active: false,
        };
    }

    /// Creates a minimal empty control plane (used for compact Kani harnesses and tests).
    pub const fn new_empty() -> Self {
        Self {
            engine: FirewallEngine::new(
                Table::new(),
                CtQuota {
                    max_entries: 64,
                    max_per_src_ip: 16,
                    max_tcp_syn: 16,
                    evict_unassured_first: true,
                    tcp_syn_timeout_ms: 30_000,
                    tcp_established_timeout_ms: 300_000,
                    tcp_closing_timeout_ms: 60_000,
                    udp_new_timeout_ms: 30_000,
                    udp_assured_timeout_ms: 120_000,
                    icmp_timeout_ms: 30_000,
                },
                RpFilterMode::Strict,
            ),
            tables: [None; MAX_TABLES],
            sets: [None; MAX_SETS_REGISTRY],
            handles: [None; MAX_RULE_HANDLES],
            next_handle: 1,
            staged: StagedState::new_empty(),
            batch_active: false,
            stats: ControlStats {
                netlink_cmds: 0,
                batches_committed: 0,
                batches_aborted: 0,
                netlink_errors: 0,
                batch_active: false,
            },
        }
    }

    /// Returns a snapshot of control-plane statistics.
    #[inline]
    pub const fn stats(&self) -> ControlStats {
        let mut s = self.stats;
        s.batch_active = self.batch_active;
        s
    }

    /// Returns `true` if a `NFNL_MSG_BATCH_BEGIN` transaction is currently active.
    #[inline]
    pub const fn is_batch_active(&self) -> bool {
        self.batch_active
    }

    /// Rolls back any in-progress batch transaction without modifying live rules or conntrack.
    pub fn abort_batch(&mut self) {
        if self.batch_active {
            self.batch_active = false;
            self.stats.batches_aborted = self.stats.batches_aborted.saturating_add(1);
        }
    }

    /// Processes a single `NETLINK_NETFILTER` message (`BATCH_BEGIN`, `BATCH_END`, or
    /// `NFNL_SUBSYS_NFTABLES` command) and writes an `NLMSG_ERROR` ACK/errno frame into `reply`.
    ///
    /// Never partially mutates the live rule table when a batch is open or on error.
    pub fn handle_netlink_msg(
        &mut self,
        msg: &[u8],
        reply: &mut [u8; NLMSG_ERROR_LEN],
    ) -> Result<usize, ControlError> {
        self.stats.netlink_cmds = self.stats.netlink_cmds.saturating_add(1);
        let hdr = match NlMsgHdr::parse(msg) {
            Ok(h) => h,
            Err(e) => {
                self.stats.netlink_errors = self.stats.netlink_errors.saturating_add(1);
                let fallback = NlMsgHdr {
                    len: 0,
                    msg_type: 0,
                    flags: 0,
                    seq: 0,
                    pid: 0,
                };
                let _ = encode_nlmsg_error(fallback, -ControlError::Netlink(e).to_errno(), reply);
                return Err(ControlError::Netlink(e));
            }
        };

        let res = self.dispatch_inner(hdr, msg);
        match res {
            Ok(()) => {
                let n = encode_nlmsg_error(hdr, 0, reply);
                let _ = n;
                Ok(NLMSG_ERROR_LEN)
            }
            Err(err) => {
                self.stats.netlink_errors = self.stats.netlink_errors.saturating_add(1);
                let _ = encode_nlmsg_error(hdr, -err.to_errno(), reply);
                Err(err)
            }
        }
    }

    fn dispatch_inner(&mut self, hdr: NlMsgHdr, msg: &[u8]) -> Result<(), ControlError> {
        if hdr.subsystem() == NFNL_SUBSYS_NONE {
            let cmd = u16::from(hdr.cmd());
            return match cmd {
                NFNL_MSG_BATCH_BEGIN => self.begin_batch(),
                NFNL_MSG_BATCH_END => self.commit_batch(),
                _ => Err(ControlError::Netlink(NetlinkError::WrongSubsystem)),
            };
        }

        if hdr.subsystem() != NFNL_SUBSYS_NFTABLES {
            return Err(ControlError::Netlink(NetlinkError::WrongSubsystem));
        }

        let parsed = parse_nft_message(msg)?;
        match parsed.msg_type {
            NftMsgType::NewTable => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let excl = (hdr.flags & NLM_F_EXCL) != 0;
                self.apply_new_table(tname, parsed.nfgen.family, excl)
            }
            NftMsgType::DelTable => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                self.apply_del_table(tname)
            }
            NftMsgType::NewChain => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let cname = parsed.chain_name.ok_or(ControlError::InvalidArg)?;
                if cname.is_empty() || cname.len() > crate::rules::MAX_CHAIN_NAME {
                    return Err(ControlError::InvalidArg);
                }
                let hook = match parsed.hook_num {
                    Some(h) => Some(Hook::from_u32(h).ok_or(ControlError::InvalidArg)?),
                    None => None,
                };
                let policy = match parsed.chain_policy {
                    None | Some(0) => Policy::Drop,
                    Some(1) => Policy::Accept,
                    Some(_) => return Err(ControlError::InvalidArg),
                };
                self.apply_new_chain(
                    tname,
                    cname,
                    hook,
                    parsed.hook_priority.unwrap_or(0),
                    policy,
                )
            }
            NftMsgType::DelChain => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let cname = parsed.chain_name.ok_or(ControlError::InvalidArg)?;
                self.apply_del_chain(tname, cname)
            }
            NftMsgType::NewRule => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let cname = parsed.chain_name.ok_or(ControlError::InvalidArg)?;
                // Fail closed: reject raw unparsed expression bytecode rather than guessing verdicts.
                for attr_res in NlAttrIter::new(parsed.attrs) {
                    let attr = attr_res?;
                    if attr.attr_type() == NFTA_RULE_EXPRESSIONS && !attr.payload.is_empty() {
                        return Err(ControlError::UnsupportedExpression);
                    }
                }
                self.apply_new_rule(
                    tname,
                    cname,
                    parsed.rule_handle,
                    Rule::new(Verdict::Continue),
                )
            }
            NftMsgType::DelRule => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let handle = parsed.rule_handle.ok_or(ControlError::InvalidArg)?;
                self.apply_del_rule(tname, handle)
            }
            NftMsgType::NewSet => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let sname = parsed
                    .set_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                self.apply_new_set(tname, sname)
            }
            NftMsgType::DelSet => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let sname = parsed
                    .set_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                self.apply_del_set(tname, sname)
            }
            NftMsgType::GetTable
            | NftMsgType::GetChain
            | NftMsgType::GetRule
            | NftMsgType::GetSet
            | NftMsgType::GetSetElem => Ok(()),
            NftMsgType::NewSetElem | NftMsgType::DelSetElem => {
                Err(ControlError::UnsupportedExpression)
            }
        }
    }

    /// Inserts a validated [`Rule`] into a named chain (active or staged batch).
    pub fn insert_typed_rule(
        &mut self,
        table_name: &[u8],
        chain_name: &[u8],
        handle: Option<u64>,
        rule: Rule<4>,
    ) -> Result<u64, ControlError> {
        let tname = ObjName::from_bytes(table_name).ok_or(ControlError::InvalidArg)?;
        let assigned = self.alloc_handle(handle)?;
        self.apply_new_rule(tname, chain_name, Some(assigned), rule)?;
        Ok(assigned)
    }

    fn alloc_handle(&mut self, requested: Option<u64>) -> Result<u64, ControlError> {
        if let Some(h) = requested {
            if h == 0 {
                return Err(ControlError::InvalidArg);
            }
            return Ok(h);
        }
        let next_ref = if self.batch_active {
            &mut self.staged.next_handle
        } else {
            &mut self.next_handle
        };
        let assigned = *next_ref;
        *next_ref = assigned.saturating_add(1);
        Ok(assigned)
    }

    fn begin_batch(&mut self) -> Result<(), ControlError> {
        if self.batch_active {
            return Err(ControlError::Busy);
        }
        self.staged.table.copy_from_in_place(&self.engine.table);
        let mut ti = 0;
        while ti < MAX_TABLES {
            self.staged.tables[ti] = self.tables[ti];
            ti += 1;
        }
        let mut si = 0;
        while si < MAX_SETS_REGISTRY {
            self.staged.sets[si] = self.sets[si];
            si += 1;
        }
        let mut hi = 0;
        while hi < MAX_RULE_HANDLES {
            self.staged.handles[hi] = self.handles[hi];
            hi += 1;
        }
        self.staged.next_handle = self.next_handle;
        self.batch_active = true;
        Ok(())
    }

    fn commit_batch(&mut self) -> Result<(), ControlError> {
        if !self.batch_active {
            return Err(ControlError::InvalidArg);
        }
        self.engine.table.swap_in_place(&mut self.staged.table);
        let mut ti = 0;
        while ti < MAX_TABLES {
            core::mem::swap(&mut self.tables[ti], &mut self.staged.tables[ti]);
            ti += 1;
        }
        let mut si = 0;
        while si < MAX_SETS_REGISTRY {
            core::mem::swap(&mut self.sets[si], &mut self.staged.sets[si]);
            si += 1;
        }
        let mut hi = 0;
        while hi < MAX_RULE_HANDLES {
            core::mem::swap(&mut self.handles[hi], &mut self.staged.handles[hi]);
            hi += 1;
        }
        core::mem::swap(&mut self.next_handle, &mut self.staged.next_handle);
        self.batch_active = false;
        self.stats.batches_committed = self.stats.batches_committed.saturating_add(1);
        Ok(())
    }

    fn apply_new_table(
        &mut self,
        name: ObjName,
        family: u8,
        excl: bool,
    ) -> Result<(), ControlError> {
        let tables = if self.batch_active {
            &mut self.staged.tables
        } else {
            &mut self.tables
        };
        for slot in tables.iter() {
            if let Some(rec) = slot
                && rec.name == name
                && rec.family == family
            {
                return if excl {
                    Err(ControlError::AlreadyExists)
                } else {
                    Ok(())
                };
            }
        }
        for slot in tables.iter_mut() {
            if slot.is_none() {
                *slot = Some(TableRecord { name, family });
                return Ok(());
            }
        }
        Err(ControlError::NoSpace)
    }

    fn apply_del_table(&mut self, name: ObjName) -> Result<(), ControlError> {
        let (table, tables, sets, handles) = if self.batch_active {
            (
                &mut self.staged.table,
                &mut self.staged.tables,
                &mut self.staged.sets,
                &mut self.staged.handles,
            )
        } else {
            (
                &mut self.engine.table,
                &mut self.tables,
                &mut self.sets,
                &mut self.handles,
            )
        };
        let mut found = false;
        let mut is_primary = false;
        for (idx, slot) in tables.iter_mut().enumerate() {
            if let Some(rec) = slot
                && rec.name == name
            {
                *slot = None;
                found = true;
                is_primary = idx == 0;
                break;
            }
        }
        if !found {
            return Err(ControlError::NotFound);
        }
        for slot in sets.iter_mut() {
            if let Some(rec) = slot
                && rec.table == name
            {
                *slot = None;
            }
        }
        for slot in handles.iter_mut() {
            if let Some(rec) = slot
                && rec.table == name
            {
                *slot = None;
            }
        }
        if is_primary {
            table.clear_in_place();
        }
        Ok(())
    }

    fn table_exists(tables: &[Option<TableRecord>; MAX_TABLES], name: ObjName) -> bool {
        tables
            .iter()
            .any(|slot| slot.is_some_and(|r| r.name == name))
    }

    fn apply_new_chain(
        &mut self,
        table_name: ObjName,
        chain_name: &[u8],
        hook: Option<Hook>,
        priority: i32,
        policy: Policy,
    ) -> Result<(), ControlError> {
        let (table, tables) = if self.batch_active {
            (&mut self.staged.table, &self.staged.tables)
        } else {
            (&mut self.engine.table, &self.tables)
        };
        if !Self::table_exists(tables, table_name) {
            return Err(ControlError::NotFound);
        }
        if table.find_chain_by_name(chain_name).is_some() {
            return Err(ControlError::AlreadyExists);
        }
        let name_str = core::str::from_utf8(chain_name).map_err(|_| ControlError::InvalidArg)?;
        table
            .add_chain_in_place(name_str, hook, priority, policy)
            .ok_or(ControlError::NoSpace)?;
        Ok(())
    }

    fn apply_del_chain(
        &mut self,
        table_name: ObjName,
        chain_name: &[u8],
    ) -> Result<(), ControlError> {
        let (table, tables, handles) = if self.batch_active {
            (
                &mut self.staged.table,
                &self.staged.tables,
                &mut self.staged.handles,
            )
        } else {
            (&mut self.engine.table, &self.tables, &mut self.handles)
        };
        if !Self::table_exists(tables, table_name) {
            return Err(ControlError::NotFound);
        }
        let cidx = table
            .find_chain_by_name(chain_name)
            .ok_or(ControlError::NotFound)?;
        if table.is_chain_referenced(cidx) {
            return Err(ControlError::Busy);
        }
        if !table.remove_chain(cidx) {
            return Err(ControlError::NotFound);
        }
        for slot in handles.iter_mut() {
            if let Some(rec) = slot
                && rec.table == table_name
                && rec.chain_idx == cidx
            {
                *slot = None;
            }
        }
        Ok(())
    }

    fn apply_new_rule(
        &mut self,
        table_name: ObjName,
        chain_name: &[u8],
        handle: Option<u64>,
        rule: Rule<4>,
    ) -> Result<(), ControlError> {
        let assigned = match handle {
            Some(h) => {
                if h == 0 {
                    return Err(ControlError::InvalidArg);
                }
                h
            }
            None => {
                let next_ref = if self.batch_active {
                    &mut self.staged.next_handle
                } else {
                    &mut self.next_handle
                };
                let h = *next_ref;
                *next_ref = h.saturating_add(1);
                h
            }
        };

        let (table, tables, handles) = if self.batch_active {
            (
                &mut self.staged.table,
                &self.staged.tables,
                &mut self.staged.handles,
            )
        } else {
            (&mut self.engine.table, &self.tables, &mut self.handles)
        };
        if !Self::table_exists(tables, table_name) {
            return Err(ControlError::NotFound);
        }
        let cidx = table
            .find_chain_by_name(chain_name)
            .ok_or(ControlError::NotFound)?;
        let free_slot = handles
            .iter()
            .position(|s| s.is_none())
            .ok_or(ControlError::NoSpace)?;
        let ridx = table
            .chain_mut(cidx)
            .and_then(|c| c.add_rule(rule))
            .ok_or(ControlError::NoSpace)?;
        handles[free_slot] = Some(RuleHandleRecord {
            table: table_name,
            chain_idx: cidx,
            rule_idx: ridx,
            handle: assigned,
        });
        Ok(())
    }

    fn apply_del_rule(&mut self, table_name: ObjName, handle: u64) -> Result<(), ControlError> {
        let (table, tables, handles) = if self.batch_active {
            (
                &mut self.staged.table,
                &self.staged.tables,
                &mut self.staged.handles,
            )
        } else {
            (&mut self.engine.table, &self.tables, &mut self.handles)
        };
        if !Self::table_exists(tables, table_name) {
            return Err(ControlError::NotFound);
        }
        for slot in handles.iter_mut() {
            if let Some(rec) = *slot
                && rec.table == table_name
                && rec.handle == handle
            {
                if let Some(ch) = table.chain_mut(rec.chain_idx) {
                    let _ = ch.remove_rule(rec.rule_idx);
                }
                *slot = None;
                return Ok(());
            }
        }
        Err(ControlError::NotFound)
    }

    fn apply_new_set(
        &mut self,
        table_name: ObjName,
        set_name: ObjName,
    ) -> Result<(), ControlError> {
        let (table, tables, sets) = if self.batch_active {
            (
                &mut self.staged.table,
                &self.staged.tables,
                &mut self.staged.sets,
            )
        } else {
            (&mut self.engine.table, &self.tables, &mut self.sets)
        };
        if !Self::table_exists(tables, table_name) {
            return Err(ControlError::NotFound);
        }
        for slot in sets.iter() {
            if let Some(rec) = slot
                && rec.table == table_name
                && rec.name == set_name
            {
                return Err(ControlError::AlreadyExists);
            }
        }
        let free_slot = sets
            .iter()
            .position(|s| s.is_none())
            .ok_or(ControlError::NoSpace)?;
        let table_set_idx = table.add_set(IpSet::new()).ok_or(ControlError::NoSpace)?;
        sets[free_slot] = Some(SetRecord {
            table: table_name,
            name: set_name,
            table_set_idx,
        });
        Ok(())
    }

    fn apply_del_set(
        &mut self,
        table_name: ObjName,
        set_name: ObjName,
    ) -> Result<(), ControlError> {
        let (tables, sets) = if self.batch_active {
            (&self.staged.tables, &mut self.staged.sets)
        } else {
            (&self.tables, &mut self.sets)
        };
        if !Self::table_exists(tables, table_name) {
            return Err(ControlError::NotFound);
        }
        for slot in sets.iter_mut() {
            if let Some(rec) = slot
                && rec.table == table_name
                && rec.name == set_name
            {
                let _ = rec.table_set_idx;
                *slot = None;
                return Ok(());
            }
        }
        Err(ControlError::NotFound)
    }

    /// Returns the number of registered tables (active or staged).
    pub fn table_count(&self) -> usize {
        let tables = if self.batch_active {
            &self.staged.tables
        } else {
            &self.tables
        };
        tables.iter().filter(|s| s.is_some()).count()
    }
}

/// Encodes a standard `NLMSG_ERROR` ACK (`errno == 0`) or error reply frame.
pub fn encode_nlmsg_error(req: NlMsgHdr, errno: i32, out: &mut [u8; NLMSG_ERROR_LEN]) -> usize {
    let hdr = NlMsgHdr {
        len: NLMSG_ERROR_LEN as u32,
        msg_type: NLMSG_ERROR,
        flags: 0,
        seq: req.seq,
        pid: req.pid,
    };
    let _ = hdr.encode(out);
    out[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].copy_from_slice(&errno.to_ne_bytes());
    let _ = req.encode(&mut out[NLMSG_HDRLEN + 4..]);
    NLMSG_ERROR_LEN
}

/// Encodes an `NFNL_MSG_BATCH_BEGIN` or `NFNL_MSG_BATCH_END` framing message.
pub fn encode_batch_msg(
    batch_cmd: u16,
    seq: u32,
    pid: u32,
    out: &mut [u8],
) -> Result<usize, NetlinkError> {
    if out.len() < NLMSG_HDRLEN + NFGENMSG_LEN {
        return Err(NetlinkError::BufferTooSmall);
    }
    let hdr = NlMsgHdr {
        len: (NLMSG_HDRLEN + NFGENMSG_LEN) as u32,
        msg_type: ((NFNL_SUBSYS_NONE as u16) << 8) | (batch_cmd & 0xFF),
        flags: NLM_F_REQUEST | NLM_F_ACK,
        seq,
        pid,
    };
    hdr.encode(out)?;
    let nfgen = NfGenMsg {
        family: 0,
        version: 0,
        res_id: NFNL_SUBSYS_NFTABLES as u16,
    };
    nfgen.encode(&mut out[NLMSG_HDRLEN..])?;
    Ok(NLMSG_HDRLEN + NFGENMSG_LEN)
}

/// Returns `true` if `len` is within the bounded netlink datagram limit.
#[inline]
pub const fn validate_nlmsg_len(len: usize) -> bool {
    len <= MAX_NLMSG_BYTES
}

/// Returns `true` if `hdr` represents an `NFNL_MSG_BATCH_BEGIN` framing message.
#[inline]
pub const fn is_batch_begin(hdr: NlMsgHdr) -> bool {
    hdr.subsystem() == NFNL_SUBSYS_NONE && (hdr.cmd() as u16) == NFNL_MSG_BATCH_BEGIN
}

/// Returns `true` if `hdr` represents an `NFNL_MSG_BATCH_END` framing message.
#[inline]
pub const fn is_batch_end(hdr: NlMsgHdr) -> bool {
    hdr.subsystem() == NFNL_SUBSYS_NONE && (hdr.cmd() as u16) == NFNL_MSG_BATCH_END
}

// Keep unused-constant check clean when building lib without tests.
const _: () = {
    let _ = ObjName::EMPTY;
    let _ = NLM_F_CREATE;
    let _ = MAX_PENDING_REPLIES;
};
