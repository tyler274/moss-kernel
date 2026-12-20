//! Zero-`unsafe` kernel `sys_bpf(2)` syscall dispatch, anonymous FD lifecycle
//! wiring, single-fetch TOCTOU guards, and Capsicum/capability enforcement.
//!
//! All protocol parsing, map storage, sparse arena paging, bytecode decoding,
//! abstract-interpretation verification, hook profiles, and `bpffs` pin rules
//! are delegated to pure-safe `libkernel-bpf` and `libkernel-security`.

use alloc::{boxed::Box, collections::BTreeMap, format, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use elymalloc_core::{ArenaConfig, ArenaQuota};
use libkernel::{
    error::{FsError, KernelError, Result},
    fs::OpenFlags,
    memory::address::UA,
    proc::caps::CapabilitiesFlags,
};
use libkernel_bpf::{
    arena::ArenaMap,
    bpffs::BpffsTable,
    hooks::{BpfHookProfile, TraceHookKind},
    isa::decode_program,
    maps::{BpfMap, DEFAULT_MAX_CPUS, QuotaAccount},
    stream::BpfStreamSet,
    uapi::{
        BPF_OBJ_NAME_LEN, BpfCmd, BpfCommonAttr, BpfError, BpfLinkCreateAttr, BpfMapCreateAttr,
        BpfMapElemAttr, BpfMapType, BpfProgLoadAttr, BpfSyscallRequest, BpfTokenCreateAttr,
        MAX_BPF_ATTR_SIZE, validate_extensible_attr,
    },
    verifier::{VerifiedProgram, VerifierConfig, verify},
};
use libkernel_security::{
    SecurityError,
    bpf_cap::{BpfCapRights, BpfTokenPolicy},
    toctou::SingleFetchGuard,
};

use crate::{
    fs::{fops::FileOps, open_file::OpenFile},
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice},
    process::{
        capsicum,
        fd_table::{Fd, FdFlags},
    },
    sched::{current_work, syscall_ctx::ProcessCtx},
    sync::SpinLock,
};

/// Default per-subsystem BPF quota cap (64 MiB) backed by `RT-M3` `ArenaQuota`.
const DEFAULT_BPF_QUOTA_BYTES: usize = 64 * 1024 * 1024;
/// Default physical page cap for file-backed `BPF_MAP_TYPE_ARENA` (4096 pages = 16 MiB).
const DEFAULT_ARENA_MAX_PAGES: usize = 4096;
/// Active kernel hook profile (fail-closed `MinimalTrace` blocks dynamic kprobe/fentry/fmod_ret).
const ACTIVE_HOOK_PROFILE: BpfHookProfile = BpfHookProfile::MinimalTrace;

// Linux `enum bpf_attach_type` discriminants for dynamic/mutating trace hooks
// rejected by `BpfHookProfile::MinimalTrace`.
const BPF_TRACE_FENTRY: u32 = 24;
const BPF_TRACE_FEXIT: u32 = 25;
const BPF_MODIFY_RETURN: u32 = 26;
const BPF_TRACE_KPROBE_MULTI: u32 = 42;
const BPF_TRACE_UPROBE_MULTI: u32 = 49;

/// Adapter bridging `RT-M3` `elymalloc_core::ArenaQuota` to `libkernel_bpf::QuotaAccount`.
pub struct KernelBpfQuota(ArenaQuota);

impl KernelBpfQuota {
    /// Create a kernel BPF quota backed by `elymalloc_core::ArenaQuota`.
    pub const fn new(limit_bytes: usize) -> Self {
        Self(ArenaQuota::new(ArenaConfig::partition(limit_bytes)))
    }
}

impl QuotaAccount for KernelBpfQuota {
    #[inline]
    fn try_charge(&self, bytes: usize) -> bool {
        self.0.try_charge(bytes)
    }

    #[inline]
    fn release(&self, bytes: usize) {
        self.0.release(bytes);
    }
}

/// Typed handle identifying the BPF kernel object bound to an anonymous FD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BpfObjectRef {
    Map(u64),
    Arena(u64),
    Prog(u64),
    Token(u64),
    Link(u64),
}

impl BpfObjectRef {
    const fn anon_name(self) -> &'static str {
        match self {
            Self::Map(_) => "bpf-map",
            Self::Arena(_) => "bpf-arena",
            Self::Prog(_) => "bpf-prog",
            Self::Token(_) => "bpf-token",
            Self::Link(_) => "bpf-link",
        }
    }
}

/// Verified program record held in [`BpfState`].
#[allow(dead_code)]
struct BpfProgEntry {
    prog_type: u32,
    expected_attach_type: u32,
    prog_name: [u8; BPF_OBJ_NAME_LEN],
    verified: VerifiedProgram,
}

/// Delegated `BPF_TOKEN` record held in [`BpfState`].
struct BpfTokenEntry {
    policy: BpfTokenPolicy,
}

/// Active `BPF_LINK_CREATE` record held in [`BpfState`].
#[allow(dead_code)]
struct BpfLinkEntry {
    prog_id: u64,
    target_fd: u32,
    attach_type: u32,
}

/// Kernel-owned BPF object and FD lookup tables protected by `SpinLock`.
#[allow(dead_code)]
struct BpfState {
    maps: BTreeMap<u64, BpfMap<KernelBpfQuota>>,
    arenas: BTreeMap<u64, ArenaMap<KernelBpfQuota>>,
    progs: BTreeMap<u64, BpfProgEntry>,
    tokens: BTreeMap<u64, BpfTokenEntry>,
    links: BTreeMap<u64, BpfLinkEntry>,
    streams: BTreeMap<u64, BpfStreamSet>,
    bpffs: BpffsTable,
    /// Maps `OpenFile::id()` to the owning [`BpfObjectRef`].
    fd_map: BTreeMap<u64, BpfObjectRef>,
    quota: Option<Arc<KernelBpfQuota>>,
}

impl BpfState {
    const fn new() -> Self {
        Self {
            maps: BTreeMap::new(),
            arenas: BTreeMap::new(),
            progs: BTreeMap::new(),
            tokens: BTreeMap::new(),
            links: BTreeMap::new(),
            streams: BTreeMap::new(),
            bpffs: BpffsTable::new(),
            fd_map: BTreeMap::new(),
            quota: None,
        }
    }

    fn quota(&mut self) -> Arc<KernelBpfQuota> {
        self.quota
            .get_or_insert_with(|| Arc::new(KernelBpfQuota::new(DEFAULT_BPF_QUOTA_BYTES)))
            .clone()
    }

    fn remove_object(&mut self, obj: BpfObjectRef, open_file_id: u64) {
        if open_file_id != 0 {
            self.fd_map.remove(&open_file_id);
        }
        match obj {
            BpfObjectRef::Map(id) => {
                self.maps.remove(&id);
            }
            BpfObjectRef::Arena(id) => {
                self.arenas.remove(&id);
            }
            BpfObjectRef::Prog(id) => {
                self.progs.remove(&id);
            }
            BpfObjectRef::Token(id) => {
                self.tokens.remove(&id);
            }
            BpfObjectRef::Link(id) => {
                self.links.remove(&id);
            }
        }
    }
}

static NEXT_BPF_ID: AtomicU64 = AtomicU64::new(1);
static BPF_STATE: SpinLock<BpfState> = SpinLock::new(BpfState::new());

/// Anonymous `FileOps` binding an open FD lifecycle to a kernel BPF object.
struct BpfFileOps {
    obj: BpfObjectRef,
    open_file_id: Arc<AtomicU64>,
}

#[async_trait]
impl FileOps for BpfFileOps {
    fn anonymous_name(&self) -> Option<&'static str> {
        Some(self.obj.anon_name())
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }
}

impl Drop for BpfFileOps {
    fn drop(&mut self) {
        let file_id = self.open_file_id.load(Ordering::Acquire);
        BPF_STATE.lock_save_irq().remove_object(self.obj, file_id);
    }
}

/// Map a pure-safe [`BpfError`] to Moss's [`KernelError`].
#[inline]
pub const fn bpf_err_to_kernel(err: BpfError) -> KernelError {
    match err {
        BpfError::InvalidArg => KernelError::InvalidValue,
        BpfError::NoMem => KernelError::NoMemory,
        BpfError::NoEnt => KernelError::Fs(FsError::NotFound),
        BpfError::Exist => KernelError::Fs(FsError::AlreadyExists),
        BpfError::NotSupp | BpfError::NoSys => KernelError::NotSupported,
        BpfError::TooBig => KernelError::TooLarge,
        BpfError::Busy => KernelError::InUse,
        BpfError::Again => KernelError::TryAgain,
        BpfError::NoSpace => KernelError::NoSpace,
        BpfError::BadFd => KernelError::BadFd,
        BpfError::Perm => KernelError::NotPermitted,
        BpfError::Fault => KernelError::Fault,
        BpfError::NameTooLong => KernelError::NameTooLong,
        BpfError::Overflow => KernelError::Overflow,
    }
}

#[inline]
fn bpf_err_to_sec(err: BpfError) -> SecurityError {
    match err {
        BpfError::Fault => SecurityError::Efault,
        BpfError::Perm => SecurityError::Eperm,
        _ => SecurityError::Einval,
    }
}

/// Allocate and insert a `CLOEXEC` anonymous FD referencing `obj`.
///
/// Lock discipline: `BPF_STATE` is never held across `fd_table` locking or `OpenFile` drops.
/// On `EMFILE` failure, `file` is dropped after releasing `fd_table`, which automatically
/// cleans up `obj` and `fd_map` through `BpfFileOps::drop`.
fn install_bpf_fd(ctx: &ProcessCtx, obj: BpfObjectRef) -> Result<usize> {
    let open_file_id = Arc::new(AtomicU64::new(0));
    let file = Arc::new(OpenFile::new(
        Box::new(BpfFileOps {
            obj,
            open_file_id: open_file_id.clone(),
        }),
        OpenFlags::O_RDWR | OpenFlags::O_CLOEXEC,
    ));
    let fid = file.id();
    open_file_id.store(fid, Ordering::Release);
    BPF_STATE.lock_save_irq().fd_map.insert(fid, obj);

    let file_keepalive = Arc::clone(&file);
    let insert_res = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, FdFlags::CLOEXEC);
    // Drop `file_keepalive` only after releasing `fd_table`, so `BpfFileOps::drop`
    // never acquires `BPF_STATE` while `fd_table` is locked.
    drop(file_keepalive);
    insert_res.map(|fd| fd.as_raw() as usize)
}

/// Resolve a raw FD number in the caller's table to its bound [`BpfObjectRef`].
fn resolve_bpf_fd(ctx: &ProcessCtx, raw_fd: u32) -> Result<BpfObjectRef> {
    let fd = Fd(i32::try_from(raw_fd).map_err(|_| KernelError::BadFd)?);
    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
    let fid = file.id();
    drop(file);
    BPF_STATE
        .lock_save_irq()
        .fd_map
        .get(&fid)
        .copied()
        .ok_or(KernelError::InvalidValue)
}

/// Verify caller has privilege (`euid == 0`, `CAP_BPF`, or `CAP_SYS_ADMIN`) and Capsicum right.
fn require_bpf_privilege(ctx: &ProcessCtx, required: BpfCapRights) -> Result<()> {
    capsicum::check_bpf_rights(
        &ctx.shared().process,
        BpfCapRights::ALL,
        BpfCapRights::ALL,
        BpfCapRights::CAP_MODE_DEFAULT_CEILING,
        required,
    )?;
    let caller = current_work();
    let creds = caller.creds.lock_save_irq();
    let euid: u32 = creds.euid().into();
    let caps = creds.caps();
    if euid == 0
        || caps.is_capable(CapabilitiesFlags::CAP_BPF)
        || caps.is_capable(CapabilitiesFlags::CAP_SYS_ADMIN)
    {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

/// Best-effort diagnostic write to a userspace verifier/common log buffer.
async fn write_log_buf(log_buf: u64, log_size: u32, msg: &str) {
    if log_buf == 0 || log_size == 0 {
        return;
    }
    let cap = log_size as usize;
    let src = msg.as_bytes();
    let copy_len = src.len().min(cap.saturating_sub(1));
    let mut out = Vec::new();
    if out.try_reserve_exact(copy_len + 1).is_err() {
        return;
    }
    out.extend_from_slice(&src[..copy_len]);
    out.push(0);
    let _ = copy_to_user_slice(&out, UA::from_value(log_buf as usize)).await;
}

/// Check `BPF_LINK_CREATE` attach type against the active fail-closed [`BpfHookProfile`].
fn check_link_attach_allowed(attach_type: u32) -> Result<BpfCapRights> {
    let blocked_kind = match attach_type {
        BPF_TRACE_FENTRY => Some(TraceHookKind::Fentry),
        BPF_TRACE_FEXIT => Some(TraceHookKind::Fexit),
        BPF_MODIFY_RETURN => Some(TraceHookKind::FmodRet),
        BPF_TRACE_KPROBE_MULTI => Some(TraceHookKind::Kprobe),
        BPF_TRACE_UPROBE_MULTI => Some(TraceHookKind::Uprobe),
        _ => None,
    };
    if let Some(kind) = blocked_kind {
        ACTIVE_HOOK_PROFILE
            .check_hook_allowed(kind)
            .map_err(|_| KernelError::NotPermitted)?;
        Ok(BpfCapRights::CAP_BPF_ATTACH_TRACE)
    } else {
        Ok(BpfCapRights::CAP_BPF_ATTACH_NET)
    }
}

/// Copy raw `bpf_attr` once from userspace into kernel-owned memory.
async fn copy_attr_once(attr: UA, size: usize) -> Result<Vec<u8>> {
    if size > MAX_BPF_ATTR_SIZE {
        return Err(KernelError::InvalidValue);
    }
    let mut raw = Vec::new();
    if size > 0 {
        raw.try_reserve_exact(size)
            .map_err(|_| KernelError::NoMemory)?;
        raw.resize(size, 0);
        copy_from_user_slice(attr, &mut raw).await?;
    }
    Ok(raw)
}

/// Validate a single-fetch decoded attribute value using [`SingleFetchGuard`].
fn validate_single_fetch<T: Copy>(
    value: T,
    validator: impl FnOnce(&T) -> core::result::Result<(), BpfError>,
) -> Result<T> {
    let validated = SingleFetchGuard::from_single_copy(value)
        .validate(|v| validator(v).map_err(bpf_err_to_sec))
        .map_err(|_| KernelError::InvalidValue)?;
    Ok(validated.consume())
}

/// Linux `sys_bpf(int cmd, union bpf_attr *attr, unsigned int size)`.
///
/// Validates `cmd` and the extensible attribute envelope using pure-safe
/// `libkernel-bpf` with single-fetch TOCTOU protection (`SingleFetchGuard`),
/// installs real anonymous FDs in the caller's `fd_table`, and enforces
/// capability/Capsicum/hook-profile boundaries fail-closed.
pub async fn sys_bpf(ctx: &ProcessCtx, cmd: u32, attr: UA, size: usize) -> Result<usize> {
    let req = BpfSyscallRequest::decode(cmd, size, &[]).map_err(bpf_err_to_kernel)?;
    let raw = copy_attr_once(attr, req.attr_size).await?;
    dispatch_bpf(ctx, req.cmd, &raw, req.common).await
}

/// Linux 7.2 `common_attrs`-aware `sys_bpf` dispatch entry point.
///
/// Copies both `common_attr` and `attr` once into kernel-owned buffers,
/// validates both via `libkernel-bpf` and [`SingleFetchGuard`], and forwards
/// verifier/command diagnostics to `common.log_buf` when configured.
#[allow(dead_code)]
pub async fn sys_bpf_with_common(
    ctx: &ProcessCtx,
    cmd: u32,
    attr: UA,
    size: usize,
    common_attr: UA,
    common_size: usize,
) -> Result<usize> {
    let common_raw = copy_attr_once(common_attr, common_size).await?;
    let req = BpfSyscallRequest::decode(cmd, size, &common_raw).map_err(bpf_err_to_kernel)?;
    let common = validate_single_fetch(req.common, BpfCommonAttr::validate)?;
    let raw = copy_attr_once(attr, req.attr_size).await?;
    dispatch_bpf(ctx, req.cmd, &raw, common).await
}

async fn dispatch_bpf(
    ctx: &ProcessCtx,
    cmd: BpfCmd,
    raw: &[u8],
    common: BpfCommonAttr,
) -> Result<usize> {
    match cmd {
        BpfCmd::MapCreate => handle_map_create(ctx, raw).await,
        BpfCmd::MapLookupElem => handle_map_lookup(ctx, raw).await,
        BpfCmd::MapUpdateElem => handle_map_update(ctx, raw).await,
        BpfCmd::MapDeleteElem => handle_map_delete(ctx, raw).await,
        BpfCmd::MapGetNextKey => handle_map_get_next_key(ctx, raw).await,
        BpfCmd::ProgLoad => handle_prog_load(ctx, raw, common).await,
        BpfCmd::TokenCreate => handle_token_create(ctx, raw),
        BpfCmd::LinkCreate => handle_link_create(ctx, raw),
        BpfCmd::ObjPin | BpfCmd::ObjGet | BpfCmd::ProgRun | BpfCmd::ProgStreamReadByFd => {
            let _ = validate_extensible_attr(raw, raw.len()).map_err(bpf_err_to_kernel)?;
            Err(KernelError::NotSupported)
        }
    }
}

async fn handle_map_create(ctx: &ProcessCtx, raw: &[u8]) -> Result<usize> {
    let decoded = BpfMapCreateAttr::decode(raw).map_err(bpf_err_to_kernel)?;
    let map_attr = validate_single_fetch(decoded, |_| Ok(()))?;
    let id = NEXT_BPF_ID.fetch_add(1, Ordering::Relaxed);

    let obj = {
        let mut state = BPF_STATE.lock_save_irq();
        let quota = state.quota();
        if map_attr.map_type == BpfMapType::Arena {
            let vsize = if map_attr.map_extra > 0 {
                map_attr.map_extra
            } else {
                (map_attr.max_entries as u64).saturating_mul(4096)
            };
            let arena =
                ArenaMap::new(vsize, DEFAULT_ARENA_MAX_PAGES, quota).map_err(bpf_err_to_kernel)?;
            state.arenas.insert(id, arena);
            BpfObjectRef::Arena(id)
        } else {
            let map =
                BpfMap::create(&map_attr, DEFAULT_MAX_CPUS, quota).map_err(bpf_err_to_kernel)?;
            state.maps.insert(id, map);
            BpfObjectRef::Map(id)
        }
    };

    install_bpf_fd(ctx, obj)
}

async fn handle_map_lookup(ctx: &ProcessCtx, raw: &[u8]) -> Result<usize> {
    capsicum::check_bpf_rights(
        &ctx.shared().process,
        BpfCapRights::ALL,
        BpfCapRights::ALL,
        BpfCapRights::CAP_MODE_DEFAULT_CEILING,
        BpfCapRights::CAP_BPF_MAP_READ,
    )?;
    let decoded = BpfMapElemAttr::decode_lookup(raw).map_err(bpf_err_to_kernel)?;
    let attr = validate_single_fetch(decoded, |_| Ok(()))?;
    let map_id = match resolve_bpf_fd(ctx, attr.map_fd)? {
        BpfObjectRef::Map(id) => id,
        BpfObjectRef::Arena(_) => return Err(KernelError::NotSupported),
        _ => return Err(KernelError::InvalidValue),
    };

    let key_size = {
        let state = BPF_STATE.lock_save_irq();
        let map = state.maps.get(&map_id).ok_or(KernelError::BadFd)?;
        map.key_size() as usize
    };
    let mut key = Vec::new();
    key.try_reserve_exact(key_size)
        .map_err(|_| KernelError::NoMemory)?;
    key.resize(key_size, 0);
    copy_from_user_slice(UA::from_value(attr.key as usize), &mut key).await?;

    let val = {
        let mut state = BPF_STATE.lock_save_irq();
        let map = state.maps.get_mut(&map_id).ok_or(KernelError::BadFd)?;
        map.lookup(&key).map_err(bpf_err_to_kernel)?
    };
    let Some(bytes) = val else {
        return Err(KernelError::Fs(FsError::NotFound));
    };
    copy_to_user_slice(&bytes, UA::from_value(attr.value_or_next_key as usize)).await?;
    Ok(0)
}

async fn handle_map_update(ctx: &ProcessCtx, raw: &[u8]) -> Result<usize> {
    capsicum::check_bpf_rights(
        &ctx.shared().process,
        BpfCapRights::ALL,
        BpfCapRights::ALL,
        BpfCapRights::CAP_MODE_DEFAULT_CEILING,
        BpfCapRights::CAP_BPF_MAP_WRITE,
    )?;
    let decoded = BpfMapElemAttr::decode_update(raw).map_err(bpf_err_to_kernel)?;
    let attr = validate_single_fetch(decoded, |_| Ok(()))?;
    let map_id = match resolve_bpf_fd(ctx, attr.map_fd)? {
        BpfObjectRef::Map(id) => id,
        BpfObjectRef::Arena(_) => return Err(KernelError::NotSupported),
        _ => return Err(KernelError::InvalidValue),
    };

    let (key_size, value_size) = {
        let state = BPF_STATE.lock_save_irq();
        let map = state.maps.get(&map_id).ok_or(KernelError::BadFd)?;
        (map.key_size() as usize, map.value_size() as usize)
    };
    let mut key = Vec::new();
    key.try_reserve_exact(key_size)
        .map_err(|_| KernelError::NoMemory)?;
    key.resize(key_size, 0);
    copy_from_user_slice(UA::from_value(attr.key as usize), &mut key).await?;

    let mut value = Vec::new();
    value
        .try_reserve_exact(value_size)
        .map_err(|_| KernelError::NoMemory)?;
    value.resize(value_size, 0);
    copy_from_user_slice(UA::from_value(attr.value_or_next_key as usize), &mut value).await?;

    let mut state = BPF_STATE.lock_save_irq();
    let map = state.maps.get_mut(&map_id).ok_or(KernelError::BadFd)?;
    map.update(&key, &value, attr.flags)
        .map_err(bpf_err_to_kernel)?;
    Ok(0)
}

async fn handle_map_delete(ctx: &ProcessCtx, raw: &[u8]) -> Result<usize> {
    capsicum::check_bpf_rights(
        &ctx.shared().process,
        BpfCapRights::ALL,
        BpfCapRights::ALL,
        BpfCapRights::CAP_MODE_DEFAULT_CEILING,
        BpfCapRights::CAP_BPF_MAP_WRITE,
    )?;
    let decoded = BpfMapElemAttr::decode_delete(raw).map_err(bpf_err_to_kernel)?;
    let attr = validate_single_fetch(decoded, |_| Ok(()))?;
    let map_id = match resolve_bpf_fd(ctx, attr.map_fd)? {
        BpfObjectRef::Map(id) => id,
        BpfObjectRef::Arena(_) => return Err(KernelError::NotSupported),
        _ => return Err(KernelError::InvalidValue),
    };

    let key_size = {
        let state = BPF_STATE.lock_save_irq();
        let map = state.maps.get(&map_id).ok_or(KernelError::BadFd)?;
        map.key_size() as usize
    };
    let mut key = Vec::new();
    key.try_reserve_exact(key_size)
        .map_err(|_| KernelError::NoMemory)?;
    key.resize(key_size, 0);
    copy_from_user_slice(UA::from_value(attr.key as usize), &mut key).await?;

    let mut state = BPF_STATE.lock_save_irq();
    let map = state.maps.get_mut(&map_id).ok_or(KernelError::BadFd)?;
    map.delete(&key).map_err(bpf_err_to_kernel)?;
    Ok(0)
}

async fn handle_map_get_next_key(ctx: &ProcessCtx, raw: &[u8]) -> Result<usize> {
    capsicum::check_bpf_rights(
        &ctx.shared().process,
        BpfCapRights::ALL,
        BpfCapRights::ALL,
        BpfCapRights::CAP_MODE_DEFAULT_CEILING,
        BpfCapRights::CAP_BPF_MAP_READ,
    )?;
    let decoded = BpfMapElemAttr::decode_get_next_key(raw).map_err(bpf_err_to_kernel)?;
    let attr = validate_single_fetch(decoded, |_| Ok(()))?;
    let map_id = match resolve_bpf_fd(ctx, attr.map_fd)? {
        BpfObjectRef::Map(id) => id,
        BpfObjectRef::Arena(_) => return Err(KernelError::NotSupported),
        _ => return Err(KernelError::InvalidValue),
    };

    let key_size = {
        let state = BPF_STATE.lock_save_irq();
        let map = state.maps.get(&map_id).ok_or(KernelError::BadFd)?;
        map.key_size() as usize
    };
    let cur_key = if attr.key != 0 {
        let mut key = Vec::new();
        key.try_reserve_exact(key_size)
            .map_err(|_| KernelError::NoMemory)?;
        key.resize(key_size, 0);
        copy_from_user_slice(UA::from_value(attr.key as usize), &mut key).await?;
        Some(key)
    } else {
        None
    };

    let next = {
        let state = BPF_STATE.lock_save_irq();
        let map = state.maps.get(&map_id).ok_or(KernelError::BadFd)?;
        map.get_next_key(cur_key.as_deref())
            .map_err(bpf_err_to_kernel)?
    };
    let Some(bytes) = next else {
        return Err(KernelError::Fs(FsError::NotFound));
    };
    copy_to_user_slice(&bytes, UA::from_value(attr.value_or_next_key as usize)).await?;
    Ok(0)
}

async fn handle_prog_load(ctx: &ProcessCtx, raw: &[u8], common: BpfCommonAttr) -> Result<usize> {
    require_bpf_privilege(ctx, BpfCapRights::CAP_BPF_LOAD)?;
    let decoded = BpfProgLoadAttr::decode(raw).map_err(bpf_err_to_kernel)?;
    let attr = validate_single_fetch(decoded, BpfProgLoadAttr::validate)?;

    let log_buf = if attr.log_buf != 0 {
        attr.log_buf
    } else {
        common.log_buf
    };
    let log_size = if attr.log_buf != 0 {
        attr.log_size
    } else {
        common.log_size
    };

    let byte_len = (attr.insn_cnt as usize)
        .checked_mul(8)
        .ok_or(KernelError::Overflow)?;
    let mut insn_bytes = Vec::new();
    insn_bytes
        .try_reserve_exact(byte_len)
        .map_err(|_| KernelError::NoMemory)?;
    insn_bytes.resize(byte_len, 0);
    copy_from_user_slice(UA::from_value(attr.insns as usize), &mut insn_bytes).await?;

    let insns = match decode_program(&insn_bytes) {
        Ok(insns) => insns,
        Err(err) => {
            let msg = format!("bpf decode error: {err:?}");
            write_log_buf(log_buf, log_size, &msg).await;
            return Err(KernelError::InvalidValue);
        }
    };

    let verified = match verify(&insns, &VerifierConfig::default()) {
        Ok(prog) => prog,
        Err(err) => {
            let msg = format!("bpf verify error at pc {}: {:?}", err.pc, err.kind);
            write_log_buf(log_buf, log_size, &msg).await;
            return Err(KernelError::InvalidValue);
        }
    };

    let id = NEXT_BPF_ID.fetch_add(1, Ordering::Relaxed);
    BPF_STATE.lock_save_irq().progs.insert(
        id,
        BpfProgEntry {
            prog_type: attr.prog_type,
            expected_attach_type: attr.expected_attach_type,
            prog_name: attr.prog_name,
            verified,
        },
    );
    install_bpf_fd(ctx, BpfObjectRef::Prog(id))
}

fn handle_token_create(ctx: &ProcessCtx, raw: &[u8]) -> Result<usize> {
    require_bpf_privilege(ctx, BpfCapRights::CAP_BPF_TOKEN_DELEGATE)?;
    let decoded = BpfTokenCreateAttr::decode(raw).map_err(bpf_err_to_kernel)?;
    let attr = validate_single_fetch(decoded, |_| Ok(()))?;

    let fd = Fd(i32::try_from(attr.bpffs_fd).map_err(|_| KernelError::BadFd)?);
    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
    let fid = file.id();
    drop(file);

    // Derive monotonically from a parent token FD when provided; otherwise issue
    // a root-scoped policy.
    let policy = {
        let state = BPF_STATE.lock_save_irq();
        match state.fd_map.get(&fid).copied() {
            Some(BpfObjectRef::Token(parent_id)) => state
                .tokens
                .get(&parent_id)
                .ok_or(KernelError::BadFd)?
                .policy
                .delegate_child(&BpfTokenPolicy::ALL),
            None => BpfTokenPolicy::ALL,
            Some(_) => return Err(KernelError::InvalidValue),
        }
    };

    let id = NEXT_BPF_ID.fetch_add(1, Ordering::Relaxed);
    BPF_STATE
        .lock_save_irq()
        .tokens
        .insert(id, BpfTokenEntry { policy });
    install_bpf_fd(ctx, BpfObjectRef::Token(id))
}

fn handle_link_create(ctx: &ProcessCtx, raw: &[u8]) -> Result<usize> {
    let decoded = BpfLinkCreateAttr::decode(raw).map_err(bpf_err_to_kernel)?;
    let attr = validate_single_fetch(decoded, |_| Ok(()))?;
    let required_right = check_link_attach_allowed(attr.attach_type)?;
    capsicum::check_bpf_rights(
        &ctx.shared().process,
        BpfCapRights::ALL,
        BpfCapRights::ALL,
        BpfCapRights::CAP_MODE_DEFAULT_CEILING,
        required_right,
    )?;

    let prog_id = match resolve_bpf_fd(ctx, attr.prog_fd)? {
        BpfObjectRef::Prog(id) => id,
        _ => return Err(KernelError::InvalidValue),
    };

    let id = NEXT_BPF_ID.fetch_add(1, Ordering::Relaxed);
    BPF_STATE.lock_save_irq().links.insert(
        id,
        BpfLinkEntry {
            prog_id,
            target_fd: attr.target_fd,
            attach_type: attr.attach_type,
        },
    );
    install_bpf_fd(ctx, BpfObjectRef::Link(id))
}
