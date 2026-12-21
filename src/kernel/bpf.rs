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
    memory::address::{TUA, UA},
    proc::caps::CapabilitiesFlags,
};
use libkernel_bpf::{
    arena::{ARENA_PAGE_SIZE, ArenaMap, ArenaStats},
    bpffs::{BPFFS_MAX_PATH_LEN, BpffsObject, BpffsTable},
    hooks::{BpfHookProfile, TraceHookKind},
    interp::{ExecContext, ExecResult, NoopDispatcher, execute},
    isa::{BpfInsn, decode_program},
    maps::{BpfMap, DEFAULT_MAX_CPUS, QuotaAccount},
    stream::BpfStreamSet,
    uapi::{
        BPF_OBJ_NAME_LEN, BPF_PROG_TYPE_LSM, BPF_PROG_TYPE_STRUCT_OPS, BpfCmd, BpfCommonAttr,
        BpfError, BpfJitGateMode, BpfLinkCreateAttr, BpfMapCreateAttr, BpfMapElemAttr, BpfMapType,
        BpfObjAttr, BpfProgLoadAttr, BpfProgStreamOpenAttr, BpfProgStreamReadAttr,
        BpfProgTestRunAttr, BpfSyscallRequest, BpfTokenCreateAttr, MAX_BPF_ATTR_SIZE,
        MAX_SCX_SLICE_NS, ScxDispatchRequest, check_jit_exec_gate, check_lsm_attach_policy,
        check_scx_rt_isolation,
    },
    verifier::{VerifiedProgram, VerifierConfig, verify},
};
use libkernel_bpf_jit::{
    BpfJitPolicy, DispatchPlan, JitArch, JitConfig, JitError, WxJitSlot, WxSealState,
    compile_for_arch,
};
use libkernel_security::{
    SecurityError,
    bpf_cap::{BpfCapRights, BpfTokenPolicy},
    toctou::SingleFetchGuard,
};

use crate::{
    fs::{fops::FileOps, open_file::OpenFile},
    memory::{
        shared_anon::SharedAnon,
        uaccess::{copy_from_user_slice, copy_to_user_slice, cstr::UserCStr},
    },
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
/// OpenBSD-style default JIT policy: pure-safe interpreter only (zero native JIT emission).
const ACTIVE_JIT_POLICY: BpfJitPolicy = BpfJitPolicy::InterpreterOnly;
/// Matching `libkernel-bpf` execution gate mode for defense-in-depth cross-checking.
const ACTIVE_JIT_GATE_MODE: BpfJitGateMode = BpfJitGateMode::InterpreterOnly;

/// Return the [`JitArch`] corresponding to the running kernel target.
const fn host_jit_arch() -> JitArch {
    #[cfg(target_arch = "aarch64")]
    {
        JitArch::Aarch64
    }
    #[cfg(target_arch = "riscv64")]
    {
        JitArch::Riscv64
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    {
        JitArch::X86_64
    }
}

/// Extract the low 64 CPU bits from a scheduler `CpuMask`.
fn cpu_mask_to_u64(mask: crate::sched::sched_task::CpuMask) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&mask[..8]);
    u64::from_le_bytes(bytes)
}

/// Map a [`JitError`] from `libkernel-bpf-jit` to Moss's [`KernelError`].
const fn jit_err_to_kernel(err: JitError) -> KernelError {
    match err {
        JitError::PolicyDisabled | JitError::InvalidSealTransition { .. } => {
            KernelError::NotPermitted
        }
        JitError::UnsupportedArch(_) => KernelError::NotSupported,
        JitError::ImageTooLarge { .. } => KernelError::TooLarge,
        _ => KernelError::InvalidValue,
    }
}
/// Default `sched_ext` dispatch slice budget (10 ms, within `MAX_SCX_SLICE_NS`).
const DEFAULT_SCX_SLICE_NS: u64 = if 10_000_000 < MAX_SCX_SLICE_NS {
    10_000_000
} else {
    MAX_SCX_SLICE_NS
};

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
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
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

    const fn from_bpffs(obj: BpffsObject) -> Option<Self> {
        match obj {
            BpffsObject::Map(id) => Some(Self::Map(id)),
            BpffsObject::Arena { id, .. } => Some(Self::Arena(id)),
            BpffsObject::Prog(id) => Some(Self::Prog(id)),
            BpffsObject::Link(id) => Some(Self::Link(id)),
            BpffsObject::TokenMount(id) => Some(Self::Token(id)),
        }
    }
}

/// Bitmask of `bpf(2)` commands permitted to non-admin `CAP_BPF` tokens
/// (excludes `BPF_TOKEN_CREATE` delegation escalation).
const NON_ADMIN_TOKEN_CMD_MASK: u64 = (1u64 << (BpfCmd::MapCreate as u32))
    | (1u64 << (BpfCmd::MapLookupElem as u32))
    | (1u64 << (BpfCmd::MapUpdateElem as u32))
    | (1u64 << (BpfCmd::MapDeleteElem as u32))
    | (1u64 << (BpfCmd::MapGetNextKey as u32))
    | (1u64 << (BpfCmd::ProgLoad as u32))
    | (1u64 << (BpfCmd::ObjPin as u32))
    | (1u64 << (BpfCmd::ObjGet as u32))
    | (1u64 << (BpfCmd::ProgRun as u32))
    | (1u64 << (BpfCmd::LinkCreate as u32));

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
    /// Lazily allocated shared VM backing for `MAP_SHARED` `mmap` of `BPF_MAP_TYPE_ARENA`.
    arena_backings: BTreeMap<u64, Arc<SharedAnon>>,
    progs: BTreeMap<u64, BpfProgEntry>,
    tokens: BTreeMap<u64, BpfTokenEntry>,
    links: BTreeMap<u64, BpfLinkEntry>,
    streams: BTreeMap<u64, BpfStreamSet>,
    bpffs: BpffsTable,
    /// Maps `OpenFile::id()` to the owning [`BpfObjectRef`].
    fd_map: BTreeMap<u64, BpfObjectRef>,
    /// Active open-FD reference count per BPF object.
    fd_refs: BTreeMap<BpfObjectRef, u64>,
    /// Active `/sys/fs/bpf` pin reference count per BPF object.
    pin_refs: BTreeMap<BpfObjectRef, u64>,
    quota: Option<Arc<KernelBpfQuota>>,
}

impl BpfState {
    const fn new() -> Self {
        Self {
            maps: BTreeMap::new(),
            arenas: BTreeMap::new(),
            arena_backings: BTreeMap::new(),
            progs: BTreeMap::new(),
            tokens: BTreeMap::new(),
            links: BTreeMap::new(),
            streams: BTreeMap::new(),
            bpffs: BpffsTable::new(),
            fd_map: BTreeMap::new(),
            fd_refs: BTreeMap::new(),
            pin_refs: BTreeMap::new(),
            quota: None,
        }
    }

    fn quota(&mut self) -> Arc<KernelBpfQuota> {
        self.quota
            .get_or_insert_with(|| Arc::new(KernelBpfQuota::new(DEFAULT_BPF_QUOTA_BYTES)))
            .clone()
    }

    fn object_exists(&self, obj: BpfObjectRef) -> bool {
        match obj {
            BpfObjectRef::Map(id) => self.maps.contains_key(&id),
            BpfObjectRef::Arena(id) => self.arenas.contains_key(&id),
            BpfObjectRef::Prog(id) => self.progs.contains_key(&id),
            BpfObjectRef::Token(id) => self.tokens.contains_key(&id),
            BpfObjectRef::Link(id) => self.links.contains_key(&id),
        }
    }

    fn remove_object(&mut self, obj: BpfObjectRef, open_file_id: u64) {
        if open_file_id != 0 {
            self.fd_map.remove(&open_file_id);
        }
        let fds_left = match self.fd_refs.get_mut(&obj) {
            Some(cnt) if *cnt > 1 => {
                *cnt -= 1;
                *cnt
            }
            Some(_) => {
                self.fd_refs.remove(&obj);
                0
            }
            None => 0,
        };
        let pins_left = self.pin_refs.get(&obj).copied().unwrap_or(0);
        if fds_left > 0 || pins_left > 0 {
            return;
        }
        match obj {
            BpfObjectRef::Map(id) => {
                self.maps.remove(&id);
            }
            BpfObjectRef::Arena(id) => {
                self.arenas.remove(&id);
                self.arena_backings.remove(&id);
            }
            BpfObjectRef::Prog(id) => {
                self.progs.remove(&id);
                self.streams.remove(&id);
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

    fn mmap_shared(&mut self, offset: u64, len: usize) -> Option<Result<(Arc<SharedAnon>, u64)>> {
        let id = match self.obj {
            BpfObjectRef::Arena(id) => id,
            _ => return None,
        };
        if len == 0 {
            return Some(Err(KernelError::InvalidValue));
        }
        let Ok(map_len) = u64::try_from(len) else {
            return Some(Err(KernelError::InvalidValue));
        };
        let mut state = BPF_STATE.lock_save_irq();
        let state = &mut *state;
        let Some(arena) = state.arenas.get_mut(&id) else {
            return Some(Err(KernelError::BadFd));
        };
        if let Err(err) = arena.reserve_external_range(offset, map_len) {
            return Some(Err(bpf_err_to_kernel(err)));
        }
        let backing = state
            .arena_backings
            .entry(id)
            .or_insert_with(|| Arc::new(SharedAnon::new()))
            .clone();
        Some(Ok((backing, offset)))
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
    {
        let mut state = BPF_STATE.lock_save_irq();
        state.fd_map.insert(fid, obj);
        let cnt = state.fd_refs.entry(obj).or_insert(0);
        *cnt = cnt.saturating_add(1);
    }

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

/// Query sparse backing and quota stats for a live `BPF_MAP_TYPE_ARENA` object.
#[allow(dead_code)]
pub fn arena_stats(id: u64) -> Option<ArenaStats> {
    BPF_STATE
        .lock_save_irq()
        .arenas
        .get(&id)
        .map(ArenaMap::stats)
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
    dispatch_bpf(ctx, req.cmd, attr, &raw, req.common).await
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
    dispatch_bpf(ctx, req.cmd, attr, &raw, common).await
}

async fn dispatch_bpf(
    ctx: &ProcessCtx,
    cmd: BpfCmd,
    attr_ua: UA,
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
        BpfCmd::ObjPin => handle_obj_pin(ctx, raw).await,
        BpfCmd::ObjGet => handle_obj_get(ctx, raw).await,
        BpfCmd::ProgRun => handle_prog_run(ctx, attr_ua, raw).await,
        BpfCmd::TokenCreate => handle_token_create(ctx, raw),
        BpfCmd::LinkCreate => handle_link_create(ctx, raw),
        BpfCmd::ProgStreamReadByFd => handle_prog_stream_read_by_fd(ctx, raw).await,
        BpfCmd::ProgStreamOpen => handle_prog_stream_open(ctx, raw),
    }
}

async fn handle_map_create(ctx: &ProcessCtx, raw: &[u8]) -> Result<usize> {
    capsicum::check_bpf_rights(
        &ctx.shared().process,
        BpfCapRights::ALL,
        BpfCapRights::ALL,
        BpfCapRights::CAP_MODE_DEFAULT_CEILING,
        BpfCapRights::CAP_BPF_MAP_CREATE,
    )?;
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
                (map_attr.max_entries as u64).saturating_mul(ARENA_PAGE_SIZE as u64)
            };
            let max_pages = (vsize / (ARENA_PAGE_SIZE as u64))
                .min(DEFAULT_ARENA_MAX_PAGES as u64)
                .max(1) as usize;
            let arena = ArenaMap::new(vsize, max_pages, quota).map_err(bpf_err_to_kernel)?;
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

    // Enforce CAP_SYS_ADMIN and policy gates for LSM and sched_ext struct_ops programs.
    if attr.prog_type == BPF_PROG_TYPE_LSM || attr.prog_type == BPF_PROG_TYPE_STRUCT_OPS {
        let is_sys_admin = {
            let caller = current_work();
            let creds = caller.creds.lock_save_irq();
            let euid: u32 = creds.euid().into();
            euid == 0 || creds.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN)
        };
        if !is_sys_admin {
            return Err(KernelError::NotPermitted);
        }
        if attr.prog_type == BPF_PROG_TYPE_LSM {
            check_lsm_attach_policy(
                attr.attach_btf_id,
                !matches!(ACTIVE_HOOK_PROFILE, BpfHookProfile::Off),
            )
            .map_err(bpf_err_to_kernel)?;
        } else {
            let rt_isolated_mask = crate::sched::rt_isolated_cpu_mask();
            let target_cpu_mask = crate::sched::current_cpu_mask()
                .map(cpu_mask_to_u64)
                .unwrap_or(1);
            check_scx_rt_isolation(ScxDispatchRequest {
                rt_isolated_mask,
                target_cpu_mask,
                slice_ns: DEFAULT_SCX_SLICE_NS,
                ops_flags: attr.prog_flags as u64,
            })
            .map_err(bpf_err_to_kernel)?;
        }
    }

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

    let streams = BpfStreamSet::new_default().map_err(bpf_err_to_kernel)?;
    let id = NEXT_BPF_ID.fetch_add(1, Ordering::Relaxed);
    {
        let mut state = BPF_STATE.lock_save_irq();
        state.progs.insert(
            id,
            BpfProgEntry {
                prog_type: attr.prog_type,
                expected_attach_type: attr.expected_attach_type,
                prog_name: attr.prog_name,
                verified,
            },
        );
        state.streams.insert(id, streams);
    }
    install_bpf_fd(ctx, BpfObjectRef::Prog(id))
}

/// Copy a bounded NUL-terminated `bpffs` path once from userspace using
/// `UserCStr::copy_raw_from_user` (stopping at the terminating NUL so short
/// valid paths near a page boundary never spuriously fault) and normalize an
/// optional `/sys/fs/bpf/` mount prefix.
async fn copy_bpffs_path(user_ptr: u64) -> Result<alloc::string::String> {
    let max_copy = BPFFS_MAX_PATH_LEN + 16;
    let mut buf = Vec::new();
    buf.try_reserve_exact(max_copy)
        .map_err(|_| KernelError::NoMemory)?;
    buf.resize(max_copy, 0);
    let raw_bytes = UserCStr::from_ptr(TUA::from_value(user_ptr as usize))
        .copy_raw_from_user(&mut buf)
        .await
        .map_err(|err| match err {
            KernelError::BufferFull => KernelError::NameTooLong,
            other => other,
        })?;
    let raw = core::str::from_utf8(raw_bytes).map_err(|_| KernelError::InvalidValue)?;
    let rel = raw.strip_prefix("/sys/fs/bpf/").unwrap_or(raw);
    Ok(alloc::string::String::from(rel))
}

async fn handle_prog_stream_read_by_fd(ctx: &ProcessCtx, raw: &[u8]) -> Result<usize> {
    let decoded = BpfProgStreamReadAttr::decode(raw).map_err(bpf_err_to_kernel)?;
    let attr = validate_single_fetch(decoded, BpfProgStreamReadAttr::validate)?;
    let prog_id = match resolve_bpf_fd(ctx, attr.prog_fd)? {
        BpfObjectRef::Prog(id) => id,
        _ => return Err(KernelError::InvalidValue),
    };

    if attr.len == 0 {
        return Ok(0);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(attr.len as usize)
        .map_err(|_| KernelError::NoMemory)?;
    out.resize(attr.len as usize, 0);

    let read_res = {
        let state = BPF_STATE.lock_save_irq();
        let streams = state.streams.get(&prog_id).ok_or(KernelError::BadFd)?;
        streams
            .prog_stream_read(attr.stream_id, &mut out, attr.flags)
            .map_err(bpf_err_to_kernel)?
    };
    if read_res.bytes_read > 0 {
        copy_to_user_slice(
            &out[..read_res.bytes_read],
            UA::from_value(attr.stream_buf as usize),
        )
        .await?;
    }
    Ok(read_res.bytes_read)
}

/// Anonymous read-only FD created by Linux v7.4 `BPF_PROG_STREAM_OPEN` (cmd `39`).
struct BpfStreamFileOps {
    prog_id: u64,
    stream_id: u32,
}

#[async_trait]
impl FileOps for BpfStreamFileOps {
    fn anonymous_name(&self) -> Option<&'static str> {
        Some("bpf-stream")
    }

    async fn readat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        let max_len = count.min(libkernel_bpf::MAX_BPF_STREAM_READ_LEN as usize);
        let mut out = Vec::new();
        out.try_reserve_exact(max_len)
            .map_err(|_| KernelError::NoMemory)?;
        out.resize(max_len, 0);
        let read_res = {
            let state = BPF_STATE.lock_save_irq();
            let streams = state.streams.get(&self.prog_id).ok_or(KernelError::BadFd)?;
            streams
                .prog_stream_read(self.stream_id, &mut out, 0)
                .map_err(bpf_err_to_kernel)?
        };
        if read_res.bytes_read > 0 {
            copy_to_user_slice(&out[..read_res.bytes_read], buf).await?;
        }
        Ok(read_res.bytes_read)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::BadFd)
    }
}

fn handle_prog_stream_open(ctx: &ProcessCtx, raw: &[u8]) -> Result<usize> {
    let has_perfmon = {
        let caller = current_work();
        let creds = caller.creds.lock_save_irq();
        let euid: u32 = creds.euid().into();
        euid == 0
            || creds.caps().is_capable(CapabilitiesFlags::CAP_PERFMON)
            || creds.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN)
    };
    if !has_perfmon {
        return Err(KernelError::NotPermitted);
    }
    let decoded = BpfProgStreamOpenAttr::decode(raw).map_err(bpf_err_to_kernel)?;
    let attr = validate_single_fetch(decoded, BpfProgStreamOpenAttr::validate)?;
    let prog_id = match resolve_bpf_fd(ctx, attr.prog_fd)? {
        BpfObjectRef::Prog(id) => id,
        _ => return Err(KernelError::InvalidValue),
    };
    {
        let state = BPF_STATE.lock_save_irq();
        if !state.streams.contains_key(&prog_id) {
            return Err(KernelError::BadFd);
        }
    }
    let mut open_flags = OpenFlags::O_RDONLY | OpenFlags::O_CLOEXEC;
    if (attr.flags & libkernel_bpf::BPF_F_STREAM_NONBLOCK) != 0 {
        open_flags |= OpenFlags::O_NONBLOCK;
    }
    let file = Arc::new(OpenFile::new(
        Box::new(BpfStreamFileOps {
            prog_id,
            stream_id: attr.stream_id,
        }),
        open_flags,
    ));
    let fd = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, FdFlags::CLOEXEC)?;
    Ok(fd.as_raw() as usize)
}

async fn handle_obj_pin(ctx: &ProcessCtx, raw: &[u8]) -> Result<usize> {
    let decoded = BpfObjAttr::decode_pin(raw).map_err(bpf_err_to_kernel)?;
    let attr = validate_single_fetch(decoded, |_| Ok(()))?;
    let path = copy_bpffs_path(attr.pathname).await?;
    let obj = resolve_bpf_fd(ctx, attr.bpf_fd)?;

    let mut state = BPF_STATE.lock_save_irq();
    let bpffs_obj = match obj {
        BpfObjectRef::Map(id) => BpffsObject::Map(id),
        BpfObjectRef::Arena(id) => {
            let size = state.arenas.get(&id).ok_or(KernelError::BadFd)?.file_size();
            BpffsObject::Arena { id, size }
        }
        BpfObjectRef::Prog(id) => BpffsObject::Prog(id),
        BpfObjectRef::Link(id) => BpffsObject::Link(id),
        BpfObjectRef::Token(id) => BpffsObject::TokenMount(id),
    };
    state
        .bpffs
        .pin(&path, bpffs_obj)
        .map_err(bpf_err_to_kernel)?;
    let pins = state.pin_refs.entry(obj).or_insert(0);
    *pins = pins.saturating_add(1);
    Ok(0)
}

async fn handle_obj_get(ctx: &ProcessCtx, raw: &[u8]) -> Result<usize> {
    let decoded = BpfObjAttr::decode_get(raw).map_err(bpf_err_to_kernel)?;
    let attr = validate_single_fetch(decoded, |_| Ok(()))?;
    let path = copy_bpffs_path(attr.pathname).await?;

    let obj = {
        let state = BPF_STATE.lock_save_irq();
        let bpffs_obj = state.bpffs.lookup(&path).map_err(bpf_err_to_kernel)?;
        let obj = BpfObjectRef::from_bpffs(bpffs_obj).ok_or(KernelError::Fs(FsError::NotFound))?;
        if !state.object_exists(obj) {
            return Err(KernelError::Fs(FsError::NotFound));
        }
        obj
    };
    install_bpf_fd(ctx, obj)
}

async fn handle_prog_run(ctx: &ProcessCtx, attr_ua: UA, raw: &[u8]) -> Result<usize> {
    require_bpf_privilege(ctx, BpfCapRights::CAP_BPF_LOAD)?;
    // Enforce OpenBSD-style interpreter-only / HVCI W^X gate before executing.
    let jit_slot =
        WxJitSlot::from_image_state(WxSealState::Writable, 0, false).map_err(jit_err_to_kernel)?;
    let jit_hvci_ok = jit_slot
        .check_exec(ACTIVE_JIT_POLICY, true)
        .map_err(jit_err_to_kernel)?;
    let use_jit =
        check_jit_exec_gate(ACTIVE_JIT_GATE_MODE, true, false, false).map_err(bpf_err_to_kernel)?;
    if jit_hvci_ok || use_jit {
        return Err(KernelError::NotSupported);
    }
    let decoded = BpfProgTestRunAttr::decode(raw).map_err(bpf_err_to_kernel)?;
    let attr = validate_single_fetch(decoded, BpfProgTestRunAttr::validate)?;
    let prog_id = match resolve_bpf_fd(ctx, attr.prog_fd)? {
        BpfObjectRef::Prog(id) => id,
        _ => return Err(KernelError::InvalidValue),
    };

    let verified: VerifiedProgram = {
        let state = BPF_STATE.lock_save_irq();
        let entry = state.progs.get(&prog_id).ok_or(KernelError::BadFd)?;
        entry.verified.clone()
    };
    let jit_cfg = JitConfig {
        policy: ACTIVE_JIT_POLICY,
        ..JitConfig::default()
    };
    match compile_for_arch(&verified, host_jit_arch(), &jit_cfg).map_err(jit_err_to_kernel)? {
        DispatchPlan::Interpreter => {}
        DispatchPlan::Jit(_) => return Err(KernelError::NotSupported),
    }
    let insns: &[BpfInsn] = verified.insns();

    // Prefer `ctx_in` when supplied; otherwise use `data_in` as the program context.
    let (in_ptr, in_len, out_ptr, out_len) = if attr.ctx_in != 0 {
        (
            attr.ctx_in,
            attr.ctx_size_in as usize,
            attr.ctx_out,
            attr.ctx_size_out as usize,
        )
    } else {
        (
            attr.data_in,
            attr.data_size_in as usize,
            attr.data_out,
            attr.data_size_out as usize,
        )
    };
    let mut ctx_buf = Vec::new();
    let buf_cap = in_len.max(out_len).max(64);
    ctx_buf
        .try_reserve_exact(buf_cap)
        .map_err(|_| KernelError::NoMemory)?;
    ctx_buf.resize(buf_cap, 0);
    if in_ptr != 0 && in_len > 0 {
        copy_from_user_slice(UA::from_value(in_ptr as usize), &mut ctx_buf[..in_len]).await?;
    }

    let mut arena_buf = [0u8; 0];
    let repeat = attr.effective_repeat();
    let mut last_retval = 0u32;
    for _ in 0..repeat {
        let mut env = ExecContext::new(&mut ctx_buf, &mut arena_buf);
        match execute(insns, &mut env, &mut NoopDispatcher)
            .map_err(|_| KernelError::InvalidValue)?
        {
            ExecResult::Returned(v) | ExecResult::Threw(v) => last_retval = v as u32,
        }
    }

    if out_ptr != 0 && out_len > 0 {
        copy_to_user_slice(&ctx_buf[..out_len], UA::from_value(out_ptr as usize)).await?;
    }
    if raw.len() >= 8 {
        let rv_addr = attr_ua.value().checked_add(4).ok_or(KernelError::Fault)?;
        copy_to_user_slice(&last_retval.to_le_bytes(), UA::from_value(rv_addr)).await?;
    }
    if raw.len() >= 40 {
        let dur_addr = attr_ua.value().checked_add(36).ok_or(KernelError::Fault)?;
        copy_to_user_slice(&0u32.to_le_bytes(), UA::from_value(dur_addr)).await?;
    }
    Ok(0)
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

    let is_sys_admin = {
        let caller = current_work();
        let creds = caller.creds.lock_save_irq();
        let euid: u32 = creds.euid().into();
        euid == 0 || creds.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN)
    };
    let root_policy = if is_sys_admin {
        BpfTokenPolicy::ALL
    } else {
        BpfTokenPolicy::new(NON_ADMIN_TOKEN_CMD_MASK, u64::MAX, u64::MAX, u128::MAX)
    };

    // Derive monotonically from a parent token FD when provided; otherwise issue
    // a policy scoped to the caller's privilege level.
    let policy = {
        let state = BPF_STATE.lock_save_irq();
        match state.fd_map.get(&fid).copied() {
            Some(BpfObjectRef::Token(parent_id)) => state
                .tokens
                .get(&parent_id)
                .ok_or(KernelError::BadFd)?
                .policy
                .delegate_child(&root_policy),
            None => root_policy,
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
