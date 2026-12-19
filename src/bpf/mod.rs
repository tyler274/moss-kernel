//! Minimal kernel-facing `sys_bpf(2)` dispatch glue delegating all protocol,
//! quota, map, arena, stream, and `bpffs` invariants to pure-safe `libkernel-bpf`.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use elymalloc_core::{ArenaConfig, ArenaQuota};
use libkernel::{
    error::{FsError, KernelError, Result},
    memory::address::UA,
};
use libkernel_bpf::{
    arena::ArenaMap,
    bpffs::BpffsTable,
    maps::{BpfMap, DEFAULT_MAX_CPUS, QuotaAccount},
    stream::BpfStreamSet,
    uapi::{
        BpfCmd, BpfError, BpfMapCreateAttr, BpfMapType, MAX_BPF_ATTR_SIZE, validate_extensible_attr,
    },
};

use crate::{
    memory::uaccess::copy_from_user_slice, sched::syscall_ctx::ProcessCtx, sync::SpinLock,
};

/// Default per-subsystem BPF quota cap (64 MiB) backed by `RT-M3` `ArenaQuota`.
const DEFAULT_BPF_QUOTA_BYTES: usize = 64 * 1024 * 1024;
/// Default physical page cap for file-backed `BPF_MAP_TYPE_ARENA` (4096 pages = 16 MiB).
const DEFAULT_ARENA_MAX_PAGES: usize = 4096;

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

/// Minimal kernel-owned BPF state table protected by `SpinLock`.
#[allow(dead_code)]
struct BpfState {
    maps: BTreeMap<u64, BpfMap<KernelBpfQuota>>,
    arenas: BTreeMap<u64, ArenaMap<KernelBpfQuota>>,
    streams: BTreeMap<u64, BpfStreamSet>,
    bpffs: BpffsTable,
    quota: Option<Arc<KernelBpfQuota>>,
}

impl BpfState {
    const fn new() -> Self {
        Self {
            maps: BTreeMap::new(),
            arenas: BTreeMap::new(),
            streams: BTreeMap::new(),
            bpffs: BpffsTable::new(),
            quota: None,
        }
    }

    fn quota(&mut self) -> Arc<KernelBpfQuota> {
        self.quota
            .get_or_insert_with(|| Arc::new(KernelBpfQuota::new(DEFAULT_BPF_QUOTA_BYTES)))
            .clone()
    }
}

static NEXT_BPF_ID: AtomicU64 = AtomicU64::new(1);
static BPF_STATE: SpinLock<BpfState> = SpinLock::new(BpfState::new());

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

/// Linux `sys_bpf(int cmd, union bpf_attr *attr, unsigned int size)`.
///
/// Validates `cmd` and the extensible attribute envelope using `libkernel-bpf` before
/// dispatching supported core commands. Unimplemented sub-commands return
/// [`KernelError::NotSupported`] (`-EOPNOTSUPP` / `-ENOSYS`).
pub async fn sys_bpf(_ctx: &ProcessCtx, cmd: u32, attr: UA, size: usize) -> Result<usize> {
    let cmd = BpfCmd::from_raw(cmd).map_err(bpf_err_to_kernel)?;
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

    match cmd {
        BpfCmd::MapCreate => {
            let map_attr = BpfMapCreateAttr::decode(&raw).map_err(bpf_err_to_kernel)?;
            let mut state = BPF_STATE.lock_save_irq();
            let quota = state.quota();
            let id = NEXT_BPF_ID.fetch_add(1, Ordering::Relaxed);
            if map_attr.map_type == BpfMapType::Arena {
                let vsize = if map_attr.map_extra > 0 {
                    map_attr.map_extra
                } else {
                    (map_attr.max_entries as u64) * 4096
                };
                let arena = ArenaMap::new(vsize, DEFAULT_ARENA_MAX_PAGES, quota)
                    .map_err(bpf_err_to_kernel)?;
                state.arenas.insert(id, arena);
            } else {
                let map = BpfMap::create(&map_attr, DEFAULT_MAX_CPUS, quota)
                    .map_err(bpf_err_to_kernel)?;
                state.maps.insert(id, map);
            }
            Ok(id as usize)
        }
        BpfCmd::MapLookupElem
        | BpfCmd::MapUpdateElem
        | BpfCmd::MapDeleteElem
        | BpfCmd::MapGetNextKey
        | BpfCmd::ProgLoad
        | BpfCmd::ObjPin
        | BpfCmd::ObjGet
        | BpfCmd::ProgRun
        | BpfCmd::LinkCreate
        | BpfCmd::TokenCreate
        | BpfCmd::ProgStreamReadByFd => {
            let _ = validate_extensible_attr(&raw, size).map_err(bpf_err_to_kernel)?;
            Err(KernelError::NotSupported)
        }
    }
}
