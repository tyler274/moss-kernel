//! User-mode page fault handling (`userfaultfd(2)`) kernel facade backed by
//! the pure-safe `#![forbid(unsafe_code)]` crate [`libkernel_userfaultfd`].

use alloc::{boxed::Box, sync::Arc, sync::Weak, vec::Vec};
use async_trait::async_trait;
use core::{
    mem::size_of,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use libkernel::{
    error::{FsError, KernelError, MapError, Result},
    fs::OpenFlags,
    memory::{
        PAGE_SIZE,
        address::{TUA, UA, VA},
        address_space::{AccessKind, UserAddressSpace},
        paging::permissions::PtePermissions,
        region::VirtMemoryRegion,
    },
    pkru::{SecretPagePolicy, UffdError as UffdPolicyError, UffdFaultMode, UffdUserModeOnlyPolicy},
    sync::{
        condvar::{CondVar, WakeupType},
        once_lock::OnceLock,
    },
};
use libkernel_userfaultfd::{
    O_CLOEXEC_RAW, O_NONBLOCK_RAW, PagefaultEvent, RegisteredRangeSet, UFFD_API_IOCTLS,
    UFFD_API_RANGE_IOCTLS, UFFD_EVENT_PAGEFAULT, UFFDIO_API, UFFDIO_COPY,
    UFFDIO_COPY_MODE_DONTWAKE, UFFDIO_REGISTER, UFFDIO_REGISTER_MODE_MISSING, UFFDIO_UNREGISTER,
    UFFDIO_WAKE, UFFDIO_ZEROPAGE, UFFDIO_ZEROPAGE_MODE_DONTWAKE, UffdReadQueue, UffdRegistry,
    validate_api_handshake, validate_create_flags, validate_page_range,
};

use crate::{
    arch::ArchImpl,
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    memory::{
        memfd_secret::{MEMFD_SECRET_VMA_NAME, map_secret_err},
        page::ClaimedPage,
        uaccess::{copy_from_user, copy_from_user_slice, copy_to_user},
    },
    process::{ProcVM, fd_table::FdFlags},
    sched::syscall_ctx::ProcessCtx,
    sync::SpinLock,
};

#[repr(C)]
#[derive(Clone, Copy, Default, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
struct UffdioApi {
    api: u64,
    features: u64,
    ioctls: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
struct UffdioRange {
    start: u64,
    len: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
struct UffdioRegister {
    range: UffdioRange,
    mode: u64,
    ioctls: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
struct UffdioCopy {
    dst: u64,
    src: u64,
    len: u64,
    mode: u64,
    copy: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
struct UffdioZeroPage {
    range: UffdioRange,
    mode: u64,
    zeropage: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
struct UffdMsg {
    event: u8,
    reserved1: u8,
    reserved2: u16,
    reserved3: u32,
    arg: [u64; 3],
}

crate::impl_user_copyable_pod!(
    UffdioApi,
    UffdioRange,
    UffdioRegister,
    UffdioCopy,
    UffdioZeroPage,
    UffdMsg
);

fn check_range(start: u64, len: u64) -> Result<(usize, usize)> {
    validate_page_range(start, len, PAGE_SIZE).map_err(|_| KernelError::InvalidValue)
}

struct FaultWaitState {
    wake_seq: u64,
    closed: bool,
}

pub struct UffdState {
    vm_key: usize,
    proc_vm: Weak<SpinLock<ProcVM>>,
    policy: UffdUserModeOnlyPolicy,
    api_initialized: AtomicBool,
    ranges: SpinLock<RegisteredRangeSet>,
    read_cv: CondVar<UffdReadQueue<UffdMsg>, ArchImpl>,
    fault_cv: CondVar<FaultWaitState, ArchImpl>,
    wake_seq: AtomicU64,
}

impl UffdState {
    fn new(vm_key: usize, proc_vm: Weak<SpinLock<ProcVM>>, policy: UffdUserModeOnlyPolicy) -> Self {
        Self {
            vm_key,
            proc_vm,
            policy,
            api_initialized: AtomicBool::new(false),
            ranges: SpinLock::new(RegisteredRangeSet::new()),
            read_cv: CondVar::new(UffdReadQueue::new()),
            fault_cv: CondVar::new(FaultWaitState {
                wake_seq: 0,
                closed: false,
            }),
            wake_seq: AtomicU64::new(0),
        }
    }

    fn covers(&self, page_addr: usize) -> bool {
        self.ranges.lock_save_irq().covers(page_addr)
    }

    fn notify_fault_waiters(&self) {
        let seq = self.wake_seq.fetch_add(1, Ordering::AcqRel) + 1;
        self.fault_cv.update(|st| {
            st.wake_seq = seq;
            WakeupType::All
        });
    }

    fn enqueue_pagefault(&self, page_va: VA, access_kind: AccessKind) {
        let ev = PagefaultEvent::new(page_va.value() as u64, access_kind == AccessKind::Write);
        let msg = UffdMsg {
            event: UFFD_EVENT_PAGEFAULT,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            arg: [ev.flags, ev.address, 0],
        };
        self.read_cv.update(|q| {
            q.push(msg);
            WakeupType::All
        });
    }
}

static UFFD_REGISTRY: OnceLock<SpinLock<UffdRegistry<Weak<UffdState>>>, ArchImpl> = OnceLock::new();

fn registry() -> &'static SpinLock<UffdRegistry<Weak<UffdState>>> {
    UFFD_REGISTRY.get_or_init(|| SpinLock::new(UffdRegistry::new()))
}

fn find_covering_uffd(vm_key: usize, page_addr: usize, from_user: bool) -> Option<Arc<UffdState>> {
    let mode = if from_user {
        UffdFaultMode::User
    } else {
        UffdFaultMode::Kernel
    };
    let states = registry()
        .lock_save_irq()
        .collect_live(vm_key, Weak::upgrade);
    states
        .into_iter()
        .find(|state| state.policy.check_fault(mode).is_ok() && state.covers(page_addr))
}

/// Removes any `userfaultfd` registrations covering `[start, end)` on `munmap`.
pub fn unregister_range(vm_key: usize, start: usize, end: usize) {
    let Some(reg) = UFFD_REGISTRY.get() else {
        return;
    };
    let states: Vec<Arc<UffdState>> = reg.lock_save_irq().collect_live(vm_key, Weak::upgrade);
    for state in states {
        if state.ranges.lock_save_irq().unregister_range(start, end) {
            state.notify_fault_waiters();
        }
    }
}

/// Checks whether a missing-page fault is handled by a registered `userfaultfd`.
pub fn maybe_defer_fault(
    proc_vm: &Arc<SpinLock<ProcVM>>,
    page_va: VA,
    access_kind: AccessKind,
    from_user: bool,
) -> Option<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
    let vm_key = Arc::as_ptr(proc_vm) as usize;
    let uffd = find_covering_uffd(vm_key, page_va.value(), from_user)?;
    let proc_vm = Arc::clone(proc_vm);

    Some(Box::new(async move {
        let mut seen_seq = uffd.wake_seq.load(Ordering::Acquire);
        if proc_vm
            .lock_save_irq()
            .mm_mut()
            .address_space_mut()
            .translate(page_va)
            .is_some()
        {
            return Ok(());
        }
        if !uffd.covers(page_va.value()) {
            return Ok(());
        }

        uffd.enqueue_pagefault(page_va, access_kind);

        loop {
            if proc_vm
                .lock_save_irq()
                .mm_mut()
                .address_space_mut()
                .translate(page_va)
                .is_some()
            {
                return Ok(());
            }
            if !uffd.covers(page_va.value()) {
                return Ok(());
            }

            let next_seq = uffd
                .fault_cv
                .wait_until(|st| (st.closed || st.wake_seq != seen_seq).then_some(st.wake_seq))
                .await;
            if next_seq == seen_seq {
                return Ok(());
            }
            seen_seq = next_seq;
        }
    }))
}

struct UffdFileOps(Arc<UffdState>);

impl Drop for UffdFileOps {
    fn drop(&mut self) {
        let state = &self.0;
        state.ranges.lock_save_irq().clear();
        state.read_cv.update(|q| {
            q.close();
            WakeupType::All
        });
        state.fault_cv.update(|st| {
            st.closed = true;
            WakeupType::All
        });
        if let Some(reg) = UFFD_REGISTRY.get() {
            reg.lock_save_irq().prune(state.vm_key, |w| {
                w.strong_count() > 0 && !core::ptr::eq(w.as_ptr(), Arc::as_ptr(state))
            });
        }
    }
}

#[async_trait]
impl FileOps for UffdFileOps {
    fn anonymous_name(&self) -> Option<&'static str> {
        Some("anon_inode:[userfaultfd]")
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::SeekPipe)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn read(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        if count < size_of::<UffdMsg>() {
            return Err(KernelError::InvalidValue);
        }
        let nonblock = ctx.flags.contains(OpenFlags::O_NONBLOCK);
        let msg = if nonblock {
            let mut popped = None;
            self.0.read_cv.update(|q| {
                popped = q.pop();
                WakeupType::None
            });
            popped.ok_or(KernelError::TryAgain)?
        } else {
            self.0
                .read_cv
                .wait_until(|q| {
                    if let Some(m) = q.pop() {
                        Some(Ok(m))
                    } else if q.is_closed() {
                        Some(Err(KernelError::InvalidValue))
                    } else {
                        None
                    }
                })
                .await?
        };
        copy_to_user(TUA::from_value(buf.value()), msg).await?;
        Ok(size_of::<UffdMsg>())
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let state = Arc::clone(&self.0);
        Box::pin(async move {
            state
                .read_cv
                .wait_until(|q| (!q.is_empty() || q.is_closed()).then_some(()))
                .await;
            Ok(())
        })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        if request != UFFDIO_API && !self.0.api_initialized.load(Ordering::Acquire) {
            return Err(KernelError::InvalidValue);
        }

        match request {
            UFFDIO_API => {
                let mut uapi = copy_from_user(TUA::<UffdioApi>::from_value(argp)).await?;
                if !validate_api_handshake(uapi.api, uapi.features) {
                    return Err(KernelError::InvalidValue);
                }
                uapi.features = 0;
                uapi.ioctls = UFFD_API_IOCTLS;
                self.0.api_initialized.store(true, Ordering::Release);
                copy_to_user(TUA::from_value(argp), uapi).await?;
                Ok(0)
            }
            UFFDIO_REGISTER => {
                let mut ureg = copy_from_user(TUA::<UffdioRegister>::from_value(argp)).await?;
                if ureg.mode != UFFDIO_REGISTER_MODE_MISSING {
                    return Err(KernelError::InvalidValue);
                }
                let (start, end) = check_range(ureg.range.start, ureg.range.len)?;
                let proc_vm = self.0.proc_vm.upgrade().ok_or(KernelError::InvalidValue)?;
                {
                    let vm = proc_vm.lock_save_irq();
                    vm.mm()
                        .find_vma(VA::from_value(start))
                        .ok_or(KernelError::NoMemory)?;
                    let reg = VirtMemoryRegion::new(VA::from_value(start), end - start);
                    let forbidden = vm.mm().iter_vmas().any(|vma| {
                        vma.region().overlaps(reg)
                            && (vma.is_sealed() || vma.name() == MEMFD_SECRET_VMA_NAME)
                    });
                    if forbidden {
                        SecretPagePolicy::sealed_non_swappable()
                            .check_uffd_register()
                            .map_err(map_secret_err)?;
                    }
                }
                self.0.ranges.lock_save_irq().push(start, end);
                ureg.ioctls = UFFD_API_RANGE_IOCTLS;
                copy_to_user(TUA::from_value(argp), ureg).await?;
                Ok(0)
            }
            UFFDIO_UNREGISTER => {
                let range = copy_from_user(TUA::<UffdioRange>::from_value(argp)).await?;
                let (start, end) = check_range(range.start, range.len)?;
                unregister_range(self.0.vm_key, start, end);
                Ok(0)
            }
            UFFDIO_WAKE => {
                let range = copy_from_user(TUA::<UffdioRange>::from_value(argp)).await?;
                let _ = check_range(range.start, range.len)?;
                self.0.notify_fault_waiters();
                Ok(0)
            }
            UFFDIO_COPY => {
                let mut uc = copy_from_user(TUA::<UffdioCopy>::from_value(argp)).await?;
                if (uc.mode & !UFFDIO_COPY_MODE_DONTWAKE) != 0 {
                    return Err(KernelError::InvalidValue);
                }
                let (dst_start, dst_end) = check_range(uc.dst, uc.len)?;
                let len = dst_end - dst_start;
                let src_start = usize::try_from(uc.src).map_err(|_| KernelError::InvalidValue)?;
                if src_start.checked_add(len).is_none() {
                    return Err(KernelError::InvalidValue);
                }
                let proc_vm = self.0.proc_vm.upgrade().ok_or(KernelError::InvalidValue)?;
                for page_idx in 0..(len / PAGE_SIZE) {
                    let page_va = VA::from_value(dst_start + page_idx * PAGE_SIZE);
                    let page_src = src_start + page_idx * PAGE_SIZE;
                    if proc_vm.lock_save_irq().mm().find_vma(page_va).is_none() {
                        return Err(KernelError::Fault);
                    }
                    let mut page = ClaimedPage::alloc_zeroed()?;
                    copy_from_user_slice(UA::from_value(page_src), page.as_slice_mut()).await?;
                    let mut vm = proc_vm.lock_save_irq();
                    map_uffd_page(&mut vm, page, page_va)?;
                }
                uc.copy = len as i64;
                copy_to_user(TUA::from_value(argp), uc).await?;
                if (uc.mode & UFFDIO_COPY_MODE_DONTWAKE) == 0 {
                    self.0.notify_fault_waiters();
                }
                Ok(0)
            }
            UFFDIO_ZEROPAGE => {
                let mut uz = copy_from_user(TUA::<UffdioZeroPage>::from_value(argp)).await?;
                if (uz.mode & !UFFDIO_ZEROPAGE_MODE_DONTWAKE) != 0 {
                    return Err(KernelError::InvalidValue);
                }
                let (start, end) = check_range(uz.range.start, uz.range.len)?;
                let len = end - start;
                let proc_vm = self.0.proc_vm.upgrade().ok_or(KernelError::InvalidValue)?;
                {
                    let mut vm = proc_vm.lock_save_irq();
                    for page_idx in 0..(len / PAGE_SIZE) {
                        let page_va = VA::from_value(start + page_idx * PAGE_SIZE);
                        let page = ClaimedPage::alloc_zeroed()?;
                        map_uffd_page(&mut vm, page, page_va)?;
                    }
                }
                uz.zeropage = len as i64;
                copy_to_user(TUA::from_value(argp), uz).await?;
                if (uz.mode & UFFDIO_ZEROPAGE_MODE_DONTWAKE) == 0 {
                    self.0.notify_fault_waiters();
                }
                Ok(0)
            }
            _ => Err(KernelError::InvalidValue),
        }
    }
}

fn map_uffd_page(vm: &mut ProcVM, page: ClaimedPage, page_va: VA) -> Result<()> {
    let perms = {
        let vma = vm.mm().find_vma(page_va).ok_or(KernelError::Fault)?;
        PtePermissions::from(vma.permissions())
    };
    match vm
        .mm_mut()
        .address_space_mut()
        .map_page(page.pa().to_pfn(), page_va, perms)
    {
        Ok(()) => {
            page.leak();
            Ok(())
        }
        Err(KernelError::MappingError(MapError::AlreadyMapped)) => {
            Err(FsError::AlreadyExists.into())
        }
        Err(e) => Err(e),
    }
}

pub fn sys_userfaultfd(ctx: &ProcessCtx, flags: u32) -> Result<usize> {
    if !validate_create_flags(flags) {
        return Err(KernelError::InvalidValue);
    }
    let has_cap_sys_ptrace = ctx
        .shared()
        .creds
        .lock_save_irq()
        .snapshot_for_security(0)
        .cap_sys_ptrace;
    let policy =
        UffdUserModeOnlyPolicy::validate_open(flags, has_cap_sys_ptrace, false).map_err(|err| {
            match err {
                UffdPolicyError::InvalidFlags => KernelError::InvalidValue,
                UffdPolicyError::PrivilegeRequired | UffdPolicyError::KernelFaultDenied => {
                    KernelError::NotPermitted
                }
            }
        })?;
    let proc_vm = ctx.shared().vm.shared_vm();
    let vm_key = Arc::as_ptr(&proc_vm) as usize;
    let state = Arc::new(UffdState::new(vm_key, Arc::downgrade(&proc_vm), policy));
    registry()
        .lock_save_irq()
        .insert(vm_key, Arc::downgrade(&state), |w| w.strong_count() > 0);

    let mut open_flags = OpenFlags::O_RDWR;
    if (flags & O_NONBLOCK_RAW) != 0 {
        open_flags |= OpenFlags::O_NONBLOCK;
    }
    let fd_flags = if (flags & O_CLOEXEC_RAW) != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    let file = Arc::new(OpenFile::new(Box::new(UffdFileOps(state)), open_flags));
    let fd = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, fd_flags)?;
    Ok(fd.as_raw() as usize)
}
