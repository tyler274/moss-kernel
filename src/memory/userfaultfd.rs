//! User-mode page fault handling (`userfaultfd(2)` with `UFFD_USER_MODE_ONLY`).

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use async_trait::async_trait;
use core::{
    mem::size_of,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
};
use libkernel::{
    error::{FsError, KernelError, MapError, Result},
    fs::OpenFlags,
    memory::{
        PAGE_SIZE,
        address::VA,
        address_space::{AccessKind, UserAddressSpace},
        paging::permissions::PtePermissions,
    },
    sync::{
        condvar::{CondVar, WakeupType},
        once_lock::OnceLock,
    },
};

use crate::{
    arch::ArchImpl,
    fs::{fops::FileOps, open_file::FileCtx, open_file::OpenFile},
    memory::{
        page::ClaimedPage,
        uaccess::{UserCopyable, copy_from_user, copy_from_user_slice, copy_to_user},
    },
    process::ProcVM,
    sched::syscall_ctx::ProcessCtx,
    sync::SpinLock,
};
use libkernel::memory::address::{TUA, UA};

const O_NONBLOCK_RAW: u32 = 0o4000;
const O_CLOEXEC_RAW: u32 = 0o2000000;
const UFFD_USER_MODE_ONLY: u32 = 1;

const UFFD_API: u64 = 0xAA;
const UFFDIO_REGISTER_MODE_MISSING: u64 = 1 << 0;
const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
const UFFD_PAGEFAULT_FLAG_WRITE: u64 = 1 << 0;
const UFFDIO_COPY_MODE_DONTWAKE: u64 = 1 << 0;
const UFFDIO_ZEROPAGE_MODE_DONTWAKE: u64 = 1 << 0;

const UFFD_API_IOCTLS: u64 = (1u64 << 0) | (1u64 << 1) | (1u64 << 63);
const UFFD_API_RANGE_IOCTLS: u64 = (1u64 << 2) | (1u64 << 3) | (1u64 << 4);

const UFFDIO_REGISTER: usize = 0xC020_AA00;
const UFFDIO_UNREGISTER: usize = 0x8010_AA01;
const UFFDIO_WAKE: usize = 0x8010_AA02;
const UFFDIO_COPY: usize = 0xC028_AA03;
const UFFDIO_ZEROPAGE: usize = 0xC020_AA04;
const UFFDIO_API: usize = 0xC018_AA3F;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UffdioApi {
    api: u64,
    features: u64,
    ioctls: u64,
}

unsafe impl UserCopyable for UffdioApi {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UffdioRange {
    start: u64,
    len: u64,
}

unsafe impl UserCopyable for UffdioRange {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UffdioRegister {
    range: UffdioRange,
    mode: u64,
    ioctls: u64,
}

unsafe impl UserCopyable for UffdioRegister {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UffdioCopy {
    dst: u64,
    src: u64,
    len: u64,
    mode: u64,
    copy: i64,
}

unsafe impl UserCopyable for UffdioCopy {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UffdioZeroPage {
    range: UffdioRange,
    mode: u64,
    zeropage: i64,
}

unsafe impl UserCopyable for UffdioZeroPage {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UffdMsg {
    event: u8,
    reserved1: u8,
    reserved2: u16,
    reserved3: u32,
    arg: [u64; 3],
}

unsafe impl UserCopyable for UffdMsg {}

#[derive(Clone, Copy)]
struct RegisteredRange {
    start: usize,
    end: usize,
}

struct ReadQueue {
    events: VecDeque<UffdMsg>,
    closed: bool,
}

struct FaultWaitState {
    wake_seq: u64,
    closed: bool,
}

pub struct UffdState {
    vm_key: usize,
    proc_vm: Weak<SpinLock<ProcVM>>,
    user_mode_only: bool,
    api_initialized: core::sync::atomic::AtomicBool,
    ranges: SpinLock<Vec<RegisteredRange>>,
    read_cv: CondVar<ReadQueue, ArchImpl>,
    fault_cv: CondVar<FaultWaitState, ArchImpl>,
    wake_seq: AtomicU64,
}

impl UffdState {
    fn new(vm_key: usize, proc_vm: Weak<SpinLock<ProcVM>>, user_mode_only: bool) -> Self {
        Self {
            vm_key,
            proc_vm,
            user_mode_only,
            api_initialized: core::sync::atomic::AtomicBool::new(false),
            ranges: SpinLock::new(Vec::new()),
            read_cv: CondVar::new(ReadQueue {
                events: VecDeque::new(),
                closed: false,
            }),
            fault_cv: CondVar::new(FaultWaitState {
                wake_seq: 0,
                closed: false,
            }),
            wake_seq: AtomicU64::new(0),
        }
    }

    fn covers(&self, page_addr: usize) -> bool {
        self.ranges
            .lock_save_irq()
            .iter()
            .any(|r| page_addr >= r.start && page_addr < r.end)
    }

    fn notify_fault_waiters(&self) {
        let seq = self.wake_seq.fetch_add(1, Ordering::AcqRel) + 1;
        self.fault_cv.update(|st| {
            st.wake_seq = seq;
            WakeupType::All
        });
    }

    fn enqueue_pagefault(&self, page_va: VA, access_kind: AccessKind) {
        let flags = if access_kind == AccessKind::Write {
            UFFD_PAGEFAULT_FLAG_WRITE
        } else {
            0
        };
        let msg = UffdMsg {
            event: UFFD_EVENT_PAGEFAULT,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            arg: [flags, page_va.value() as u64, 0],
        };
        self.read_cv.update(|q| {
            q.events.push_back(msg);
            WakeupType::All
        });
    }
}

type UffdRegistryMap = BTreeMap<usize, Vec<Weak<UffdState>>>;

static UFFD_REGISTRY: OnceLock<SpinLock<UffdRegistryMap>, ArchImpl> = OnceLock::new();

fn registry() -> &'static SpinLock<UffdRegistryMap> {
    UFFD_REGISTRY.get_or_init(|| SpinLock::new(BTreeMap::new()))
}

fn find_covering_uffd(vm_key: usize, page_addr: usize, from_user: bool) -> Option<Arc<UffdState>> {
    let mut reg = registry().lock_save_irq();
    let list = reg.get_mut(&vm_key)?;
    list.retain(|w| w.strong_count() > 0);
    for weak in list.iter() {
        if let Some(state) = weak.upgrade()
            && (from_user || !state.user_mode_only)
            && state.covers(page_addr)
        {
            return Some(state);
        }
    }
    None
}

/// Removes any `userfaultfd` registrations covering `[start, end)` when a
/// process unmaps memory (`munmap`) and wakes any waiting faulted threads.
pub fn unregister_range(vm_key: usize, start: usize, end: usize) {
    let Some(reg) = UFFD_REGISTRY.get() else {
        return;
    };
    let states: Vec<Arc<UffdState>> = {
        let mut guard = reg.lock_save_irq();
        let Some(list) = guard.get_mut(&vm_key) else {
            return;
        };
        list.retain(|w| w.strong_count() > 0);
        list.iter().filter_map(|w| w.upgrade()).collect()
    };

    for state in states {
        let mut changed = false;
        {
            let mut ranges = state.ranges.lock_save_irq();
            let mut next = Vec::with_capacity(ranges.len());
            for r in ranges.iter().copied() {
                if r.end <= start || r.start >= end {
                    next.push(r);
                    continue;
                }
                changed = true;
                if r.start < start {
                    next.push(RegisteredRange {
                        start: r.start,
                        end: start,
                    });
                }
                if r.end > end {
                    next.push(RegisteredRange {
                        start: end,
                        end: r.end,
                    });
                }
            }
            *ranges = next;
        }
        if changed {
            state.notify_fault_waiters();
        }
    }
}

/// Checks whether a missing-page fault on `page_va` is handled by a registered
/// `userfaultfd` instance and returns a deferred resolution future if so.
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
        {
            let mut vm = proc_vm.lock_save_irq();
            if vm.mm_mut().address_space_mut().translate(page_va).is_some() {
                return Ok(());
            }
        }
        if !uffd.covers(page_va.value()) {
            return Ok(());
        }

        uffd.enqueue_pagefault(page_va, access_kind);

        loop {
            {
                let mut vm = proc_vm.lock_save_irq();
                if vm.mm_mut().address_space_mut().translate(page_va).is_some() {
                    return Ok(());
                }
            }
            if !uffd.covers(page_va.value()) {
                return Ok(());
            }

            let next_seq = uffd
                .fault_cv
                .wait_until(|st| {
                    if st.closed || st.wake_seq != seen_seq {
                        Some(st.wake_seq)
                    } else {
                        None
                    }
                })
                .await;

            if next_seq == seen_seq {
                // `closed == true`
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
            q.closed = true;
            WakeupType::All
        });
        state.fault_cv.update(|st| {
            st.closed = true;
            WakeupType::All
        });
        if let Some(reg) = UFFD_REGISTRY.get() {
            let mut guard = reg.lock_save_irq();
            if let Some(list) = guard.get_mut(&state.vm_key) {
                list.retain(|w| {
                    w.strong_count() > 0 && !core::ptr::eq(w.as_ptr(), Arc::as_ptr(state))
                });
                if list.is_empty() {
                    guard.remove(&state.vm_key);
                }
            }
        }
    }
}

fn validate_page_range(start: u64, len: u64) -> Result<(usize, usize)> {
    let start = usize::try_from(start).map_err(|_| KernelError::InvalidValue)?;
    let len = usize::try_from(len).map_err(|_| KernelError::InvalidValue)?;
    if len == 0 || !start.is_multiple_of(PAGE_SIZE) || !len.is_multiple_of(PAGE_SIZE) {
        return Err(KernelError::InvalidValue);
    }
    let end = start.checked_add(len).ok_or(KernelError::InvalidValue)?;
    Ok((start, end))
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
                popped = q.events.pop_front();
                WakeupType::None
            });
            popped.ok_or(KernelError::TryAgain)?
        } else {
            self.0
                .read_cv
                .wait_until(|q| {
                    if let Some(m) = q.events.pop_front() {
                        Some(Ok(m))
                    } else if q.closed {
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
                .wait_until(|q| (!q.events.is_empty() || q.closed).then_some(()))
                .await;
            Ok(())
        })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            UFFDIO_API => {
                let mut uapi = copy_from_user(TUA::<UffdioApi>::from_value(argp)).await?;
                if uapi.api != UFFD_API || uapi.features != 0 {
                    return Err(KernelError::InvalidValue);
                }
                uapi.features = 0;
                uapi.ioctls = UFFD_API_IOCTLS;
                self.0.api_initialized.store(true, Ordering::Release);
                copy_to_user(TUA::from_value(argp), uapi).await?;
                Ok(0)
            }
            UFFDIO_REGISTER => {
                if !self.0.api_initialized.load(Ordering::Acquire) {
                    return Err(KernelError::InvalidValue);
                }
                let mut ureg = copy_from_user(TUA::<UffdioRegister>::from_value(argp)).await?;
                if ureg.mode != UFFDIO_REGISTER_MODE_MISSING {
                    return Err(KernelError::InvalidValue);
                }
                let (start, end) = validate_page_range(ureg.range.start, ureg.range.len)?;

                let proc_vm = self.0.proc_vm.upgrade().ok_or(KernelError::InvalidValue)?;
                {
                    let vm = proc_vm.lock_save_irq();
                    // Require at least the start address to lie inside a valid VMA.
                    if vm.mm().find_vma(VA::from_value(start)).is_none() {
                        return Err(KernelError::NoMemory);
                    }
                }

                {
                    let mut ranges = self.0.ranges.lock_save_irq();
                    ranges.push(RegisteredRange { start, end });
                }

                ureg.ioctls = UFFD_API_RANGE_IOCTLS;
                copy_to_user(TUA::from_value(argp), ureg).await?;
                Ok(0)
            }
            UFFDIO_UNREGISTER => {
                let range = copy_from_user(TUA::<UffdioRange>::from_value(argp)).await?;
                let (start, end) = validate_page_range(range.start, range.len)?;
                unregister_range(self.0.vm_key, start, end);
                Ok(0)
            }
            UFFDIO_WAKE => {
                let range = copy_from_user(TUA::<UffdioRange>::from_value(argp)).await?;
                let _ = validate_page_range(range.start, range.len)?;
                self.0.notify_fault_waiters();
                Ok(0)
            }
            UFFDIO_COPY => {
                let mut uc = copy_from_user(TUA::<UffdioCopy>::from_value(argp)).await?;
                if (uc.mode & !UFFDIO_COPY_MODE_DONTWAKE) != 0 {
                    return Err(KernelError::InvalidValue);
                }
                let (dst_start, dst_end) = validate_page_range(uc.dst, uc.len)?;
                let len = dst_end - dst_start;
                let src_start = usize::try_from(uc.src).map_err(|_| KernelError::InvalidValue)?;

                let mut buf = vec![0u8; len];
                copy_from_user_slice(UA::from_value(src_start), &mut buf).await?;

                let proc_vm = self.0.proc_vm.upgrade().ok_or(KernelError::InvalidValue)?;
                let num_pages = len / PAGE_SIZE;

                {
                    let mut vm = proc_vm.lock_save_irq();
                    for page_idx in 0..num_pages {
                        let page_va = VA::from_value(dst_start + page_idx * PAGE_SIZE);
                        let vma = vm
                            .mm()
                            .find_vma(page_va)
                            .cloned()
                            .ok_or(KernelError::Fault)?;
                        let perms = PtePermissions::from(vma.permissions());
                        let mut page = ClaimedPage::alloc_zeroed()?;
                        let off = page_idx * PAGE_SIZE;
                        page.as_slice_mut()
                            .copy_from_slice(&buf[off..off + PAGE_SIZE]);
                        match vm.mm_mut().address_space_mut().map_page(
                            page.pa().to_pfn(),
                            page_va,
                            perms,
                        ) {
                            Ok(()) => {
                                page.leak();
                            }
                            Err(KernelError::MappingError(MapError::AlreadyMapped)) => {
                                return Err(FsError::AlreadyExists.into());
                            }
                            Err(e) => return Err(e),
                        }
                    }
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
                let (start, end) = validate_page_range(uz.range.start, uz.range.len)?;
                let len = end - start;

                let proc_vm = self.0.proc_vm.upgrade().ok_or(KernelError::InvalidValue)?;
                let num_pages = len / PAGE_SIZE;

                {
                    let mut vm = proc_vm.lock_save_irq();
                    for page_idx in 0..num_pages {
                        let page_va = VA::from_value(start + page_idx * PAGE_SIZE);
                        let vma = vm
                            .mm()
                            .find_vma(page_va)
                            .cloned()
                            .ok_or(KernelError::Fault)?;
                        let perms = PtePermissions::from(vma.permissions());
                        let page = ClaimedPage::alloc_zeroed()?;
                        match vm.mm_mut().address_space_mut().map_page(
                            page.pa().to_pfn(),
                            page_va,
                            perms,
                        ) {
                            Ok(()) => {
                                page.leak();
                            }
                            Err(KernelError::MappingError(MapError::AlreadyMapped)) => {
                                return Err(FsError::AlreadyExists.into());
                            }
                            Err(e) => return Err(e),
                        }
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

pub fn sys_userfaultfd(ctx: &ProcessCtx, flags: u32) -> Result<usize> {
    if (flags & !(O_CLOEXEC_RAW | O_NONBLOCK_RAW | UFFD_USER_MODE_ONLY)) != 0 {
        return Err(KernelError::InvalidValue);
    }

    let proc_vm = ctx.shared().vm.shared_vm();
    let vm_key = Arc::as_ptr(&proc_vm) as usize;
    let user_mode_only = (flags & UFFD_USER_MODE_ONLY) != 0;

    let state = Arc::new(UffdState::new(
        vm_key,
        Arc::downgrade(&proc_vm),
        user_mode_only,
    ));

    {
        let mut reg = registry().lock_save_irq();
        let list = reg.entry(vm_key).or_default();
        list.retain(|w| w.strong_count() > 0);
        list.push(Arc::downgrade(&state));
    }

    let mut open_flags = OpenFlags::O_RDWR;
    if (flags & O_NONBLOCK_RAW) != 0 {
        open_flags |= OpenFlags::O_NONBLOCK;
    }

    let fd_flags = if (flags & O_CLOEXEC_RAW) != 0 {
        crate::process::fd_table::FdFlags::CLOEXEC
    } else {
        crate::process::fd_table::FdFlags::empty()
    };

    let file = Arc::new(OpenFile::new(Box::new(UffdFileOps(state)), open_flags));
    let fd = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, fd_flags)?;

    Ok(fd.as_raw() as usize)
}
