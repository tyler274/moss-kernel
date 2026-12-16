//! Linux `/dev/ntsync` NT synchronization primitive driver (`M6.4d`).
//!
//! Implements `<linux/ntsync.h>` ioctls (`NTSYNC_IOC_CREATE_SEM`,
//! `NTSYNC_IOC_SEM_RELEASE`, `NTSYNC_IOC_SEM_READ`, `NTSYNC_IOC_CREATE_MUTEX`,
//! `NTSYNC_IOC_MUTEX_UNLOCK`, `NTSYNC_IOC_MUTEX_KILL`, `NTSYNC_IOC_MUTEX_READ`,
//! `NTSYNC_IOC_CREATE_EVENT`, `NTSYNC_IOC_EVENT_SET`, `NTSYNC_IOC_EVENT_RESET`,
//! `NTSYNC_IOC_EVENT_PULSE`, `NTSYNC_IOC_EVENT_READ`, `NTSYNC_IOC_WAIT_ANY`, and
//! `NTSYNC_IOC_WAIT_ALL`) so Wine/Proton and `abi_oracle` can synchronize NT
//! semaphores, mutexes, and events in-kernel.

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use futures::future::{Either, select};
use libkernel::driver::CharDevDescriptor;
use libkernel::error::{KernelError, Result};
use libkernel::fs::OpenFlags;
use libkernel::fs::attr::FilePermissions;
use libkernel::memory::address::{TUA, UA};
use libkernel::sync::condvar::WakeupType;
use libkernel_security::{SecurityError, toctou::SingleFetchGuard};

use crate::clock::Deadline;
use crate::drivers::fs::dev::devfs;
use crate::drivers::init::PlatformBus;
use crate::drivers::timer::uptime;
use crate::drivers::{CharDriver, DriverManager, OpenableDevice, ReservedMajors};
use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::kernel_driver;
use crate::memory::uaccess::{
    UserCopyable, copy_from_user, copy_obj_array_from_user, copy_to_user,
};
use crate::process::fd_table::{Fd, FdFlags};
use crate::process::thread_group::signal::{InterruptResult, Interruptable};
use crate::sched::current_work;
use crate::sync::{CondVar, SpinLock};

const NTSYNC_MAX_WAIT_COUNT: usize = 64;
const NTSYNC_WAIT_REALTIME: u32 = 0x1;

const NTSYNC_IOC_CREATE_SEM: usize = 0x4008_4E80;
const NTSYNC_IOC_SEM_RELEASE: usize = 0xC004_4E81;
const NTSYNC_IOC_WAIT_ANY: usize = 0xC028_4E82;
const NTSYNC_IOC_WAIT_ALL: usize = 0xC028_4E83;
const NTSYNC_IOC_CREATE_MUTEX: usize = 0x4008_4E84;
const NTSYNC_IOC_MUTEX_UNLOCK: usize = 0xC008_4E85;
const NTSYNC_IOC_MUTEX_KILL: usize = 0x4004_4E86;
const NTSYNC_IOC_CREATE_EVENT: usize = 0x4008_4E87;
const NTSYNC_IOC_EVENT_SET: usize = 0x8004_4E88;
const NTSYNC_IOC_EVENT_RESET: usize = 0x8004_4E89;
const NTSYNC_IOC_EVENT_PULSE: usize = 0x8004_4E8A;
const NTSYNC_IOC_SEM_READ: usize = 0x8008_4E8B;
const NTSYNC_IOC_MUTEX_READ: usize = 0x8008_4E8C;
const NTSYNC_IOC_EVENT_READ: usize = 0x8008_4E8D;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NtsyncSemArgs {
    count: u32,
    max: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NtsyncMutexArgs {
    owner: u32,
    count: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NtsyncEventArgs {
    manual: u32,
    signaled: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NtsyncWaitArgs {
    timeout: u64,
    objs: u64,
    count: u32,
    index: u32,
    flags: u32,
    owner: u32,
    alert: u32,
    pad: u32,
}

const _: () = {
    assert!(size_of::<NtsyncSemArgs>() == 8);
    assert!(size_of::<NtsyncMutexArgs>() == 8);
    assert!(size_of::<NtsyncEventArgs>() == 8);
    assert!(size_of::<NtsyncWaitArgs>() == 40);
    assert!(align_of::<NtsyncWaitArgs>() == 8);
};

// SAFETY: All `ntsync` ioctl UAPI argument structs are `#[repr(C)]` `Copy` POD types.
unsafe impl UserCopyable for NtsyncSemArgs {}
unsafe impl UserCopyable for NtsyncMutexArgs {}
unsafe impl UserCopyable for NtsyncEventArgs {}
unsafe impl UserCopyable for NtsyncWaitArgs {}

#[derive(Clone, Copy)]
enum NtsyncObjKind {
    Sem {
        count: u32,
        max: u32,
    },
    Mutex {
        owner: u32,
        count: u32,
    },
    Event {
        manual: bool,
        signaled: bool,
        pulse_seq: u64,
        active_waiters: usize,
        pending_auto_pulses: usize,
    },
}

impl NtsyncObjKind {
    fn is_signaled(&self, req_owner: u32, base_pulse_seq: u64) -> bool {
        match *self {
            Self::Sem { count, .. } => count > 0,
            Self::Mutex { owner, count } => owner == 0 || (owner == req_owner && count < u32::MAX),
            Self::Event {
                manual,
                signaled,
                pulse_seq,
                pending_auto_pulses,
                ..
            } => signaled || (pulse_seq > base_pulse_seq && (manual || pending_auto_pulses > 0)),
        }
    }

    fn acquire(&mut self, req_owner: u32, base_pulse_seq: u64) {
        match self {
            Self::Sem { count, .. } => {
                *count = count.saturating_sub(1);
            }
            Self::Mutex { owner, count } => {
                if *owner == 0 {
                    *owner = req_owner;
                    *count = 1;
                } else {
                    *count += 1;
                }
            }
            Self::Event {
                manual,
                signaled,
                pulse_seq,
                pending_auto_pulses,
                ..
            } => {
                if *signaled {
                    if !*manual {
                        *signaled = false;
                    }
                } else if *pulse_seq > base_pulse_seq && !*manual {
                    *pending_auto_pulses = pending_auto_pulses.saturating_sub(1);
                }
            }
        }
    }
}

type ResolvedWaitObjs = (Vec<Arc<NtsyncObj>>, Option<Arc<NtsyncObj>>);

struct NtsyncObj {
    kind: SpinLock<NtsyncObjKind>,
}

/// RAII guard registering an active waiter across every object in a wait call so
/// `NTSYNC_IOC_EVENT_PULSE` wakes only waiters present when the pulse occurred.
struct WaiterRegistration<'a> {
    instance: &'a NtsyncInstance,
    objs: &'a [Arc<NtsyncObj>],
    alert: Option<&'a Arc<NtsyncObj>>,
    obj_pulse_seqs: Vec<u64>,
    alert_pulse_seq: u64,
}

impl<'a> WaiterRegistration<'a> {
    fn new(
        instance: &'a NtsyncInstance,
        objs: &'a [Arc<NtsyncObj>],
        alert: Option<&'a Arc<NtsyncObj>>,
    ) -> Self {
        let _guard = instance.op_lock.lock_save_irq();
        let mut obj_pulse_seqs = Vec::with_capacity(objs.len());
        for obj in objs {
            let mut st = obj.kind.lock_save_irq();
            if let NtsyncObjKind::Event {
                pulse_seq,
                active_waiters,
                ..
            } = &mut *st
            {
                *active_waiters += 1;
                obj_pulse_seqs.push(*pulse_seq);
            } else {
                obj_pulse_seqs.push(0);
            }
        }
        let alert_pulse_seq = if let Some(alert_obj) = alert {
            let mut st = alert_obj.kind.lock_save_irq();
            if let NtsyncObjKind::Event {
                pulse_seq,
                active_waiters,
                ..
            } = &mut *st
            {
                *active_waiters += 1;
                *pulse_seq
            } else {
                0
            }
        } else {
            0
        };
        Self {
            instance,
            objs,
            alert,
            obj_pulse_seqs,
            alert_pulse_seq,
        }
    }
}

impl Drop for WaiterRegistration<'_> {
    fn drop(&mut self) {
        let _guard = self.instance.op_lock.lock_save_irq();
        for obj in self.objs {
            let mut st = obj.kind.lock_save_irq();
            if let NtsyncObjKind::Event {
                active_waiters,
                pending_auto_pulses,
                ..
            } = &mut *st
            {
                *active_waiters = active_waiters.saturating_sub(1);
                *pending_auto_pulses = (*pending_auto_pulses).min(*active_waiters);
            }
        }
        if let Some(alert_obj) = self.alert {
            let mut st = alert_obj.kind.lock_save_irq();
            if let NtsyncObjKind::Event {
                active_waiters,
                pending_auto_pulses,
                ..
            } = &mut *st
            {
                *active_waiters = active_waiters.saturating_sub(1);
                *pending_auto_pulses = (*pending_auto_pulses).min(*active_waiters);
            }
        }
    }
}

struct NtsyncInstance {
    // Serialize multi-object `WAIT_ALL` / `WAIT_ANY` checks and object
    // mutations so there is a single lock order (`op_lock -> obj.kind`).
    op_lock: SpinLock<()>,
    objects: SpinLock<BTreeMap<u64, Arc<NtsyncObj>>>,
    waitq: CondVar<u64>,
}

impl NtsyncInstance {
    fn new() -> Self {
        Self {
            op_lock: SpinLock::new(()),
            objects: SpinLock::new(BTreeMap::new()),
            waitq: CondVar::new(0),
        }
    }

    fn notify_waiters(&self) {
        self.waitq.update(|epoch| {
            *epoch = epoch.wrapping_add(1);
            WakeupType::All
        });
    }

    fn current_gen(&self) -> u64 {
        let mut cur = 0;
        self.waitq.update(|epoch| {
            cur = *epoch;
            WakeupType::None
        });
        cur
    }

    fn create_obj_fd(self: &Arc<Self>, kind: NtsyncObjKind) -> Result<Fd> {
        let obj = Arc::new(NtsyncObj {
            kind: SpinLock::new(kind),
        });
        let file_id = Arc::new(AtomicU64::new(0));
        let file = Arc::new(OpenFile::new(
            Box::new(NtsyncObjFileOps {
                instance: Arc::clone(self),
                obj: Arc::clone(&obj),
                file_id: Arc::clone(&file_id),
            }),
            OpenFlags::O_RDWR | OpenFlags::O_CLOEXEC,
        ));
        let fid = file.id();
        file_id.store(fid, Ordering::Release);
        self.objects.lock_save_irq().insert(fid, obj);

        let work = current_work();
        let insert_res = work
            .fd_table
            .lock_save_irq()
            .insert_with_flags(file, FdFlags::CLOEXEC);
        if insert_res.is_err() {
            self.objects.lock_save_irq().remove(&fid);
        }
        insert_res
    }

    fn resolve_wait_objs(
        &self,
        fds: &[u32],
        alert_fd: u32,
        check_unique: bool,
    ) -> Result<ResolvedWaitObjs> {
        let work = current_work();
        let files: Vec<Arc<OpenFile>> = {
            let table = work.fd_table.lock_save_irq();
            let mut resolved = Vec::with_capacity(fds.len());
            for &raw_fd in fds {
                let fd = i32::try_from(raw_fd).map_err(|_| KernelError::BadFd)?;
                let f = table.get(Fd(fd)).ok_or(KernelError::BadFd)?;
                resolved.push(f);
            }
            resolved
        };
        let alert_file = if alert_fd != 0 {
            let fd = i32::try_from(alert_fd).map_err(|_| KernelError::BadFd)?;
            Some(
                work.fd_table
                    .lock_save_irq()
                    .get(Fd(fd))
                    .ok_or(KernelError::BadFd)?,
            )
        } else {
            None
        };

        let objects = self.objects.lock_save_irq();
        let mut objs = Vec::with_capacity(files.len());
        for f in &files {
            let obj = objects
                .get(&f.id())
                .cloned()
                .ok_or(KernelError::InvalidValue)?;
            if check_unique && objs.iter().any(|existing| Arc::ptr_eq(existing, &obj)) {
                return Err(KernelError::InvalidValue);
            }
            objs.push(obj);
        }
        let alert_obj = if let Some(af) = &alert_file {
            let obj = objects
                .get(&af.id())
                .cloned()
                .ok_or(KernelError::InvalidValue)?;
            if check_unique && objs.iter().any(|existing| Arc::ptr_eq(existing, &obj)) {
                return Err(KernelError::InvalidValue);
            }
            Some(obj)
        } else {
            None
        };
        Ok((objs, alert_obj))
    }

    fn try_wait_any(&self, reg: &WaiterRegistration<'_>, owner: u32) -> Option<u32> {
        let _guard = self.op_lock.lock_save_irq();
        for (idx, obj) in reg.objs.iter().enumerate() {
            let base = reg.obj_pulse_seqs[idx];
            let mut st = obj.kind.lock_save_irq();
            if st.is_signaled(owner, base) {
                st.acquire(owner, base);
                return Some(idx as u32);
            }
        }
        if let Some(alert_obj) = reg.alert {
            let mut st = alert_obj.kind.lock_save_irq();
            if st.is_signaled(owner, reg.alert_pulse_seq) {
                st.acquire(owner, reg.alert_pulse_seq);
                return Some(reg.objs.len() as u32);
            }
        }
        None
    }

    fn try_wait_all(&self, reg: &WaiterRegistration<'_>, owner: u32) -> Option<u32> {
        let _guard = self.op_lock.lock_save_irq();
        if let Some(alert_obj) = reg.alert {
            let mut st = alert_obj.kind.lock_save_irq();
            if st.is_signaled(owner, reg.alert_pulse_seq) {
                st.acquire(owner, reg.alert_pulse_seq);
                return Some(reg.objs.len() as u32);
            }
        }
        for (idx, obj) in reg.objs.iter().enumerate() {
            if !obj
                .kind
                .lock_save_irq()
                .is_signaled(owner, reg.obj_pulse_seqs[idx])
            {
                return None;
            }
        }
        for (idx, obj) in reg.objs.iter().enumerate() {
            obj.kind
                .lock_save_irq()
                .acquire(owner, reg.obj_pulse_seqs[idx]);
        }
        Some(0)
    }

    async fn wait_objs(&self, argp: usize, wait_all: bool) -> Result<usize> {
        let mut args = copy_from_user(TUA::<NtsyncWaitArgs>::from_value(argp)).await?;
        let count = args.count as usize;
        if args.pad != 0
            || (args.flags & !NTSYNC_WAIT_REALTIME) != 0
            || count > NTSYNC_MAX_WAIT_COUNT
            || args.owner == 0
        {
            return Err(KernelError::InvalidValue);
        }
        let fds = if count > 0 {
            copy_obj_array_from_user(TUA::<u32>::from_value(args.objs as usize), count).await?
        } else {
            Vec::new()
        };
        let (objs, alert_obj) = self.resolve_wait_objs(&fds, args.alert, wait_all)?;
        let reg = WaiterRegistration::new(self, &objs, alert_obj.as_ref());

        let deadline = if args.timeout == u64::MAX {
            None
        } else if (args.flags & NTSYNC_WAIT_REALTIME) != 0 {
            Some(Deadline::Realtime(Duration::from_nanos(args.timeout)))
        } else {
            Some(Deadline::Monotonic(Duration::from_nanos(args.timeout)))
        };

        loop {
            let gen_before = self.current_gen();
            let hit = if wait_all {
                self.try_wait_all(&reg, args.owner)
            } else {
                self.try_wait_any(&reg, args.owner)
            };
            if let Some(idx) = hit {
                args.index = idx;
                copy_to_user(TUA::<NtsyncWaitArgs>::from_value(argp), args).await?;
                return Ok(0);
            }

            if let Some(dl) = deadline {
                if let Deadline::Monotonic(t) = dl
                    && uptime() >= t
                {
                    return Err(KernelError::TimedOut);
                }
                let wait_fut = core::pin::pin!(
                    self.waitq
                        .wait_until(move |epoch| (*epoch != gen_before).then_some(()))
                );
                let sleep_fut = core::pin::pin!(dl.sleep());
                match select(wait_fut, sleep_fut).interruptable().await {
                    InterruptResult::Interrupted => {
                        return Err(KernelError::Interrupted);
                    }
                    InterruptResult::Uninterrupted(Either::Right(_)) => {
                        return Err(KernelError::TimedOut);
                    }
                    InterruptResult::Uninterrupted(Either::Left(_)) => {}
                }
            } else {
                match self
                    .waitq
                    .wait_until(move |epoch| (*epoch != gen_before).then_some(()))
                    .interruptable()
                    .await
                {
                    InterruptResult::Interrupted => {
                        return Err(KernelError::Interrupted);
                    }
                    InterruptResult::Uninterrupted(()) => {}
                }
            }
        }
    }
}

struct NtsyncDevFileOps {
    instance: Arc<NtsyncInstance>,
}

#[async_trait]
impl FileOps for NtsyncDevFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            NTSYNC_IOC_CREATE_SEM => {
                let args = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<NtsyncSemArgs>::from_value(argp)).await?,
                )
                .validate(|a| {
                    if a.count > a.max {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let fd = self.instance.create_obj_fd(NtsyncObjKind::Sem {
                    count: args.count,
                    max: args.max,
                })?;
                Ok(fd.as_raw() as usize)
            }
            NTSYNC_IOC_CREATE_MUTEX => {
                let args = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<NtsyncMutexArgs>::from_value(argp)).await?,
                )
                .validate(|a| {
                    if (a.owner == 0) != (a.count == 0) {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let fd = self.instance.create_obj_fd(NtsyncObjKind::Mutex {
                    owner: args.owner,
                    count: args.count,
                })?;
                Ok(fd.as_raw() as usize)
            }
            NTSYNC_IOC_CREATE_EVENT => {
                let args = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<NtsyncEventArgs>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let fd = self.instance.create_obj_fd(NtsyncObjKind::Event {
                    manual: args.manual != 0,
                    signaled: args.signaled != 0,
                    pulse_seq: 0,
                    active_waiters: 0,
                    pending_auto_pulses: 0,
                })?;
                Ok(fd.as_raw() as usize)
            }
            NTSYNC_IOC_WAIT_ANY => self.instance.wait_objs(argp, false).await,
            NTSYNC_IOC_WAIT_ALL => self.instance.wait_objs(argp, true).await,
            _ => Err(KernelError::NotATty),
        }
    }
}

struct NtsyncObjFileOps {
    instance: Arc<NtsyncInstance>,
    obj: Arc<NtsyncObj>,
    file_id: Arc<AtomicU64>,
}

impl Drop for NtsyncObjFileOps {
    fn drop(&mut self) {
        // Ensure process exit, `dup2` overwrite, and `O_CLOEXEC` `execve`
        // cleanup remove the object handle even without an explicit `close()`.
        let fid = self.file_id.load(Ordering::Acquire);
        if fid != 0 {
            self.instance.objects.lock_save_irq().remove(&fid);
        }
    }
}

#[async_trait]
impl FileOps for NtsyncObjFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            NTSYNC_IOC_SEM_RELEASE => {
                let add = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<u32>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let prev = {
                    let _guard = self.instance.op_lock.lock_save_irq();
                    let mut st = self.obj.kind.lock_save_irq();
                    match &mut *st {
                        NtsyncObjKind::Sem { count, max } => {
                            let new_count =
                                count.checked_add(add).ok_or(KernelError::RangeError)?;
                            if new_count > *max {
                                return Err(KernelError::RangeError);
                            }
                            let prev = *count;
                            *count = new_count;
                            prev
                        }
                        _ => return Err(KernelError::NotATty),
                    }
                };
                if add > 0 {
                    self.instance.notify_waiters();
                }
                copy_to_user(TUA::<u32>::from_value(argp), prev).await?;
                Ok(0)
            }
            NTSYNC_IOC_SEM_READ => {
                let args = {
                    let _guard = self.instance.op_lock.lock_save_irq();
                    let st = self.obj.kind.lock_save_irq();
                    match *st {
                        NtsyncObjKind::Sem { count, max } => NtsyncSemArgs { count, max },
                        _ => return Err(KernelError::NotATty),
                    }
                };
                copy_to_user(TUA::<NtsyncSemArgs>::from_value(argp), args).await?;
                Ok(0)
            }
            NTSYNC_IOC_MUTEX_UNLOCK => {
                let mut args = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<NtsyncMutexArgs>::from_value(argp)).await?,
                )
                .validate(|a| {
                    if a.owner == 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let (prev_count, released) = {
                    let _guard = self.instance.op_lock.lock_save_irq();
                    let mut st = self.obj.kind.lock_save_irq();
                    match &mut *st {
                        NtsyncObjKind::Mutex { owner, count } => {
                            if *owner != args.owner {
                                return Err(KernelError::NotPermitted);
                            }
                            let prev = *count;
                            *count -= 1;
                            let released = *count == 0;
                            if released {
                                *owner = 0;
                            }
                            (prev, released)
                        }
                        _ => return Err(KernelError::NotATty),
                    }
                };
                if released {
                    self.instance.notify_waiters();
                }
                args.count = prev_count;
                copy_to_user(TUA::<NtsyncMutexArgs>::from_value(argp), args).await?;
                Ok(0)
            }
            NTSYNC_IOC_MUTEX_KILL => {
                let req_owner = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<u32>::from_value(argp)).await?,
                )
                .validate(|o| {
                    if *o == 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                {
                    let _guard = self.instance.op_lock.lock_save_irq();
                    let mut st = self.obj.kind.lock_save_irq();
                    match &mut *st {
                        NtsyncObjKind::Mutex { owner, count } => {
                            if *owner != req_owner {
                                return Err(KernelError::NotPermitted);
                            }
                            *owner = 0;
                            *count = 0;
                        }
                        _ => return Err(KernelError::NotATty),
                    }
                }
                self.instance.notify_waiters();
                Ok(0)
            }
            NTSYNC_IOC_MUTEX_READ => {
                let args = {
                    let _guard = self.instance.op_lock.lock_save_irq();
                    let st = self.obj.kind.lock_save_irq();
                    match *st {
                        NtsyncObjKind::Mutex { owner, count } => NtsyncMutexArgs { owner, count },
                        _ => return Err(KernelError::NotATty),
                    }
                };
                copy_to_user(TUA::<NtsyncMutexArgs>::from_value(argp), args).await?;
                Ok(0)
            }
            NTSYNC_IOC_EVENT_SET => {
                let prev = {
                    let _guard = self.instance.op_lock.lock_save_irq();
                    let mut st = self.obj.kind.lock_save_irq();
                    match &mut *st {
                        NtsyncObjKind::Event { signaled, .. } => {
                            let prev = u32::from(*signaled);
                            *signaled = true;
                            prev
                        }
                        _ => return Err(KernelError::NotATty),
                    }
                };
                self.instance.notify_waiters();
                copy_to_user(TUA::<u32>::from_value(argp), prev).await?;
                Ok(0)
            }
            NTSYNC_IOC_EVENT_RESET => {
                let prev = {
                    let _guard = self.instance.op_lock.lock_save_irq();
                    let mut st = self.obj.kind.lock_save_irq();
                    match &mut *st {
                        NtsyncObjKind::Event { signaled, .. } => {
                            let prev = u32::from(*signaled);
                            *signaled = false;
                            prev
                        }
                        _ => return Err(KernelError::NotATty),
                    }
                };
                copy_to_user(TUA::<u32>::from_value(argp), prev).await?;
                Ok(0)
            }
            NTSYNC_IOC_EVENT_PULSE => {
                let (prev, should_notify) = {
                    let _guard = self.instance.op_lock.lock_save_irq();
                    let mut st = self.obj.kind.lock_save_irq();
                    match &mut *st {
                        NtsyncObjKind::Event {
                            manual,
                            signaled,
                            pulse_seq,
                            active_waiters,
                            pending_auto_pulses,
                        } => {
                            let prev = u32::from(*signaled);
                            *signaled = false;
                            let wake = *active_waiters > 0;
                            if wake {
                                *pulse_seq = pulse_seq.wrapping_add(1);
                                if !*manual {
                                    *pending_auto_pulses =
                                        pending_auto_pulses.saturating_add(1).min(*active_waiters);
                                }
                            }
                            (prev, wake)
                        }
                        _ => return Err(KernelError::NotATty),
                    }
                };
                if should_notify {
                    self.instance.notify_waiters();
                }
                copy_to_user(TUA::<u32>::from_value(argp), prev).await?;
                Ok(0)
            }
            NTSYNC_IOC_EVENT_READ => {
                let args = {
                    let _guard = self.instance.op_lock.lock_save_irq();
                    let st = self.obj.kind.lock_save_irq();
                    match *st {
                        NtsyncObjKind::Event {
                            manual, signaled, ..
                        } => NtsyncEventArgs {
                            manual: u32::from(manual),
                            signaled: u32::from(signaled),
                        },
                        _ => return Err(KernelError::NotATty),
                    }
                };
                copy_to_user(TUA::<NtsyncEventArgs>::from_value(argp), args).await?;
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
    }

    async fn release(&mut self, _ctx: &FileCtx) -> Result<()> {
        let fid = self.file_id.load(Ordering::Acquire);
        if fid != 0 {
            self.instance.objects.lock_save_irq().remove(&fid);
        }
        Ok(())
    }
}

struct NtsyncDev;

impl OpenableDevice for NtsyncDev {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(NtsyncDevFileOps {
                instance: Arc::new(NtsyncInstance::new()),
            }),
            flags,
        )))
    }
}

struct NtsyncCharDev {
    dev: Arc<dyn OpenableDevice>,
}

impl CharDriver for NtsyncCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        if minor == 0 {
            Some(self.dev.clone())
        } else {
            None
        }
    }
}

pub fn ntsync_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    devfs().mknod(
        "ntsync".into(),
        CharDevDescriptor {
            major: ReservedMajors::Ntsync as _,
            minor: 0,
        },
        FilePermissions::from_bits_retain(0o666),
    )?;
    dm.register_char_driver(
        ReservedMajors::Ntsync as _,
        Arc::new(NtsyncCharDev {
            dev: Arc::new(NtsyncDev),
        }),
    )?;
    Ok(())
}

kernel_driver!(ntsync_chardev_init);
