//! Linux `/dev/ntsync` NT synchronization primitive driver.
//!
//! Implements every `<linux/ntsync.h>` ioctl so Wine/Proton can run NT
//! semaphores, mutexes and events in-kernel. The object rules (ownership,
//! abandonment, event resets, wait-any/wait-all hand-off and alerts) live in
//! [`libkernel_ntsync`]; this driver copies arguments to and from userspace,
//! maps file descriptors to objects, and sleeps.
//!
//! Each open `/dev/ntsync` keeps its [`NtsyncDevice`] inside one [`CondVar`].
//! A state change hands objects to queued waiters under that lock and wakes
//! them, and a waiter checks its outcome and registers to sleep under the
//! same lock, so a release cannot slip between the check and the sleep.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use futures::future::select;
use libkernel::driver::CharDevDescriptor;
use libkernel::error::{KernelError, Result};
use libkernel::fs::OpenFlags;
use libkernel::fs::attr::FilePermissions;
use libkernel::memory::address::{TUA, UA};
use libkernel::sync::condvar::WakeupType;
use libkernel_ntsync::NtsyncError;
use libkernel_ntsync::device::{Changed, NtsyncDevice, ObjId, WaitId, WaitOutcome};
use libkernel_ntsync::object::ObjState;
use libkernel_ntsync::uapi::{
    NTSYNC_IOC_CREATE_EVENT, NTSYNC_IOC_CREATE_MUTEX, NTSYNC_IOC_CREATE_SEM,
    NTSYNC_IOC_EVENT_PULSE, NTSYNC_IOC_EVENT_READ, NTSYNC_IOC_EVENT_RESET, NTSYNC_IOC_EVENT_SET,
    NTSYNC_IOC_MUTEX_KILL, NTSYNC_IOC_MUTEX_READ, NTSYNC_IOC_MUTEX_UNLOCK, NTSYNC_IOC_SEM_READ,
    NTSYNC_IOC_SEM_RELEASE, NTSYNC_IOC_WAIT_ALL, NTSYNC_IOC_WAIT_ANY, NTSYNC_MAX_WAIT_COUNT,
    NTSYNC_WAIT_REALTIME, NtsyncEventArgs, NtsyncMutexArgs, NtsyncSemArgs, NtsyncWaitArgs,
};

use crate::clock::Deadline;
use crate::drivers::fs::dev::devfs;
use crate::drivers::init::PlatformBus;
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
use crate::sync::CondVar;

/// Newtypes so the uAPI structs from `libkernel-ntsync` can cross the user
/// boundary.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct User<T>(T);

// SAFETY: every wrapped type is a `#[repr(C)]` `Copy` struct of `u32`/`u64`
// fields with no padding, or a bare `u32`, so any bit pattern is valid.
unsafe impl UserCopyable for User<NtsyncSemArgs> {}
unsafe impl UserCopyable for User<NtsyncMutexArgs> {}
unsafe impl UserCopyable for User<NtsyncEventArgs> {}
unsafe impl UserCopyable for User<NtsyncWaitArgs> {}

async fn read_user<T: Copy>(argp: usize) -> Result<T>
where
    User<T>: UserCopyable,
{
    Ok(copy_from_user(TUA::<User<T>>::from_value(argp)).await?.0)
}

async fn write_user<T: Copy>(argp: usize, value: T) -> Result<()>
where
    User<T>: UserCopyable,
{
    copy_to_user(TUA::<User<T>>::from_value(argp), User(value)).await
}

fn ntsync_err(e: NtsyncError) -> KernelError {
    match e {
        NtsyncError::InvalidArgument => KernelError::InvalidValue,
        NtsyncError::NotOwner => KernelError::NotPermitted,
        NtsyncError::Overflow => KernelError::Overflow,
    }
}

struct NtsyncInstance {
    dev: CondVar<NtsyncDevice>,
}

impl NtsyncInstance {
    /// Runs `f` on the device under its lock, waking sleepers if it handed
    /// an object to a waiter.
    fn change<T>(
        &self,
        f: impl FnOnce(&mut NtsyncDevice) -> core::result::Result<Changed<T>, NtsyncError>,
    ) -> Result<T> {
        let mut out = None;
        self.dev.update(|dev| {
            let res = f(dev);
            let wake = matches!(res, Ok(Changed { woke: true, .. }));
            out = Some(res);
            if wake {
                WakeupType::All
            } else {
                WakeupType::None
            }
        });
        out.expect("update runs its closure")
            .map(|c| c.value)
            .map_err(ntsync_err)
    }

    /// Runs a read-only or non-waking `f` on the device under its lock.
    fn with<T>(&self, f: impl FnOnce(&mut NtsyncDevice) -> T) -> T {
        let mut out = None;
        self.dev.update(|dev| {
            out = Some(f(dev));
            WakeupType::None
        });
        out.expect("update runs its closure")
    }

    fn create_obj_fd(self: &Arc<Self>, state: ObjState) -> Result<Fd> {
        let file_id = Arc::new(AtomicU64::new(0));
        let file = Arc::new(OpenFile::new(
            Box::new(NtsyncObjFileOps {
                instance: Arc::clone(self),
                id: Arc::clone(&file_id),
            }),
            OpenFlags::O_RDWR | OpenFlags::O_CLOEXEC,
        ));
        let id = file.id();
        self.with(|dev| dev.insert(id, state)).map_err(ntsync_err)?;
        // From here on dropping `file` closes the object.
        file_id.store(id, Ordering::Release);
        current_work()
            .fd_table
            .lock_save_irq()
            .insert_with_flags(file, FdFlags::CLOEXEC)
    }

    /// Maps user file descriptors to object ids. Linux reports a bad or
    /// foreign descriptor as `EINVAL`; the device rejects ids it does not
    /// own the same way.
    fn resolve(&self, fds: &[u32]) -> Result<Vec<ObjId>> {
        let work = current_work();
        let table = work.fd_table.lock_save_irq();
        fds.iter()
            .map(|&raw| {
                let fd = i32::try_from(raw).map_err(|_| KernelError::InvalidValue)?;
                table
                    .get(Fd(fd))
                    .map(|f| f.id())
                    .ok_or(KernelError::InvalidValue)
            })
            .collect()
    }

    async fn wait(&self, argp: usize, all: bool) -> Result<usize> {
        let args: NtsyncWaitArgs = read_user(argp).await?;
        let count = args.count as usize;
        if args.pad != 0
            || (args.flags & !NTSYNC_WAIT_REALTIME) != 0
            || args.owner == 0
            || count > NTSYNC_MAX_WAIT_COUNT
        {
            return Err(KernelError::InvalidValue);
        }
        let fds = if count > 0 {
            copy_obj_array_from_user(TUA::<u32>::from_value(args.objs as usize), count).await?
        } else {
            Vec::new()
        };
        let objs = self.resolve(&fds)?;
        let alert = if args.alert != 0 {
            Some(self.resolve(&[args.alert])?[0])
        } else {
            None
        };

        let wid = self.change(|dev| {
            let wid = dev.begin_wait(args.owner, &objs, alert, all)?;
            // Queuing can hand objects to this waiter or, through the
            // alert, to others; let every sleeper recheck.
            Ok(Changed {
                value: wid,
                woke: true,
            })
        })?;
        let guard = WaitGuard {
            instance: self,
            wid: Some(wid),
        };

        let deadline = match args.timeout {
            u64::MAX => None,
            ns if (args.flags & NTSYNC_WAIT_REALTIME) != 0 => {
                Some(Deadline::Realtime(Duration::from_nanos(ns)))
            }
            ns => Some(Deadline::Monotonic(Duration::from_nanos(ns))),
        };
        let satisfied = self.dev.wait_until(move |dev| dev.outcome(wid).map(|_| ()));
        let interrupted = match deadline {
            Some(dl) => {
                let wait_fut = core::pin::pin!(satisfied);
                let sleep_fut = core::pin::pin!(dl.sleep());
                matches!(
                    select(wait_fut, sleep_fut).interruptable().await,
                    InterruptResult::Interrupted
                )
            }
            None => matches!(
                satisfied.interruptable().await,
                InterruptResult::Interrupted
            ),
        };

        // A wait that was handed its objects reports success even if a
        // timeout or signal raced with the hand-off.
        match guard.finish() {
            Some(WaitOutcome { index, ownerdead }) => {
                write_user(argp, NtsyncWaitArgs { index, ..args }).await?;
                if ownerdead {
                    Err(KernelError::OwnerDead)
                } else {
                    Ok(0)
                }
            }
            None if interrupted => Err(KernelError::Interrupted),
            None => Err(KernelError::TimedOut),
        }
    }
}

/// Dequeues a wait on every exit path, including a cancelled future.
struct WaitGuard<'a> {
    instance: &'a NtsyncInstance,
    wid: Option<WaitId>,
}

impl WaitGuard<'_> {
    fn finish(mut self) -> Option<WaitOutcome> {
        let wid = self.wid.take()?;
        self.instance.with(|dev| dev.end_wait(wid))
    }
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        if let Some(wid) = self.wid.take() {
            self.instance.with(|dev| dev.end_wait(wid));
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
        let Ok(request) = u32::try_from(request) else {
            return Err(KernelError::NotATty);
        };
        let state = match request {
            NTSYNC_IOC_CREATE_SEM => ObjState::new_sem(read_user(argp).await?),
            NTSYNC_IOC_CREATE_MUTEX => ObjState::new_mutex(read_user(argp).await?),
            NTSYNC_IOC_CREATE_EVENT => Ok(ObjState::new_event(read_user(argp).await?)),
            NTSYNC_IOC_WAIT_ANY => return self.instance.wait(argp, false).await,
            NTSYNC_IOC_WAIT_ALL => return self.instance.wait(argp, true).await,
            _ => return Err(KernelError::NotATty),
        };
        let fd = self.instance.create_obj_fd(state.map_err(ntsync_err)?)?;
        Ok(fd.as_raw() as usize)
    }
}

struct NtsyncObjFileOps {
    instance: Arc<NtsyncInstance>,
    /// The owning file's id, set once the object is registered.
    id: Arc<AtomicU64>,
}

impl Drop for NtsyncObjFileOps {
    fn drop(&mut self) {
        // Runs for `close`, `dup2` overwrite, `O_CLOEXEC` `execve` and exit
        // alike. Queued waits keep the object alive until they leave.
        let id = self.id.load(Ordering::Acquire);
        if id != 0 {
            self.instance.with(|dev| dev.close(id));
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
        let Ok(request) = u32::try_from(request) else {
            return Err(KernelError::NotATty);
        };
        let id = self.id.load(Ordering::Acquire);
        let inst = &self.instance;
        match request {
            NTSYNC_IOC_SEM_RELEASE => {
                let add: u32 = copy_from_user(TUA::<u32>::from_value(argp)).await?;
                let prev = inst.change(|dev| dev.sem_release(id, add))?;
                copy_to_user(TUA::<u32>::from_value(argp), prev).await?;
            }
            NTSYNC_IOC_MUTEX_UNLOCK => {
                let args: NtsyncMutexArgs = read_user(argp).await?;
                let prev = inst.change(|dev| dev.mutex_unlock(id, args.owner))?;
                write_user(
                    argp,
                    NtsyncMutexArgs {
                        count: prev,
                        ..args
                    },
                )
                .await?;
            }
            NTSYNC_IOC_MUTEX_KILL => {
                let owner: u32 = copy_from_user(TUA::<u32>::from_value(argp)).await?;
                inst.change(|dev| dev.mutex_kill(id, owner))?;
            }
            NTSYNC_IOC_EVENT_SET | NTSYNC_IOC_EVENT_PULSE => {
                let pulse = request == NTSYNC_IOC_EVENT_PULSE;
                let prev = inst.change(|dev| {
                    if pulse {
                        dev.event_pulse(id)
                    } else {
                        dev.event_set(id)
                    }
                })?;
                copy_to_user(TUA::<u32>::from_value(argp), u32::from(prev)).await?;
            }
            NTSYNC_IOC_EVENT_RESET => {
                let prev = inst.with(|dev| dev.event_reset(id)).map_err(ntsync_err)?;
                copy_to_user(TUA::<u32>::from_value(argp), u32::from(prev)).await?;
            }
            NTSYNC_IOC_SEM_READ => {
                let args = inst.with(|dev| dev.sem_read(id)).map_err(ntsync_err)?;
                write_user(argp, args).await?;
            }
            NTSYNC_IOC_MUTEX_READ => {
                let (args, ownerdead) = inst.with(|dev| dev.mutex_read(id)).map_err(ntsync_err)?;
                write_user(argp, args).await?;
                if ownerdead {
                    return Err(KernelError::OwnerDead);
                }
            }
            NTSYNC_IOC_EVENT_READ => {
                let args = inst.with(|dev| dev.event_read(id)).map_err(ntsync_err)?;
                write_user(argp, args).await?;
            }
            _ => return Err(KernelError::NotATty),
        }
        Ok(0)
    }
}

struct NtsyncDev;

impl OpenableDevice for NtsyncDev {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(NtsyncDevFileOps {
                instance: Arc::new(NtsyncInstance {
                    dev: CondVar::new(NtsyncDevice::new()),
                }),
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
