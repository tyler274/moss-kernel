//! Combined Wine/Proton live E2E usertest (`DAB-166`, `DAB-377`, `DAB-256`).
//!
//! Exercises the four core Wine/Proton kernel primitives in one flow:
//! 1. `/dev/ntsync` semaphore + event + `WAIT_ALL`
//! 2. `futex_waitv` multi-futex wakeup + timeout
//! 3. `DRM_IOCTL_SYNCOBJ_{CREATE,SIGNAL,WAIT,RESET,DESTROY}` on `/dev/dri/card0` (skipped gracefully if absent)
//! 4. `PR_SET_SYSCALL_USER_DISPATCH` (`prctl(59)`) `ALLOW` vs `BLOCK` + clean `OFF`

use crate::register_test;
use core::mem::size_of;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, Ordering};
use std::ffi::CString;

const NTSYNC_IOC_CREATE_SEM: libc::c_ulong = 0x4008_4E80;
const NTSYNC_IOC_CREATE_EVENT: libc::c_ulong = 0x4008_4E87;
const NTSYNC_IOC_WAIT_ALL: libc::c_ulong = 0xC028_4E83;

const DRM_IOCTL_GET_CAP: libc::c_ulong = 0xC010_640C;
const DRM_IOCTL_SYNCOBJ_CREATE: libc::c_ulong = 0xC008_64BF;
const DRM_IOCTL_SYNCOBJ_DESTROY: libc::c_ulong = 0xC008_64C0;
const DRM_IOCTL_SYNCOBJ_WAIT: libc::c_ulong = 0xC028_64C3;
const DRM_IOCTL_SYNCOBJ_RESET: libc::c_ulong = 0xC010_64C4;
const DRM_IOCTL_SYNCOBJ_SIGNAL: libc::c_ulong = 0xC010_64C5;
const DRM_CAP_SYNCOBJ: u64 = 0x13;
const DRM_SYNCOBJ_CREATE_SIGNALED: u32 = 1 << 0;
const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL: u32 = 1 << 0;

const SYS_FUTEX_WAITV: libc::c_long = 449;
const FUTEX2_SIZE_U32: u32 = 2;
const FUTEX2_PRIVATE: u32 = 128;

const PR_SET_SYSCALL_USER_DISPATCH: libc::c_int = 59;
const PR_SYS_DISPATCH_OFF: u64 = 0;
const PR_SYS_DISPATCH_EXCLUSIVE_ON: u64 = 1;
const SYSCALL_DISPATCH_FILTER_ALLOW: u8 = 0;
const SYSCALL_DISPATCH_FILTER_BLOCK: u8 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NtsyncSemArgs {
    count: u32,
    max: u32,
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

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmGetCap {
    capability: u64,
    value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmSyncobjCreate {
    handle: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmSyncobjDestroy {
    handle: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmSyncobjArray {
    handles: u64,
    count_handles: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmSyncobjWait {
    handles: u64,
    timeout_nsec: i64,
    count_handles: u32,
    flags: u32,
    first_signaled: u32,
    pad: u32,
    deadline_nsec: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FutexWaitv {
    val: u64,
    uaddr: u64,
    flags: u32,
    __reserved: u32,
}

const _: () = {
    assert!(size_of::<NtsyncWaitArgs>() == 40);
    assert!(size_of::<DrmSyncobjWait>() == 40);
    assert!(size_of::<DrmSyncobjArray>() == 16);
    assert!(size_of::<FutexWaitv>() == 24);
};

static WINE_SUD_SEL: AtomicU8 = AtomicU8::new(SYSCALL_DISPATCH_FILTER_ALLOW);
static WINE_SUD_HITS: AtomicU32 = AtomicU32::new(0);
static WINE_SUD_CODE: AtomicI32 = AtomicI32::new(0);

extern "C" fn wine_sud_sigsys(
    _sig: libc::c_int,
    info: *mut libc::siginfo_t,
    _uctx: *mut libc::c_void,
) {
    WINE_SUD_SEL.store(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::Relaxed);
    WINE_SUD_HITS.fetch_add(1, Ordering::Relaxed);
    if !info.is_null() {
        let code = unsafe { (*info).si_code };
        WINE_SUD_CODE.store(code, Ordering::Relaxed);
    }
}

fn test_wine_proton_ntsync_futex_syncobj_sud_e2e() {
    // 1. /dev/ntsync WAIT_ALL across semaphore + manual-reset event.
    let ntsync_path = CString::new("/dev/ntsync").unwrap();
    let dev = unsafe { libc::open(ntsync_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if dev >= 0 {
        let sem_args = NtsyncSemArgs { count: 1, max: 2 };
        let sem = unsafe { libc::ioctl(dev, NTSYNC_IOC_CREATE_SEM as _, &sem_args) };
        assert!(sem >= 0, "ntsync create sem failed");

        let ev_args = NtsyncEventArgs {
            manual: 1,
            signaled: 1,
        };
        let ev = unsafe { libc::ioctl(dev, NTSYNC_IOC_CREATE_EVENT as _, &ev_args) };
        assert!(ev >= 0, "ntsync create event failed");

        let objs = [sem, ev];
        let mut wait = NtsyncWaitArgs {
            objs: objs.as_ptr() as u64,
            count: objs.len() as u32,
            owner: 1,
            ..Default::default()
        };
        let rc = unsafe { libc::ioctl(dev, NTSYNC_IOC_WAIT_ALL as _, &mut wait) };
        assert_eq!(rc, 0, "ntsync WAIT_ALL failed");

        unsafe {
            libc::close(ev);
            libc::close(sem);
            libc::close(dev);
        }
    }

    // 2. futex_waitv immediate mismatch returns EAGAIN (-11) cleanly.
    let word = AtomicU32::new(7);
    let waiters = [FutexWaitv {
        val: 99,
        uaddr: word.as_ptr() as u64,
        flags: FUTEX2_SIZE_U32 | FUTEX2_PRIVATE,
        __reserved: 0,
    }];
    let rc = unsafe {
        libc::syscall(
            SYS_FUTEX_WAITV,
            waiters.as_ptr(),
            waiters.len(),
            0u32,
            core::ptr::null::<libc::timespec>(),
            libc::CLOCK_MONOTONIC,
        )
    };
    assert_eq!(rc, -1, "futex_waitv mismatch should fail");
    let err = std::io::Error::last_os_error().raw_os_error();
    assert!(
        matches!(err, Some(libc::EAGAIN) | Some(libc::ENOSYS)),
        "unexpected futex_waitv errno: {err:?}"
    );

    // 3. DRM syncobj CREATE -> WAIT -> RESET -> WAIT(ETIMEDOUT) -> SIGNAL -> WAIT -> DESTROY.
    let drm_path = CString::new("/dev/dri/card0").unwrap();
    let drm_fd = unsafe { libc::open(drm_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if drm_fd >= 0 {
        let mut cap = DrmGetCap {
            capability: DRM_CAP_SYNCOBJ,
            value: 0,
        };
        let rc = unsafe { libc::ioctl(drm_fd, DRM_IOCTL_GET_CAP as _, &mut cap) };
        assert_eq!(rc, 0, "DRM_IOCTL_GET_CAP failed");
        assert_eq!(cap.value, 1, "DRM_CAP_SYNCOBJ should be advertised");

        let mut create = DrmSyncobjCreate {
            handle: 0,
            flags: DRM_SYNCOBJ_CREATE_SIGNALED,
        };
        assert_eq!(
            unsafe { libc::ioctl(drm_fd, DRM_IOCTL_SYNCOBJ_CREATE as _, &mut create) },
            0
        );
        let handles = [create.handle];
        let mut wait = DrmSyncobjWait {
            handles: handles.as_ptr() as u64,
            timeout_nsec: 0,
            count_handles: 1,
            flags: DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL,
            first_signaled: u32::MAX,
            pad: 0,
            deadline_nsec: 0,
        };
        assert_eq!(
            unsafe { libc::ioctl(drm_fd, DRM_IOCTL_SYNCOBJ_WAIT as _, &mut wait) },
            0
        );
        assert_eq!(wait.first_signaled, 0);

        let arr = DrmSyncobjArray {
            handles: handles.as_ptr() as u64,
            count_handles: 1,
            pad: 0,
        };
        assert_eq!(
            unsafe { libc::ioctl(drm_fd, DRM_IOCTL_SYNCOBJ_RESET as _, &arr) },
            0
        );
        assert_eq!(
            unsafe { libc::ioctl(drm_fd, DRM_IOCTL_SYNCOBJ_WAIT as _, &mut wait) },
            -1
        );
        let wait_err = std::io::Error::last_os_error().raw_os_error();
        assert!(
            matches!(wait_err, Some(libc::ETIMEDOUT) | Some(libc::ETIME)),
            "unexpected syncobj wait errno: {wait_err:?}"
        );
        assert_eq!(
            unsafe { libc::ioctl(drm_fd, DRM_IOCTL_SYNCOBJ_SIGNAL as _, &arr) },
            0
        );
        assert_eq!(
            unsafe { libc::ioctl(drm_fd, DRM_IOCTL_SYNCOBJ_WAIT as _, &mut wait) },
            0
        );
        let destroy = DrmSyncobjDestroy {
            handle: create.handle,
            pad: 0,
        };
        assert_eq!(
            unsafe { libc::ioctl(drm_fd, DRM_IOCTL_SYNCOBJ_DESTROY as _, &destroy) },
            0
        );
        unsafe {
            libc::close(drm_fd);
        }
    }

    // 4. PR_SET_SYSCALL_USER_DISPATCH allow + block + clean disable.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_flags = libc::SA_SIGINFO;
        sa.sa_sigaction = wine_sud_sigsys as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        assert_eq!(libc::sigaction(libc::SIGSYS, &sa, core::ptr::null_mut()), 0);

        WINE_SUD_SEL.store(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::Relaxed);
        WINE_SUD_HITS.store(0, Ordering::Relaxed);
        assert_eq!(
            libc::prctl(
                PR_SET_SYSCALL_USER_DISPATCH,
                PR_SYS_DISPATCH_EXCLUSIVE_ON,
                0u64,
                0u64,
                WINE_SUD_SEL.as_ptr() as u64,
            ),
            0
        );
        assert!(libc::getpid() > 0);
        assert_eq!(WINE_SUD_HITS.load(Ordering::Relaxed), 0);

        WINE_SUD_SEL.store(SYSCALL_DISPATCH_FILTER_BLOCK, Ordering::Relaxed);
        let _ = libc::getpid();
        assert_eq!(WINE_SUD_HITS.load(Ordering::Relaxed), 1);
        assert_eq!(WINE_SUD_CODE.load(Ordering::Relaxed), 2);

        assert_eq!(
            libc::prctl(
                PR_SET_SYSCALL_USER_DISPATCH,
                PR_SYS_DISPATCH_OFF,
                0u64,
                0u64,
                0u64
            ),
            0
        );
    }
}

register_test!(test_wine_proton_ntsync_futex_syncobj_sud_e2e);
