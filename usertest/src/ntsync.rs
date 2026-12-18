use crate::register_test;
use std::ffi::CString;
use std::mem::size_of;

const NTSYNC_IOC_CREATE_SEM: libc::c_ulong = 0x4008_4E80;
const NTSYNC_IOC_SEM_RELEASE: libc::c_ulong = 0xC004_4E81;
const NTSYNC_IOC_WAIT_ANY: libc::c_ulong = 0xC028_4E82;
const NTSYNC_IOC_WAIT_ALL: libc::c_ulong = 0xC028_4E83;
const NTSYNC_IOC_CREATE_MUTEX: libc::c_ulong = 0x4008_4E84;
const NTSYNC_IOC_MUTEX_UNLOCK: libc::c_ulong = 0xC008_4E85;
const NTSYNC_IOC_CREATE_EVENT: libc::c_ulong = 0x4008_4E87;
const NTSYNC_IOC_EVENT_SET: libc::c_ulong = 0x8004_4E88;
const NTSYNC_IOC_EVENT_RESET: libc::c_ulong = 0x8004_4E89;
const NTSYNC_IOC_EVENT_PULSE: libc::c_ulong = 0x8004_4E8A;
const NTSYNC_IOC_SEM_READ: libc::c_ulong = 0x8008_4E8B;
const NTSYNC_IOC_MUTEX_READ: libc::c_ulong = 0x8008_4E8C;
const NTSYNC_IOC_EVENT_READ: libc::c_ulong = 0x8008_4E8D;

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
    assert!(size_of::<NtsyncWaitArgs>() == 40);
};

fn test_ntsync_primitives_and_waits() {
    unsafe {
        let path = CString::new("/dev/ntsync").unwrap();
        let ro_dev = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        assert!(ro_dev >= 0, "open /dev/ntsync O_RDONLY should succeed");
        libc::close(ro_dev);

        let dev = libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        assert!(
            dev >= 0,
            "open /dev/ntsync failed: {:?}",
            std::io::Error::last_os_error()
        );

        // WAIT_ALL(count=0) with infinite timeout returns 0 immediately (Linux parity)
        let mut empty_wait = NtsyncWaitArgs {
            timeout: u64::MAX,
            objs: 0,
            count: 0,
            index: 99,
            flags: 0,
            owner: 7,
            alert: 0,
            pad: 0,
        };
        assert_eq!(
            libc::ioctl(dev, NTSYNC_IOC_WAIT_ALL as _, &mut empty_wait),
            0
        );
        assert_eq!(empty_wait.index, 0);

        // 1. Semaphore create, read, release, and wait
        let mut sem_args = NtsyncSemArgs { count: 1, max: 3 };
        let sfd = libc::ioctl(dev, NTSYNC_IOC_CREATE_SEM as _, &mut sem_args);
        assert!(sfd >= 0);

        let mut add: u32 = 1;
        assert_eq!(libc::ioctl(sfd, NTSYNC_IOC_SEM_RELEASE as _, &mut add), 0);
        assert_eq!(add, 1);

        let mut sread = NtsyncSemArgs::default();
        assert_eq!(libc::ioctl(sfd, NTSYNC_IOC_SEM_READ as _, &mut sread), 0);
        assert_eq!(sread.count, 2);
        assert_eq!(sread.max, 3);

        // 2. Mutex create, read, unlock
        let mut mtx_args = NtsyncMutexArgs {
            owner: 42,
            count: 1,
        };
        let mfd = libc::ioctl(dev, NTSYNC_IOC_CREATE_MUTEX as _, &mut mtx_args);
        assert!(mfd >= 0);
        let mut unlock = NtsyncMutexArgs {
            owner: 42,
            count: 0,
        };
        assert_eq!(
            libc::ioctl(mfd, NTSYNC_IOC_MUTEX_UNLOCK as _, &mut unlock),
            0
        );
        assert_eq!(unlock.count, 1);
        let mut mread = NtsyncMutexArgs::default();
        assert_eq!(libc::ioctl(mfd, NTSYNC_IOC_MUTEX_READ as _, &mut mread), 0);
        assert_eq!(mread.owner, 0);
        assert_eq!(mread.count, 0);

        // 3. Event create, reset, set, read, and WAIT_ALL across all three
        let mut ev_args = NtsyncEventArgs {
            manual: 1,
            signaled: 0,
        };
        let efd = libc::ioctl(dev, NTSYNC_IOC_CREATE_EVENT as _, &mut ev_args);
        assert!(efd >= 0);

        let objs = [sfd as u32, mfd as u32, efd as u32];
        let mut wait_all = NtsyncWaitArgs {
            timeout: 0,
            objs: objs.as_ptr() as u64,
            count: objs.len() as u32,
            index: 99,
            flags: 0,
            owner: 7,
            alert: 0,
            pad: 0,
        };
        // Event is unsignaled -> WAIT_ALL with timeout 0 must time out without consuming sem/mutex
        assert_eq!(
            libc::ioctl(dev, NTSYNC_IOC_WAIT_ALL as _, &mut wait_all),
            -1
        );
        assert_eq!(*libc::__errno_location(), libc::ETIMEDOUT);

        let mut prev_ev: u32 = 99;
        assert_eq!(libc::ioctl(efd, NTSYNC_IOC_EVENT_SET as _, &mut prev_ev), 0);
        assert_eq!(prev_ev, 0);

        assert_eq!(libc::ioctl(dev, NTSYNC_IOC_WAIT_ALL as _, &mut wait_all), 0);
        assert_eq!(wait_all.index, 0);

        // Mutex should now be owned by 7, semaphore count decremented to 1
        assert_eq!(libc::ioctl(mfd, NTSYNC_IOC_MUTEX_READ as _, &mut mread), 0);
        assert_eq!(mread.owner, 7);
        assert_eq!(mread.count, 1);
        assert_eq!(libc::ioctl(sfd, NTSYNC_IOC_SEM_READ as _, &mut sread), 0);
        assert_eq!(sread.count, 1);

        // WAIT_ANY should pick the manual-reset event at index 2 after draining sem
        let any_objs = [efd as u32];
        let mut wait_any = NtsyncWaitArgs {
            timeout: 0,
            objs: any_objs.as_ptr() as u64,
            count: any_objs.len() as u32,
            index: 99,
            flags: 0,
            owner: 7,
            alert: 0,
            pad: 0,
        };
        assert_eq!(libc::ioctl(dev, NTSYNC_IOC_WAIT_ANY as _, &mut wait_any), 0);
        assert_eq!(wait_any.index, 0);

        let mut prev_reset: u32 = 0;
        assert_eq!(
            libc::ioctl(efd, NTSYNC_IOC_EVENT_RESET as _, &mut prev_reset),
            0
        );
        assert_eq!(prev_reset, 1);
        let mut eread = NtsyncEventArgs::default();
        assert_eq!(libc::ioctl(efd, NTSYNC_IOC_EVENT_READ as _, &mut eread), 0);
        assert_eq!(eread.signaled, 0);

        // EVENT_PULSE wakes an active waiter while keeping signaled == 0
        let pulse_waiter = std::thread::spawn(move || {
            let any_objs = [efd as u32];
            let mut w = NtsyncWaitArgs {
                timeout: u64::MAX,
                objs: any_objs.as_ptr() as u64,
                count: 1,
                index: 99,
                flags: 0,
                owner: 8,
                alert: 0,
                pad: 0,
            };
            assert_eq!(libc::ioctl(dev, NTSYNC_IOC_WAIT_ANY as _, &mut w), 0);
            assert_eq!(w.index, 0);
        });
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut prev_pulse: u32 = 1;
        assert_eq!(
            libc::ioctl(efd, NTSYNC_IOC_EVENT_PULSE as _, &mut prev_pulse),
            0
        );
        assert_eq!(prev_pulse, 0);
        pulse_waiter.join().unwrap();
        assert_eq!(libc::ioctl(efd, NTSYNC_IOC_EVENT_READ as _, &mut eread), 0);
        assert_eq!(eread.signaled, 0);

        // Overwriting an object FD via dup2 removes the stale handle cleanly
        assert_eq!(libc::dup2(dev, sfd), sfd);

        libc::close(efd);
        libc::close(mfd);
        libc::close(sfd);
        libc::close(dev);
    }
}

const NTSYNC_IOC_MUTEX_KILL: libc::c_ulong = 0x4004_4E86;

unsafe fn errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

unsafe fn open_ntsync() -> i32 {
    let path = CString::new("/dev/ntsync").unwrap();
    let dev = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    assert!(dev >= 0, "open /dev/ntsync failed");
    dev
}

fn wait_args(objs: &[u32], owner: u32, alert: u32, timeout: u64) -> NtsyncWaitArgs {
    NtsyncWaitArgs {
        timeout,
        objs: objs.as_ptr() as u64,
        count: objs.len() as u32,
        index: 99,
        flags: 0,
        owner,
        alert,
        pad: 0,
    }
}

/// Linux `drivers/misc/ntsync.c` errno behaviour.
fn test_ntsync_linux_errnos() {
    unsafe {
        let dev = open_ntsync();

        let mut bad_sem = NtsyncSemArgs { count: 2, max: 1 };
        assert_eq!(
            libc::ioctl(dev, NTSYNC_IOC_CREATE_SEM as _, &mut bad_sem),
            -1
        );
        assert_eq!(errno(), libc::EINVAL);
        let mut bad_mtx = NtsyncMutexArgs { owner: 1, count: 0 };
        assert_eq!(
            libc::ioctl(dev, NTSYNC_IOC_CREATE_MUTEX as _, &mut bad_mtx),
            -1
        );
        assert_eq!(errno(), libc::EINVAL);

        let mut sem_args = NtsyncSemArgs { count: 1, max: 2 };
        let sfd = libc::ioctl(dev, NTSYNC_IOC_CREATE_SEM as _, &mut sem_args);
        assert!(sfd >= 0);
        let mut add: u32 = 2;
        assert_eq!(libc::ioctl(sfd, NTSYNC_IOC_SEM_RELEASE as _, &mut add), -1);
        assert_eq!(errno(), libc::EOVERFLOW);

        // Object ioctls on the wrong object type are EINVAL.
        let mut mread = NtsyncMutexArgs::default();
        assert_eq!(libc::ioctl(sfd, NTSYNC_IOC_MUTEX_READ as _, &mut mread), -1);
        assert_eq!(errno(), libc::EINVAL);

        let mut mtx_args = NtsyncMutexArgs { owner: 3, count: 2 };
        let mfd = libc::ioctl(dev, NTSYNC_IOC_CREATE_MUTEX as _, &mut mtx_args);
        assert!(mfd >= 0);
        let mut wrong = NtsyncMutexArgs { owner: 4, count: 0 };
        assert_eq!(
            libc::ioctl(mfd, NTSYNC_IOC_MUTEX_UNLOCK as _, &mut wrong),
            -1
        );
        assert_eq!(errno(), libc::EPERM);
        let mut zero = NtsyncMutexArgs { owner: 0, count: 0 };
        assert_eq!(
            libc::ioctl(mfd, NTSYNC_IOC_MUTEX_UNLOCK as _, &mut zero),
            -1
        );
        assert_eq!(errno(), libc::EINVAL);
        let mut kill_owner: u32 = 4;
        assert_eq!(
            libc::ioctl(mfd, NTSYNC_IOC_MUTEX_KILL as _, &mut kill_owner),
            -1
        );
        assert_eq!(errno(), libc::EPERM);

        // MUTEX_KILL abandons the mutex: MUTEX_READ copies the state out and
        // returns EOWNERDEAD, and so does the next successful wait.
        kill_owner = 3;
        assert_eq!(
            libc::ioctl(mfd, NTSYNC_IOC_MUTEX_KILL as _, &mut kill_owner),
            0
        );
        mread = NtsyncMutexArgs {
            owner: 99,
            count: 99,
        };
        assert_eq!(libc::ioctl(mfd, NTSYNC_IOC_MUTEX_READ as _, &mut mread), -1);
        assert_eq!(errno(), libc::EOWNERDEAD);
        assert_eq!((mread.owner, mread.count), (0, 0));
        let objs = [sfd as u32, mfd as u32];
        let mut w = wait_args(&objs[1..], 5, 0, 0);
        assert_eq!(libc::ioctl(dev, NTSYNC_IOC_WAIT_ANY as _, &mut w), -1);
        assert_eq!(errno(), libc::EOWNERDEAD);
        assert_eq!(w.index, 0);
        assert_eq!(libc::ioctl(mfd, NTSYNC_IOC_MUTEX_READ as _, &mut mread), 0);
        assert_eq!((mread.owner, mread.count), (5, 1));

        // Wait argument validation.
        let mut w = wait_args(&objs, 0, 0, 0);
        assert_eq!(libc::ioctl(dev, NTSYNC_IOC_WAIT_ANY as _, &mut w), -1);
        assert_eq!(errno(), libc::EINVAL);
        let dup = [sfd as u32, sfd as u32];
        let mut w = wait_args(&dup, 5, 0, 0);
        assert_eq!(libc::ioctl(dev, NTSYNC_IOC_WAIT_ALL as _, &mut w), -1);
        assert_eq!(errno(), libc::EINVAL);
        let not_obj = [dev as u32];
        let mut w = wait_args(&not_obj, 5, 0, 0);
        assert_eq!(libc::ioctl(dev, NTSYNC_IOC_WAIT_ANY as _, &mut w), -1);
        assert_eq!(errno(), libc::EINVAL);
        let mut w = wait_args(&objs, 5, 0, 0);
        w.pad = 1;
        assert_eq!(libc::ioctl(dev, NTSYNC_IOC_WAIT_ANY as _, &mut w), -1);
        assert_eq!(errno(), libc::EINVAL);

        // Unknown ioctls are ENOTTY.
        assert_eq!(libc::ioctl(dev, 0x4E99 as _, 0), -1);
        assert_eq!(errno(), libc::ENOTTY);

        libc::close(mfd);
        libc::close(sfd);
        libc::close(dev);
    }
}

/// A blocked WAIT_ANY is handed the object by a release from another
/// thread, WAIT_ALL takes all objects only once all are signaled, and the
/// alert event wakes a wait without taking the other objects.
fn test_ntsync_blocking_waits() {
    unsafe {
        let dev = open_ntsync();
        let mut sem_args = NtsyncSemArgs { count: 0, max: 4 };
        let sfd = libc::ioctl(dev, NTSYNC_IOC_CREATE_SEM as _, &mut sem_args);
        let mut ev_args = NtsyncEventArgs {
            manual: 0,
            signaled: 0,
        };
        let efd = libc::ioctl(dev, NTSYNC_IOC_CREATE_EVENT as _, &mut ev_args);
        let afd = libc::ioctl(dev, NTSYNC_IOC_CREATE_EVENT as _, &mut ev_args);
        assert!(sfd >= 0 && efd >= 0 && afd >= 0);

        for _ in 0..20 {
            let waiter = std::thread::spawn(move || {
                let objs = [sfd as u32];
                let mut w = wait_args(&objs, 5, 0, u64::MAX);
                let r = libc::ioctl(dev, NTSYNC_IOC_WAIT_ANY as _, &mut w);
                (r, w.index)
            });
            let mut add: u32 = 1;
            assert_eq!(libc::ioctl(sfd, NTSYNC_IOC_SEM_RELEASE as _, &mut add), 0);
            assert_eq!(waiter.join().unwrap(), (0, 0));
        }
        let mut sread = NtsyncSemArgs::default();
        assert_eq!(libc::ioctl(sfd, NTSYNC_IOC_SEM_READ as _, &mut sread), 0);
        assert_eq!(sread.count, 0, "every release went to exactly one waiter");

        let all_waiter = std::thread::spawn(move || {
            let objs = [sfd as u32, efd as u32];
            let mut w = wait_args(&objs, 6, 0, u64::MAX);
            let r = libc::ioctl(dev, NTSYNC_IOC_WAIT_ALL as _, &mut w);
            (r, w.index)
        });
        let mut add: u32 = 1;
        assert_eq!(libc::ioctl(sfd, NTSYNC_IOC_SEM_RELEASE as _, &mut add), 0);
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(libc::ioctl(sfd, NTSYNC_IOC_SEM_READ as _, &mut sread), 0);
        assert_eq!(sread.count, 1, "WAIT_ALL must not take the sem alone");
        let mut prev: u32 = 0;
        assert_eq!(libc::ioctl(efd, NTSYNC_IOC_EVENT_SET as _, &mut prev), 0);
        assert_eq!(all_waiter.join().unwrap(), (0, 0));
        assert_eq!(libc::ioctl(sfd, NTSYNC_IOC_SEM_READ as _, &mut sread), 0);
        assert_eq!(sread.count, 0);
        let mut eread = NtsyncEventArgs::default();
        assert_eq!(libc::ioctl(efd, NTSYNC_IOC_EVENT_READ as _, &mut eread), 0);
        assert_eq!(eread.signaled, 0, "auto-reset event consumed");

        let alert_waiter = std::thread::spawn(move || {
            let objs = [sfd as u32, efd as u32];
            let mut w = wait_args(&objs, 7, afd as u32, u64::MAX);
            let r = libc::ioctl(dev, NTSYNC_IOC_WAIT_ALL as _, &mut w);
            (r, w.index)
        });
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(libc::ioctl(afd, NTSYNC_IOC_EVENT_SET as _, &mut prev), 0);
        assert_eq!(alert_waiter.join().unwrap(), (0, 2));

        libc::close(afd);
        libc::close(efd);
        libc::close(sfd);
        libc::close(dev);
    }
}

fn test_process_vm_writev_cross_proc() {
    unsafe {
        let page = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(page, libc::MAP_FAILED);
        let words = std::slice::from_raw_parts_mut(page.cast::<u64>(), 2);
        words[0] = 0x1122_3344_5566_7788;
        words[1] = 0;

        let mut p2c = [0i32; 2];
        let mut c2p = [0i32; 2];
        assert_eq!(libc::pipe(p2c.as_mut_ptr()), 0);
        assert_eq!(libc::pipe(c2p.as_mut_ptr()), 0);

        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            libc::close(p2c[1]);
            libc::close(c2p[0]);
            let mut go = 0u8;
            assert_eq!(libc::read(p2c[0], (&raw mut go).cast(), 1), 1);
            let seen = std::ptr::read_volatile(&raw const words[1]);
            assert_eq!(
                libc::write(c2p[1], (&raw const seen).cast(), size_of::<u64>()),
                size_of::<u64>() as isize
            );
            libc::close(p2c[0]);
            libc::close(c2p[1]);
            libc::_exit(0);
        }

        libc::close(p2c[0]);
        libc::close(c2p[1]);

        let mut rval = 0u64;
        let liov = libc::iovec {
            iov_base: (&raw mut rval).cast(),
            iov_len: size_of::<u64>(),
        };
        let riov = libc::iovec {
            iov_base: (&raw mut words[0]).cast(),
            iov_len: size_of::<u64>(),
        };
        assert_eq!(
            libc::process_vm_readv(pid, &liov, 1, &riov, 1, 0),
            size_of::<u64>() as isize
        );
        assert_eq!(rval, 0x1122_3344_5566_7788);

        let wval = 0xDEAD_BEEF_CAFE_BABEu64;
        let wliov = libc::iovec {
            iov_base: (&raw const wval).cast_mut().cast(),
            iov_len: size_of::<u64>(),
        };
        let wriov = libc::iovec {
            iov_base: (&raw mut words[1]).cast(),
            iov_len: size_of::<u64>(),
        };
        assert_eq!(
            libc::process_vm_writev(pid, &wliov, 1, &wriov, 1, 0),
            size_of::<u64>() as isize
        );

        // Invalid flags != 0 and oversized iov counts must return EINVAL
        assert_eq!(libc::process_vm_writev(pid, &wliov, 1, &wriov, 1, 1), -1);
        assert_eq!(*libc::__errno_location(), libc::EINVAL);
        assert_eq!(libc::process_vm_readv(pid, &liov, 2048, &riov, 1, 0), -1);
        assert_eq!(*libc::__errno_location(), libc::EINVAL);

        let go = 1u8;
        assert_eq!(libc::write(p2c[1], (&raw const go).cast(), 1), 1);
        libc::close(p2c[1]);

        let mut child_seen = 0u64;
        assert_eq!(
            libc::read(c2p[0], (&raw mut child_seen).cast(), size_of::<u64>()),
            size_of::<u64>() as isize
        );
        libc::close(c2p[0]);
        assert_eq!(child_seen, 0xDEAD_BEEF_CAFE_BABE);

        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
        libc::munmap(page, 4096);
    }
}

register_test!(test_ntsync_primitives_and_waits);
register_test!(test_ntsync_linux_errnos);
register_test!(test_ntsync_blocking_waits);
register_test!(test_process_vm_writev_cross_proc);
