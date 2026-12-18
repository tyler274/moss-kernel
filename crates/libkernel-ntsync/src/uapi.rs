//! `<linux/ntsync.h>` user ABI: argument structs, flags and ioctl numbers.

use core::mem::{align_of, size_of};

/// `NTSYNC_MAX_WAIT_COUNT`: most objects one wait may name (alert excluded).
pub const NTSYNC_MAX_WAIT_COUNT: usize = 64;
/// `NTSYNC_WAIT_REALTIME`: the wait timeout is on `CLOCK_REALTIME`.
pub const NTSYNC_WAIT_REALTIME: u32 = 0x1;

/// `struct ntsync_sem_args`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NtsyncSemArgs {
    /// Current count.
    pub count: u32,
    /// Maximum count.
    pub max: u32,
}

/// `struct ntsync_mutex_args`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NtsyncMutexArgs {
    /// Owner identifier, or 0 when unowned.
    pub owner: u32,
    /// Recursion count.
    pub count: u32,
}

/// `struct ntsync_event_args`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NtsyncEventArgs {
    /// Non-zero for a manual-reset event.
    pub manual: u32,
    /// Non-zero when signaled.
    pub signaled: u32,
}

/// `struct ntsync_wait_args`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NtsyncWaitArgs {
    /// Absolute timeout in nanoseconds, or `u64::MAX` for none.
    pub timeout: u64,
    /// User pointer to an array of `count` object file descriptors.
    pub objs: u64,
    /// Number of objects.
    pub count: u32,
    /// Output: index of the satisfied object (`count` for the alert).
    pub index: u32,
    /// `NTSYNC_WAIT_*` flags.
    pub flags: u32,
    /// Owner identifier used to acquire mutexes.
    pub owner: u32,
    /// Optional alert event file descriptor, or 0.
    pub alert: u32,
    /// Must be zero.
    pub pad: u32,
}

const _: () = {
    assert!(size_of::<NtsyncSemArgs>() == 8);
    assert!(size_of::<NtsyncMutexArgs>() == 8);
    assert!(size_of::<NtsyncEventArgs>() == 8);
    assert!(size_of::<NtsyncWaitArgs>() == 40);
    assert!(align_of::<NtsyncWaitArgs>() == 8);
};

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, nr: u32, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | ((b'N' as u32) << 8) | nr
}

/// `_IOW('N', 0x80, struct ntsync_sem_args)`.
pub const NTSYNC_IOC_CREATE_SEM: u32 = ioc(IOC_WRITE, 0x80, size_of::<NtsyncSemArgs>());
/// `_IOWR('N', 0x81, __u32)`.
pub const NTSYNC_IOC_SEM_RELEASE: u32 = ioc(IOC_READ | IOC_WRITE, 0x81, size_of::<u32>());
/// `_IOWR('N', 0x82, struct ntsync_wait_args)`.
pub const NTSYNC_IOC_WAIT_ANY: u32 = ioc(IOC_READ | IOC_WRITE, 0x82, size_of::<NtsyncWaitArgs>());
/// `_IOWR('N', 0x83, struct ntsync_wait_args)`.
pub const NTSYNC_IOC_WAIT_ALL: u32 = ioc(IOC_READ | IOC_WRITE, 0x83, size_of::<NtsyncWaitArgs>());
/// `_IOW('N', 0x84, struct ntsync_mutex_args)`.
pub const NTSYNC_IOC_CREATE_MUTEX: u32 = ioc(IOC_WRITE, 0x84, size_of::<NtsyncMutexArgs>());
/// `_IOWR('N', 0x85, struct ntsync_mutex_args)`.
pub const NTSYNC_IOC_MUTEX_UNLOCK: u32 =
    ioc(IOC_READ | IOC_WRITE, 0x85, size_of::<NtsyncMutexArgs>());
/// `_IOW('N', 0x86, __u32)`.
pub const NTSYNC_IOC_MUTEX_KILL: u32 = ioc(IOC_WRITE, 0x86, size_of::<u32>());
/// `_IOW('N', 0x87, struct ntsync_event_args)`.
pub const NTSYNC_IOC_CREATE_EVENT: u32 = ioc(IOC_WRITE, 0x87, size_of::<NtsyncEventArgs>());
/// `_IOR('N', 0x88, __u32)`.
pub const NTSYNC_IOC_EVENT_SET: u32 = ioc(IOC_READ, 0x88, size_of::<u32>());
/// `_IOR('N', 0x89, __u32)`.
pub const NTSYNC_IOC_EVENT_RESET: u32 = ioc(IOC_READ, 0x89, size_of::<u32>());
/// `_IOR('N', 0x8a, __u32)`.
pub const NTSYNC_IOC_EVENT_PULSE: u32 = ioc(IOC_READ, 0x8a, size_of::<u32>());
/// `_IOR('N', 0x8b, struct ntsync_sem_args)`.
pub const NTSYNC_IOC_SEM_READ: u32 = ioc(IOC_READ, 0x8b, size_of::<NtsyncSemArgs>());
/// `_IOR('N', 0x8c, struct ntsync_mutex_args)`.
pub const NTSYNC_IOC_MUTEX_READ: u32 = ioc(IOC_READ, 0x8c, size_of::<NtsyncMutexArgs>());
/// `_IOR('N', 0x8d, struct ntsync_event_args)`.
pub const NTSYNC_IOC_EVENT_READ: u32 = ioc(IOC_READ, 0x8d, size_of::<NtsyncEventArgs>());

// The encoded values the Linux uAPI header produces on every architecture
// that uses the generic `_IOC` layout (x86_64, arm64, riscv64).
const _: () = {
    assert!(NTSYNC_IOC_CREATE_SEM == 0x4008_4E80);
    assert!(NTSYNC_IOC_SEM_RELEASE == 0xC004_4E81);
    assert!(NTSYNC_IOC_WAIT_ANY == 0xC028_4E82);
    assert!(NTSYNC_IOC_WAIT_ALL == 0xC028_4E83);
    assert!(NTSYNC_IOC_CREATE_MUTEX == 0x4008_4E84);
    assert!(NTSYNC_IOC_MUTEX_UNLOCK == 0xC008_4E85);
    assert!(NTSYNC_IOC_MUTEX_KILL == 0x4004_4E86);
    assert!(NTSYNC_IOC_CREATE_EVENT == 0x4008_4E87);
    assert!(NTSYNC_IOC_EVENT_SET == 0x8004_4E88);
    assert!(NTSYNC_IOC_EVENT_RESET == 0x8004_4E89);
    assert!(NTSYNC_IOC_EVENT_PULSE == 0x8004_4E8A);
    assert!(NTSYNC_IOC_SEM_READ == 0x8008_4E8B);
    assert!(NTSYNC_IOC_MUTEX_READ == 0x8008_4E8C);
    assert!(NTSYNC_IOC_EVENT_READ == 0x8008_4E8D);
};
