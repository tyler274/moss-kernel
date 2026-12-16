//! Panic-safe, lock-free-friendly kernel message ring buffer (`kmsg`).
//!
//! Captures kernel log lines into a fixed 64 KiB circular buffer exposed via
//! `/proc/kmsg` and dumpable from panic / fatal-exception paths without heap
//! allocation or blocking spinlocks.

use alloc::vec::Vec;
use core::{
    cell::SyncUnsafeCell,
    fmt::{self, Write},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

/// Capacity of the circular kernel log buffer in bytes (64 KiB, power of two).
pub const KMSG_CAPACITY: usize = 64 * 1024;
const KMSG_MASK: usize = KMSG_CAPACITY - 1;

const _: () = {
    assert!(KMSG_CAPACITY.is_power_of_two());
};

struct KmsgRing {
    buf: SyncUnsafeCell<[u8; KMSG_CAPACITY]>,
    /// Monotonic total bytes written (wraps mod `KMSG_CAPACITY` for indexing).
    write_pos: AtomicUsize,
    /// Total bytes dropped because a concurrent panic/IRQ failed to acquire `lock`.
    dropped_bytes: AtomicUsize,
    /// Lightweight trylock guarding writes so panic/NMI contexts never deadlock.
    lock: AtomicBool,
}

// SAFETY: `buf` writes are serialized by `lock`; `write_pos` and `dropped_bytes`
// are atomic and readers snapshot under `lock` (or lock-free during emergency dump).
unsafe impl Sync for KmsgRing {}

static KMSG: KmsgRing = KmsgRing {
    buf: SyncUnsafeCell::new([0u8; KMSG_CAPACITY]),
    write_pos: AtomicUsize::new(0),
    dropped_bytes: AtomicUsize::new(0),
    lock: AtomicBool::new(false),
};

struct TryGuard;

impl TryGuard {
    fn try_acquire_bounded() -> Option<Self> {
        for _ in 0..64 {
            if KMSG
                .lock
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return Some(Self);
            }
            core::hint::spin_loop();
        }
        None
    }
}

impl Drop for TryGuard {
    fn drop(&mut self) {
        KMSG.lock.store(false, Ordering::Release);
    }
}

/// Appends raw bytes to the kernel message ring buffer without ever blocking
/// indefinitely (safe to call from IRQ, exception, and panic handlers).
pub fn write_bytes(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let Some(_guard) = TryGuard::try_acquire_bounded() else {
        KMSG.dropped_bytes.fetch_add(bytes.len(), Ordering::Relaxed);
        return;
    };

    let mut pos = KMSG.write_pos.load(Ordering::Relaxed);
    // SAFETY: Exclusive write access is guaranteed by `_guard`.
    let ring = unsafe { &mut *KMSG.buf.get() };
    for &b in bytes {
        ring[pos & KMSG_MASK] = b;
        pos = pos.wrapping_add(1);
    }
    KMSG.write_pos.store(pos, Ordering::Release);
}

struct KmsgWriter;

impl Write for KmsgWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_bytes(s.as_bytes());
        Ok(())
    }
}

/// Appends formatted output into the kernel message ring buffer.
pub fn write_fmt(args: fmt::Arguments<'_>) {
    let _ = KmsgWriter.write_fmt(args);
}

/// Returns `(total_written_bytes, buffered_bytes, dropped_bytes)` telemetry.
pub fn stats() -> (usize, usize, usize) {
    let written = KMSG.write_pos.load(Ordering::Acquire);
    let buffered = written.min(KMSG_CAPACITY);
    let dropped = KMSG.dropped_bytes.load(Ordering::Relaxed);
    (written, buffered, dropped)
}

/// Copies the current ring contents in chronological order into a `Vec<u8>`
/// for `/proc/kmsg` readers.
pub fn snapshot() -> Vec<u8> {
    let _guard = TryGuard::try_acquire_bounded();
    let written = KMSG.write_pos.load(Ordering::Acquire);
    let len = written.min(KMSG_CAPACITY);
    let mut out = Vec::with_capacity(len);
    if len == 0 {
        return out;
    }

    // SAFETY: Bounded snapshot of static ring storage; `_guard` serializes
    // against normal writers.
    let ring = unsafe { &*KMSG.buf.get() };
    let start = written.wrapping_sub(len) & KMSG_MASK;
    let first = (KMSG_CAPACITY - start).min(len);
    out.extend_from_slice(&ring[start..start + first]);
    if first < len {
        out.extend_from_slice(&ring[..len - first]);
    }
    out
}

pub fn scrub_kmsg_bytes(raw: &[u8], has_cap_syslog: bool) -> Vec<u8> {
    if has_cap_syslog {
        return raw.to_vec();
    }
    let Ok(text) = core::str::from_utf8(raw) else {
        return raw.to_vec();
    };
    let mut out = alloc::string::String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 10 < bytes.len()
            && bytes[i] == b'0'
            && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
            && bytes[i + 2..i + 6]
                .iter()
                .all(|b| b.eq_ignore_ascii_case(&b'f'))
            && bytes[i + 6].is_ascii_hexdigit()
        {
            let mut end = i + 2;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() && end - (i + 2) < 16 {
                end += 1;
            }
            if let Ok(hex) = core::str::from_utf8(&bytes[i + 2..end])
                && let Ok(val) = u64::from_str_radix(hex, 16)
            {
                let masked = libkernel_security::mitigations::scrub_kptr(
                    val,
                    libkernel_security::mitigations::KptrRestrict::CapSyslogOnly,
                    false,
                );
                out.push_str(&alloc::format!("{masked:#018x}"));
                i = end;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out.into_bytes()
}

pub async fn sys_syslog(
    ctx: &crate::sched::syscall_ctx::ProcessCtx,
    action: i32,
    buf: libkernel::memory::address::UA,
    len: usize,
) -> libkernel::error::Result<usize> {
    use libkernel::{error::KernelError, proc::caps::CapabilitiesFlags};
    let has_cap = ctx
        .shared()
        .creds
        .lock_save_irq()
        .caps()
        .is_capable(CapabilitiesFlags::CAP_SYSLOG);
    if !has_cap {
        return Err(KernelError::NotPermitted);
    }
    match action {
        // SYSLOG_ACTION_READ_ALL (3) | SYSLOG_ACTION_SIZE_BUFFER (10)
        10 => Ok(KMSG_CAPACITY),
        2 | 3 => {
            crate::memory::uaccess::validate_user_buf(buf, len)?;
            let snap = snapshot();
            let n = snap.len().min(len);
            if n > 0 {
                crate::memory::uaccess::copy_to_user_slice(&snap[snap.len() - n..], buf).await?;
            }
            Ok(n)
        }
        0 | 1 | 4 | 5 => Ok(0),
        _ => Err(KernelError::InvalidValue),
    }
}

/// Emergency zero-allocation tail dump (up to `max_bytes`) for panic/fault
/// diagnostics. Never blocks on locks or allocates heap memory.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub fn dump_tail_emergency(max_bytes: usize, mut sink: impl FnMut(&[u8])) {
    let written = KMSG.write_pos.load(Ordering::Acquire);
    let len = written.min(KMSG_CAPACITY).min(max_bytes);
    if len == 0 {
        return;
    }

    // SAFETY: Read-only best-effort emergency dump of static ring memory.
    let ring = unsafe { &*KMSG.buf.get() };
    let start = written.wrapping_sub(len) & KMSG_MASK;
    let first = (KMSG_CAPACITY - start).min(len);
    sink(&ring[start..start + first]);
    if first < len {
        sink(&ring[..len - first]);
    }
}
