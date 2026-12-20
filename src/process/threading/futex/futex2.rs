//! The futex2 syscall family: `futex_waitv`, `futex_wake`, `futex_wait` and
//! `futex_requeue`.
//!
//! These share the wait/wake core with the legacy `futex` syscall; only the
//! argument decoding differs. Timeouts are absolute against the given clock,
//! unlike most of the legacy ops.

use alloc::vec::Vec;
use core::time::Duration;

use libkernel::error::{KernelError, Result};
use libkernel::memory::address::TUA;

use super::key::FutexKey;
use super::wait::{ParsedWaiter, futex_wait_multi};
use super::{futex_wait_single, requeue_key, wake_key};
use crate::clock::Deadline;
use crate::clock::timespec::TimeSpec;
use crate::memory::uaccess::{copy_from_user, copy_obj_array_from_user};
use crate::sched::syscall_ctx::ProcessCtx;

use libkernel_futex::{
    FUTEX_BITSET_MATCH_ANY, FutexClock, FutexError, validate_futex2_clockid,
    validate_futex2_requeue_header, validate_futex2_requeue_pair, validate_futex2_uaddr,
    validate_futex2_wait, validate_futex2_waitv_entry, validate_futex2_waitv_header,
    validate_futex2_wake,
};

fn map_futex_err(err: FutexError) -> KernelError {
    match err {
        FutexError::InvalidValue => KernelError::InvalidValue,
        FutexError::NotSupported => KernelError::NotSupported,
        FutexError::Fault => KernelError::Fault,
    }
}

/// Userspace `struct futex_waitv`.
#[repr(C)]
#[derive(Clone, Copy, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
pub struct FutexWaitvUser {
    val: u64,
    uaddr: u64,
    flags: u32,
    reserved: u32,
}

crate::impl_user_copyable_pod!(FutexWaitvUser);

/// Builds a [`FutexKey`] for a futex2 user address, enforcing the natural
/// alignment futex2 requires.
fn make_key(ctx: &ProcessCtx, uaddr: u64, private: bool) -> Result<(FutexKey, TUA<u32>)> {
    validate_futex2_uaddr(uaddr).map_err(map_futex_err)?;
    let addr = TUA::<u32>::from_value(uaddr as usize);

    let key = if private {
        FutexKey::new_private(ctx, addr)?
    } else {
        FutexKey::new_shared(ctx, addr)?
    };

    Ok((key, addr))
}

/// Parses a futex2 absolute timeout into a clock-tagged [`Deadline`].
///
/// The clockid is only validated when a timeout is supplied, matching Linux.
async fn abs_timeout(timeout: TUA<TimeSpec>, clockid: u32) -> Result<Option<Deadline>> {
    if timeout.is_null() {
        return Ok(None);
    }

    let deadline = Duration::from(TimeSpec::copy_from_user(timeout).await?);

    let deadline = match validate_futex2_clockid(clockid).map_err(map_futex_err)? {
        FutexClock::Realtime => Deadline::Realtime(deadline),
        FutexClock::Monotonic => Deadline::Monotonic(deadline),
    };

    Ok(Some(deadline))
}

/// `futex_wait(uaddr, val, mask, flags, timeout, clockid)`: wait on a single
/// futex word while `*uaddr == val`. Returns 0 once woken by a wake whose
/// mask overlaps `mask`.
pub async fn sys_futex_wait(
    ctx: &ProcessCtx,
    uaddr: u64,
    val: u64,
    mask: u64,
    flags: u32,
    timeout: TUA<TimeSpec>,
    clockid: u32,
) -> Result<usize> {
    let private = validate_futex2_wait(val, mask, flags).map_err(map_futex_err)?;

    let timeout = abs_timeout(timeout, clockid).await?;
    let (key, uaddr) = make_key(ctx, uaddr, private)?;

    let waiter = ParsedWaiter {
        key,
        uaddr,
        val: val as u32,
        mask: mask as u32,
    };

    futex_wait_single(waiter, timeout).await
}

/// `futex_wake(uaddr, mask, nr, flags)`: wake up to `nr` waiters whose masks
/// overlap `mask`. Returns the number woken.
pub fn sys_futex_wake(
    ctx: &ProcessCtx,
    uaddr: u64,
    mask: u64,
    nr: i32,
    flags: u32,
) -> Result<usize> {
    let private = validate_futex2_wake(mask, flags).map_err(map_futex_err)?;

    // Waking zero (or fewer) waiters is a no-op; short-circuit before
    // computing the key, which can fault when translating a shared address.
    if nr <= 0 {
        return Ok(0);
    }

    let (key, _) = make_key(ctx, uaddr, private)?;

    Ok(wake_key(nr as usize, key, mask as u32))
}

/// `futex_waitv(waiters, nr_futexes, flags, timeout, clockid)`: wait on up to
/// [`FUTEX_WAITV_MAX`] futexes at once. Returns the array index of the woken
/// waiter.
pub async fn sys_futex_waitv(
    ctx: &ProcessCtx,
    uwaiters: TUA<FutexWaitvUser>,
    nr_futexes: u32,
    flags: u32,
    timeout: TUA<TimeSpec>,
    clockid: u32,
) -> Result<usize> {
    validate_futex2_waitv_header(nr_futexes, flags).map_err(map_futex_err)?;

    let timeout = abs_timeout(timeout, clockid).await?;

    let entries = copy_obj_array_from_user(uwaiters, nr_futexes as usize).await?;

    let mut waiters = Vec::with_capacity(entries.len());
    for entry in entries {
        let private =
            validate_futex2_waitv_entry(entry.val, entry.uaddr, entry.flags, entry.reserved)
                .map_err(map_futex_err)?;
        let (key, uaddr) = make_key(ctx, entry.uaddr, private)?;

        waiters.push(ParsedWaiter {
            key,
            uaddr,
            val: entry.val as u32,
            mask: FUTEX_BITSET_MATCH_ANY as u32,
        });
    }

    futex_wait_multi(&waiters, timeout).await
}

/// `futex_requeue(waiters, flags, nr_wake, nr_requeue)`: wake up to `nr_wake`
/// waiters on `waiters[0].uaddr`, then move up to `nr_requeue` of the rest
/// onto `waiters[1].uaddr`.
///
/// This mirrors the legacy `FUTEX_CMP_REQUEUE`, so `waiters[0].val` is compared
/// against the live value at `waiters[0].uaddr` and the whole operation fails
/// with `EAGAIN` if it has changed (guarding against the classic requeue race).
/// Returns the total number of waiters woken plus requeued, matching Linux.
pub async fn sys_futex_requeue(
    ctx: &ProcessCtx,
    uwaiters: TUA<FutexWaitvUser>,
    flags: u32,
    nr_wake: i32,
    nr_requeue: i32,
) -> Result<usize> {
    validate_futex2_requeue_header(uwaiters.is_null(), flags, nr_wake, nr_requeue)
        .map_err(map_futex_err)?;

    let entries = copy_obj_array_from_user(uwaiters, 2).await?;

    let (private, expected) = validate_futex2_requeue_pair(
        entries[0].flags,
        entries[0].reserved,
        entries[0].uaddr,
        entries[0].val,
        entries[1].flags,
        entries[1].reserved,
        entries[1].uaddr,
    )
    .map_err(map_futex_err)?;

    let (key1, uaddr1) = make_key(ctx, entries[0].uaddr, private)?;
    let (key2, _) = make_key(ctx, entries[1].uaddr, private)?;

    let curval = copy_from_user(uaddr1).await?;
    if curval != expected {
        return Err(KernelError::TryAgain);
    }

    // Requeueing a futex onto itself (key1 == key2) is permitted for plain
    // (non-PI) requeue: waiters are woken, then any "requeue" is a no-op since
    // they are already on the same queue. `requeue_key` handles this case.
    Ok(requeue_key(
        key1,
        key2,
        nr_wake as usize,
        nr_requeue as usize,
    ))
}
