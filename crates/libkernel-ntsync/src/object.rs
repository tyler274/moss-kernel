//! Single-object NT synchronization state: semaphores, mutexes and events.
//!
//! Every transition mirrors Linux `drivers/misc/ntsync.c`. Callers serialize
//! access; nothing here locks.

use crate::NtsyncError;
use crate::uapi::{NtsyncEventArgs, NtsyncMutexArgs, NtsyncSemArgs};

/// The state of one NT synchronization object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjState {
    /// A counting semaphore; signaled while `count > 0`.
    Sem {
        /// Current count, never above `max`.
        count: u32,
        /// Maximum count.
        max: u32,
    },
    /// A recursive mutex; `owner == 0` exactly when `count == 0`.
    Mutex {
        /// Owning thread identifier, or 0 when unowned.
        owner: u32,
        /// Recursion count.
        count: u32,
        /// The last owner was killed while holding the mutex and no waiter
        /// has acquired it since.
        ownerdead: bool,
    },
    /// An event; a manual-reset event stays signaled when acquired.
    Event {
        /// Manual-reset (`true`) or auto-reset (`false`).
        manual: bool,
        /// Current signaled state.
        signaled: bool,
    },
}

/// The result of acquiring one object for a waiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Acquired {
    /// The object was a mutex abandoned by a killed owner.
    pub ownerdead: bool,
}

impl ObjState {
    /// `NTSYNC_IOC_CREATE_SEM`: `EINVAL` if `count > max`.
    pub fn new_sem(args: NtsyncSemArgs) -> Result<Self, NtsyncError> {
        if args.count > args.max {
            return Err(NtsyncError::InvalidArgument);
        }
        Ok(Self::Sem {
            count: args.count,
            max: args.max,
        })
    }

    /// `NTSYNC_IOC_CREATE_MUTEX`: `EINVAL` unless owner and count are both
    /// zero or both non-zero.
    pub fn new_mutex(args: NtsyncMutexArgs) -> Result<Self, NtsyncError> {
        if (args.owner == 0) != (args.count == 0) {
            return Err(NtsyncError::InvalidArgument);
        }
        Ok(Self::Mutex {
            owner: args.owner,
            count: args.count,
            ownerdead: false,
        })
    }

    /// `NTSYNC_IOC_CREATE_EVENT`: any non-zero field is `true`.
    pub fn new_event(args: NtsyncEventArgs) -> Self {
        Self::Event {
            manual: args.manual != 0,
            signaled: args.signaled != 0,
        }
    }

    /// Whether a waiter identified by `owner` could acquire this object now.
    /// Owner 0 means "unowned" and can never take a mutex; waits reject it.
    pub fn is_signaled(&self, owner: u32) -> bool {
        match *self {
            Self::Sem { count, .. } => count != 0,
            Self::Mutex {
                owner: cur, count, ..
            } => owner != 0 && (cur == 0 || cur == owner) && count < u32::MAX,
            Self::Event { signaled, .. } => signaled,
        }
    }

    /// Acquires this object for `owner` if it is signaled for that owner, and
    /// leaves it untouched otherwise.
    pub fn try_acquire(&mut self, owner: u32) -> Option<Acquired> {
        if !self.is_signaled(owner) {
            return None;
        }
        let mut ownerdead = false;
        match self {
            Self::Sem { count, .. } => *count -= 1,
            Self::Mutex {
                owner: cur,
                count,
                ownerdead: dead,
            } => {
                ownerdead = core::mem::take(dead);
                *count += 1;
                *cur = owner;
            }
            Self::Event { manual, signaled } => {
                if !*manual {
                    *signaled = false;
                }
            }
        }
        Some(Acquired { ownerdead })
    }

    /// `NTSYNC_IOC_SEM_RELEASE`: adds `add` and returns the previous count.
    /// `EOVERFLOW` if the sum exceeds `max` or `u32::MAX`.
    pub fn sem_release(&mut self, add: u32) -> Result<u32, NtsyncError> {
        let Self::Sem { count, max } = self else {
            return Err(NtsyncError::InvalidArgument);
        };
        let sum = count.checked_add(add).ok_or(NtsyncError::Overflow)?;
        if sum > *max {
            return Err(NtsyncError::Overflow);
        }
        Ok(core::mem::replace(count, sum))
    }

    /// `NTSYNC_IOC_MUTEX_UNLOCK`: drops one recursion level held by `owner`
    /// and returns the previous count. `EINVAL` for owner 0, `EPERM` if
    /// `owner` does not hold the mutex.
    pub fn mutex_unlock(&mut self, owner: u32) -> Result<u32, NtsyncError> {
        if owner == 0 {
            return Err(NtsyncError::InvalidArgument);
        }
        let Self::Mutex {
            owner: cur, count, ..
        } = self
        else {
            return Err(NtsyncError::InvalidArgument);
        };
        // A held mutex always has `count >= 1`, so an owner match rules out
        // underflow.
        if *cur != owner {
            return Err(NtsyncError::NotOwner);
        }
        let prev = *count;
        *count -= 1;
        if *count == 0 {
            *cur = 0;
        }
        Ok(prev)
    }

    /// `NTSYNC_IOC_MUTEX_KILL`: abandons a mutex held by `owner`; the next
    /// acquirer sees `EOWNERDEAD`. `EINVAL` for owner 0, `EPERM` otherwise.
    pub fn mutex_kill(&mut self, owner: u32) -> Result<(), NtsyncError> {
        if owner == 0 {
            return Err(NtsyncError::InvalidArgument);
        }
        let Self::Mutex {
            owner: cur,
            count,
            ownerdead,
        } = self
        else {
            return Err(NtsyncError::InvalidArgument);
        };
        if *cur != owner {
            return Err(NtsyncError::NotOwner);
        }
        *ownerdead = true;
        *cur = 0;
        *count = 0;
        Ok(())
    }

    /// Sets an event's signaled state and returns the previous one.
    pub fn event_store(&mut self, value: bool) -> Result<bool, NtsyncError> {
        let Self::Event { signaled, .. } = self else {
            return Err(NtsyncError::InvalidArgument);
        };
        Ok(core::mem::replace(signaled, value))
    }

    /// `NTSYNC_IOC_SEM_READ`.
    pub fn sem_read(&self) -> Result<NtsyncSemArgs, NtsyncError> {
        match *self {
            Self::Sem { count, max } => Ok(NtsyncSemArgs { count, max }),
            _ => Err(NtsyncError::InvalidArgument),
        }
    }

    /// `NTSYNC_IOC_MUTEX_READ`: the state and whether the mutex is
    /// abandoned (Linux copies the state out and returns `EOWNERDEAD`).
    pub fn mutex_read(&self) -> Result<(NtsyncMutexArgs, bool), NtsyncError> {
        match *self {
            Self::Mutex {
                owner,
                count,
                ownerdead,
            } => Ok((NtsyncMutexArgs { owner, count }, ownerdead)),
            _ => Err(NtsyncError::InvalidArgument),
        }
    }

    /// `NTSYNC_IOC_EVENT_READ`.
    pub fn event_read(&self) -> Result<NtsyncEventArgs, NtsyncError> {
        match *self {
            Self::Event { manual, signaled } => Ok(NtsyncEventArgs {
                manual: u32::from(manual),
                signaled: u32::from(signaled),
            }),
            _ => Err(NtsyncError::InvalidArgument),
        }
    }

    /// The structural invariant every reachable state satisfies.
    ///
    /// For a mutex this is what rules out a `count` underflow in
    /// [`Self::mutex_unlock`]: an owned mutex always has `count >= 1`.
    pub fn is_valid(&self) -> bool {
        match *self {
            Self::Sem { count, max } => count <= max,
            Self::Mutex { owner, count, .. } => (owner == 0) == (count == 0),
            Self::Event { .. } => true,
        }
    }
}

/// `WAIT_ALL` acquisition: if every object is signaled for `owner`, acquires
/// them all and reports whether any was an abandoned mutex; otherwise leaves
/// every state untouched. The objects must be distinct.
pub fn acquire_all(states: &mut [ObjState], owner: u32) -> Option<Acquired> {
    if !states.iter().all(|s| s.is_signaled(owner)) {
        return None;
    }
    let mut ownerdead = false;
    for state in states.iter_mut() {
        let acq = state.try_acquire(owner)?;
        ownerdead |= acq.ownerdead;
    }
    Some(Acquired { ownerdead })
}
