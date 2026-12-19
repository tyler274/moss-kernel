//! Generation-tagged descriptor reservations and RAII guard.
//!
//! Each `FileDescriptorTable` owns a [`Reservations`] set with a unique
//! monotonic generation assigned on creation and clone (including `execve`).
//! Every [`ReservationToken`] carries both the descriptor index and the
//! generation that issued it, so installing or releasing a stale token after
//! `execve` replaced the table never touches a same-numbered reservation in
//! the new table.

#[cfg(all(test, not(target_os = "none")))]
extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

static NEXT_TABLE_GENERATION: AtomicU64 = AtomicU64::new(1);

fn next_table_generation() -> u64 {
    NEXT_TABLE_GENERATION.fetch_add(1, Ordering::Relaxed)
}

/// A descriptor index reserved in a specific table generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservationToken {
    idx: usize,
    generation: u64,
}

impl ReservationToken {
    #[inline]
    pub const fn idx(self) -> usize {
        self.idx
    }

    #[inline]
    pub const fn generation(self) -> u64 {
        self.generation
    }
}

/// Per-table set of reserved descriptor indices tagged with a unique generation.
#[derive(Debug)]
pub struct Reservations {
    generation: u64,
    indices: Vec<usize>,
}

impl Reservations {
    /// Creates an empty reservation set with a fresh monotonic generation.
    pub fn new() -> Self {
        Self {
            generation: next_table_generation(),
            indices: Vec::new(),
        }
    }

    #[cfg(all(test, not(target_os = "none")))]
    #[inline]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[inline]
    pub fn contains(&self, idx: usize) -> bool {
        self.indices.contains(&idx)
    }

    #[cfg(all(test, not(target_os = "none")))]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.indices.is_empty()
    }

    /// Lowest reserved index, if any. Used on table clone to pull
    /// `next_fd_hint` back to newly freed slots.
    pub fn min_index(&self) -> Option<usize> {
        self.indices.iter().copied().min()
    }

    /// Records `idx` as reserved under this table's generation.
    pub fn insert(&mut self, idx: usize) -> ReservationToken {
        self.indices.push(idx);
        ReservationToken {
            idx,
            generation: self.generation,
        }
    }

    /// Removes and returns `token.idx()` only if `token` belongs to this
    /// table's generation and is still reserved.
    pub fn take(&mut self, token: ReservationToken) -> Option<usize> {
        if token.generation != self.generation {
            return None;
        }
        let pos = self.indices.iter().position(|&idx| idx == token.idx)?;
        Some(self.indices.swap_remove(pos))
    }
}

impl Default for Reservations {
    fn default() -> Self {
        Self::new()
    }
}

/// Backing store for a [`ReservedGuard`].
pub trait ReservationStore {
    /// Releases `token` if the store still matches `token.generation()`.
    fn release_reservation(&self, token: ReservationToken);
}

/// RAII guard for one [`ReservationToken`].
///
/// Dropping an unconsumed guard releases the token via `S`, so a faulting or
/// cancelled async operation never leaks a reserved descriptor number.
pub struct ReservedGuard<S: ReservationStore> {
    store: Option<S>,
    token: ReservationToken,
}

impl<S: ReservationStore> ReservedGuard<S> {
    pub const fn new(store: S, token: ReservationToken) -> Self {
        Self {
            store: Some(store),
            token,
        }
    }

    #[inline]
    pub const fn token(&self) -> ReservationToken {
        self.token
    }

    /// Consumes the guard without releasing the token.
    pub fn disarm(mut self) -> Option<(S, ReservationToken)> {
        self.store.take().map(|store| (store, self.token))
    }
}

impl<S: ReservationStore> Drop for ReservedGuard<S> {
    fn drop(&mut self) {
        if let Some(store) = self.store.take() {
            store.release_reservation(self.token);
        }
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use std::{cell::RefCell, rc::Rc};

    #[derive(Clone)]
    struct MockStore(Rc<RefCell<Reservations>>);

    impl MockStore {
        fn new() -> Self {
            Self(Rc::new(RefCell::new(Reservations::new())))
        }

        fn reserve(&self, idx: usize) -> ReservedGuard<Self> {
            let token = self.0.borrow_mut().insert(idx);
            ReservedGuard::new(self.clone(), token)
        }

        fn replace_for_exec(&self) -> u64 {
            let next = Reservations::new();
            let gen_id = next.generation();
            *self.0.borrow_mut() = next;
            gen_id
        }
    }

    impl ReservationStore for MockStore {
        fn release_reservation(&self, token: ReservationToken) {
            let _ = self.0.borrow_mut().take(token);
        }
    }

    #[test]
    fn guard_releases_when_async_operation_is_cancelled() {
        let store = MockStore::new();
        {
            let fut = async {
                let guard = store.reserve(3);
                assert!(store.0.borrow().contains(3));
                assert_eq!(guard.token().idx(), 3);
                core::future::pending::<()>().await;
                let _ = guard.disarm();
            };
            let mut fut = pin!(fut);
            let poll = fut.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert_eq!(poll, Poll::Pending);
            assert!(store.0.borrow().contains(3));
            // Leaving this block drops the pending future, mimicking a
            // cancelled PRIME_HANDLE_TO_FD ioctl.
        }
        assert!(store.0.borrow().is_empty());
    }

    #[test]
    fn guard_keeps_slot_after_disarm_until_installed() {
        let store = MockStore::new();
        let guard = store.reserve(4);
        let (target, token) = guard.disarm().expect("disarm yields token");
        assert!(target.0.borrow().contains(4));
        assert_eq!(target.0.borrow_mut().take(token), Some(4));
        assert!(target.0.borrow().is_empty());
    }

    #[test]
    fn stale_generation_cannot_install_or_release_new_tables_slot() {
        let store = MockStore::new();
        let pre_exec_guard = store.reserve(3);
        let pre_exec_token = pre_exec_guard.token();

        // execve swaps in a cloned table with a fresh monotonic generation.
        let post_exec_gen = store.replace_for_exec();
        assert!(post_exec_gen > pre_exec_token.generation());

        // Another thread reserves the same descriptor number in the new table.
        let post_exec_guard = store.reserve(3);
        let post_exec_token = post_exec_guard.token();
        assert_eq!(pre_exec_token.idx(), post_exec_token.idx());
        assert_ne!(pre_exec_token.generation(), post_exec_token.generation());

        // A stale install attempt must fail without touching the new reservation.
        assert_eq!(store.0.borrow_mut().take(pre_exec_token), None);
        assert!(store.0.borrow().contains(3));

        // Dropping the stale guard must not free the new table's slot either.
        drop(pre_exec_guard);
        assert!(store.0.borrow().contains(3));

        // The new table's owner can still install its own reservation.
        let (target, token) = post_exec_guard.disarm().expect("disarm yields token");
        assert_eq!(target.0.borrow_mut().take(token), Some(3));
        assert!(target.0.borrow().is_empty());
    }
}
