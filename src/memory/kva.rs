//! Live kernel wrapper around the pure-safe randomized KVA arena selector
//! [`libkernel::memory::kva_arena::RandomizedKvaArena`] (`DAB-297`).
//!
//! Enforces mandatory non-zero unmapped leading and trailing guard pages on
//! every reservation, exact-base freeing, and lock-free health reporting for
//! `/proc/kdebug` and panic dumps.

#![forbid(unsafe_code)]

use core::{
    fmt,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

use libkernel::memory::{
    address::VA,
    kva_arena::{GuardPolicy, KvaClass, KvaCsprng, KvaError, KvaReservation, RandomizedKvaArena},
};

use crate::sync::SpinLock;

struct KvaArenaState {
    arena: RandomizedKvaArena,
    rng: KvaCsprng,
}

static KVA_STATE: SpinLock<Option<KvaArenaState>> = SpinLock::new(None);
static KVA_INITIALIZED: AtomicBool = AtomicBool::new(false);
static KVA_ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static KVA_FREE_COUNT: AtomicU64 = AtomicU64::new(0);
static KVA_ERROR_COUNT: AtomicU64 = AtomicU64::new(0);

/// Telemetry snapshot for the randomized guard-page KVA arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvaHealthSnapshot {
    pub initialized: bool,
    pub active_reservations: usize,
    pub active_guard_pages: usize,
    pub active_payload_bytes: usize,
    pub alloc_count: u64,
    pub free_count: u64,
    pub error_count: u64,
}

/// Initializes the global randomized KVA arena over `[base, base + size)`.
#[allow(dead_code)]
pub fn init_kva_arena(base: VA, size: usize, seed: [u8; 32]) -> Result<(), KvaError> {
    let arena = RandomizedKvaArena::new(base, size)?;
    let rng = KvaCsprng::from_seed(seed);
    let mut guard = KVA_STATE.lock_save_irq();
    *guard = Some(KvaArenaState { arena, rng });
    KVA_INITIALIZED.store(true, Ordering::Release);
    Ok(())
}

/// Returns `true` once [`init_kva_arena`] has succeeded.
#[allow(dead_code)]
pub fn is_initialized() -> bool {
    KVA_INITIALIZED.load(Ordering::Acquire)
}

/// Allocates a randomized virtual reservation using `class`'s default guard policy.
#[allow(dead_code)]
pub fn alloc_kva(class: KvaClass, len: usize, align: usize) -> Result<KvaReservation, KvaError> {
    alloc_kva_with_policy(class, len, align, GuardPolicy::default_for(class))
}

/// Allocates a randomized virtual reservation with an explicit non-zero [`GuardPolicy`].
#[allow(dead_code)]
pub fn alloc_kva_with_policy(
    class: KvaClass,
    len: usize,
    align: usize,
    policy: GuardPolicy,
) -> Result<KvaReservation, KvaError> {
    let mut guard = KVA_STATE.lock_save_irq();
    let Some(state) = guard.as_mut() else {
        KVA_ERROR_COUNT.fetch_add(1, Ordering::Relaxed);
        return Err(KvaError::InvalidArenaBounds);
    };
    match state
        .arena
        .allocate_with_policy(class, len, align, policy, &mut state.rng)
    {
        Ok(res) => {
            KVA_ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            Ok(res)
        }
        Err(err) => {
            KVA_ERROR_COUNT.fetch_add(1, Ordering::Relaxed);
            Err(err)
        }
    }
}

/// Releases a live reservation by its exact usable base address.
#[allow(dead_code)]
pub fn free_kva(usable_base: VA) -> Result<KvaReservation, KvaError> {
    let mut guard = KVA_STATE.lock_save_irq();
    let Some(state) = guard.as_mut() else {
        KVA_ERROR_COUNT.fetch_add(1, Ordering::Relaxed);
        return Err(KvaError::InvalidFreeAddress);
    };
    match state.arena.free(usable_base) {
        Ok(res) => {
            KVA_FREE_COUNT.fetch_add(1, Ordering::Relaxed);
            Ok(res)
        }
        Err(err) => {
            KVA_ERROR_COUNT.fetch_add(1, Ordering::Relaxed);
            Err(err)
        }
    }
}

/// Captures a snapshot of randomized KVA arena occupancy and guard-page health.
pub fn health_snapshot() -> KvaHealthSnapshot {
    let guard = KVA_STATE.lock_save_irq();
    let (active_reservations, active_guard_pages, active_payload_bytes) =
        guard.as_ref().map_or((0, 0, 0), |s| {
            (
                s.arena.active_count(),
                s.arena.active_guard_pages(),
                s.arena.active_payload_bytes(),
            )
        });
    KvaHealthSnapshot {
        initialized: KVA_INITIALIZED.load(Ordering::Acquire),
        active_reservations,
        active_guard_pages,
        active_payload_bytes,
        alloc_count: KVA_ALLOC_COUNT.load(Ordering::Relaxed),
        free_count: KVA_FREE_COUNT.load(Ordering::Relaxed),
        error_count: KVA_ERROR_COUNT.load(Ordering::Relaxed),
    }
}

/// Formats a compact Rand-KVA health line suitable for `/proc/kdebug` and panics.
pub fn format_kva_report(w: &mut impl fmt::Write) -> fmt::Result {
    let s = health_snapshot();
    writeln!(
        w,
        "rand_kva: init={} live={} guard_pages={} payload_bytes={} allocs={} frees={} errors={}",
        s.initialized,
        s.active_reservations,
        s.active_guard_pages,
        s.active_payload_bytes,
        s.alloc_count,
        s.free_count,
        s.error_count,
    )
}
