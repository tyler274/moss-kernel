use super::Driver;
use crate::arch::ArchImpl;
use crate::interrupts::{InterruptDescriptor, InterruptHandler};
use crate::per_cpu_shared;
use crate::process::Tid;
use crate::sync::{OnceLock, SpinLock};
use alloc::boxed::Box;
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    future::Future,
    ops::{Add, Sub},
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll, Waker},
    time::Duration,
};
use libkernel::CpuOps;

#[cfg(target_arch = "aarch64")]
pub mod armv8_arch;
#[cfg(target_arch = "x86_64")]
pub mod x86_64_apic;

const USER_HZ: u64 = 100;

/// Represents a fixed point in monotonic time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instant {
    ticks: u64,
    freq: u64,
}

impl Instant {
    pub fn ticks(&self) -> u64 {
        self.ticks
    }

    pub fn freq(&self) -> u64 {
        self.freq
    }

    pub fn user_normalized(&self) -> Self {
        // Userspace assumes everything runs at USER_HZ frequency.
        if self.freq == USER_HZ {
            *self
        } else {
            let ticks = (self.ticks as u128 * USER_HZ as u128) / self.freq as u128;
            Self {
                ticks: ticks as u64,
                freq: USER_HZ,
            }
        }
    }

    pub fn from_user_normalized(ticks: u64) -> Self {
        Self {
            ticks,
            freq: USER_HZ,
        }
    }
}

impl From<Instant> for Duration {
    fn from(instant: Instant) -> Self {
        let secs = instant.ticks / instant.freq;
        let remaining_ticks = instant.ticks % instant.freq;

        let nanos = ((remaining_ticks as u128 * 1_000_000_000) / instant.freq as u128) as u32;

        Duration::new(secs, nanos)
    }
}

impl Ord for Instant {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.ticks.cmp(&other.ticks)
    }
}

enum WakeupKind {
    /// This scheduled wake up is for an async task.
    Task(Waker),

    Timer(
        Tid,
        u64,
        Box<dyn Fn(Tid, u64) -> Option<Instant> + Send + Sync>,
    ),
}

unsafe impl Send for WakeupKind {}
unsafe impl Sync for WakeupKind {}

struct WakeupQueue {
    events: BTreeMap<(Instant, u64), WakeupKind>,
    preempt: Option<Instant>,
}

impl WakeupQueue {
    const fn new() -> Self {
        Self {
            events: BTreeMap::new(),
            preempt: None,
        }
    }

    fn earliest_deadline(&self) -> Option<Instant> {
        let first_ev = self.events.first_key_value().map(|(&(when, _), _)| when);
        match (first_ev, self.preempt) {
            (Some(a), Some(b)) => Some(if a <= b { a } else { b }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
}

impl Add<Duration> for Instant {
    type Output = Self;

    fn add(self, rhs: Duration) -> Self::Output {
        let secs_tick = rhs.as_secs().saturating_mul(self.freq);
        let nsecs_tick = ((self.freq as u128 * rhs.subsec_nanos() as u128) / 1_000_000_000) as u64;

        Self {
            ticks: self
                .ticks
                .saturating_add(secs_tick)
                .saturating_add(nsecs_tick),
            freq: self.freq,
        }
    }
}

impl Sub<Instant> for Instant {
    type Output = Duration;

    fn sub(self, rhs: Instant) -> Self::Output {
        debug_assert_eq!(self.freq, rhs.freq);

        let diff_ticks = self.ticks.saturating_sub(rhs.ticks);

        let secs = diff_ticks / self.freq;
        let remaining_ticks = diff_ticks % self.freq;

        let nanos = ((remaining_ticks as u128 * 1_000_000_000) / self.freq as u128) as u32;

        Duration::new(secs, nanos)
    }
}

#[allow(clippy::non_canonical_partial_ord_impl)]
impl PartialOrd for Instant {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        self.ticks.partial_cmp(&other.ticks)
    }
}

pub trait HwTimer: Send + Sync + Driver {
    /// Return an instant that represents this instant.
    fn now(&self) -> Instant;

    /// Schedules an interrupt to occur at `when` on *this* CPU. If when is
    /// `None`, timer interrupts should be disabled.
    fn schedule_interrupt(&self, when: Option<Instant>);
}

pub struct SysTimer {
    start_time: Instant,
    driver: Arc<dyn HwTimer>,
}

impl Driver for SysTimer {
    fn name(&self) -> &'static str {
        self.driver.name()
    }
}

impl InterruptHandler for SysTimer {
    fn handle_irq(&self, _desc: InterruptDescriptor) {
        let now = self.driver.now();
        let mg_next = crate::kernel::memguard::on_timer_tick(uptime().as_nanos() as u64);
        let mut due: Vec<WakeupKind> = Vec::new();

        {
            let mut wake_q = WAKEUP_Q.get().lock_save_irq();

            if let Some(preempt_when) = wake_q.preempt
                && preempt_when <= now
            {
                // The IRQ return-to-userspace path invokes schedule().
                wake_q.preempt = None;
            }

            while let Some(entry) = wake_q.events.first_entry() {
                if entry.key().0 <= now {
                    due.push(entry.remove());
                } else {
                    break;
                }
            }

            // Fallback periodic preemption tick in 50 ms, clamped by any active
            // MemGuard replenishment boundary on this core.
            let fallback = self.driver.now() + Duration::from_millis(50);
            let next_deadline = match (wake_q.earliest_deadline(), mg_next) {
                (Some(a), Some(d)) => Some(a.min(now + d)),
                (Some(a), None) => Some(a),
                (None, Some(d)) => Some(fallback.min(now + d)),
                (None, None) => Some(fallback),
            };
            self.driver.schedule_interrupt(next_deadline);
        }

        // Dispatch wakers and timer callbacks after dropping `wake_q` to
        // preserve lock ordering with the scheduler runqueue lock.
        for what in due {
            match what {
                WakeupKind::Task(waker) => waker.wake(),
                WakeupKind::Timer(tid, timer_id, callback) => {
                    if let Some(next_instant) = callback(tid, timer_id) {
                        let id = NEXT_WAKE_ID.fetch_add(1, Ordering::Relaxed);
                        let mut wake_q = WAKEUP_Q.get().lock_save_irq();
                        wake_q.events.insert(
                            (next_instant, id),
                            WakeupKind::Timer(tid, timer_id, callback),
                        );
                        if let Some(next_deadline) = wake_q.earliest_deadline() {
                            self.driver.schedule_interrupt(Some(next_deadline));
                        }
                    }
                }
            }
        }
    }
}

struct SleepFuture<'a> {
    timer: &'a SysTimer,
    when: Instant,
    /// `(cpu_id, when, wake_id)` of the currently registered entry in
    /// `WAKEUP_Q`, removed automatically on completion or cancellation (`Drop`).
    registered: Option<(usize, Instant, u64)>,
}

impl Future for SleepFuture<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.timer.driver.now() >= self.when {
            if let Some((cpu, when, id)) = self.registered.take() {
                WAKEUP_Q
                    .get_by_cpu(cpu)
                    .lock_save_irq()
                    .events
                    .remove(&(when, id));
            }
            return Poll::Ready(());
        }

        // If already registered, update the waker in place rather than
        // inserting a duplicate wakeup entry.
        if let Some((cpu, when, id)) = self.registered {
            let mut wake_q = WAKEUP_Q.get_by_cpu(cpu).lock_save_irq();
            if let Some(WakeupKind::Task(old_waker)) = wake_q.events.get_mut(&(when, id)) {
                old_waker.clone_from(cx.waker());
                return Poll::Pending;
            }
            drop(wake_q);
            self.registered = None;
        }

        // Disable IRQs before sampling `ArchImpl::id()` so the task cannot
        // migrate between picking the CPU queue and arming that CPU's timer.
        let irq_flags = ArchImpl::disable_interrupts();
        let cpu = ArchImpl::id();
        let id = NEXT_WAKE_ID.fetch_add(1, Ordering::Relaxed);
        {
            let mut wake_q = WAKEUP_Q.get_by_cpu(cpu).lock_save_irq();
            wake_q
                .events
                .insert((self.when, id), WakeupKind::Task(cx.waker().clone()));
            if let Some(next_deadline) = wake_q.earliest_deadline() {
                self.timer.driver.schedule_interrupt(Some(next_deadline));
            }
        }
        ArchImpl::restore_interrupt_state(irq_flags);

        self.registered = Some((cpu, self.when, id));
        Poll::Pending
    }
}

impl Drop for SleepFuture<'_> {
    fn drop(&mut self) {
        if let Some((cpu, when, id)) = self.registered.take() {
            WAKEUP_Q
                .get_by_cpu(cpu)
                .lock_save_irq()
                .events
                .remove(&(when, id));
        }
    }
}

impl SysTimer {
    pub fn uptime(&self) -> Duration {
        self.driver.now() - self.start_time
    }

    fn from_driver(driver: Arc<dyn HwTimer>) -> Self {
        Self {
            start_time: driver.now(),
            driver,
        }
    }

    pub async fn sleep(&self, duration: Duration) {
        let when = self.driver.now() + duration;
        SleepFuture {
            timer: self,
            when,
            registered: None,
        }
        .await;
    }

    pub fn schedule_timer(
        &self,
        tid: Tid,
        id: u64,
        callback: Box<dyn Fn(Tid, u64) -> Option<Instant> + Send + Sync>,
        when: Instant,
    ) {
        let irq_flags = ArchImpl::disable_interrupts();
        let wake_id = NEXT_WAKE_ID.fetch_add(1, Ordering::Relaxed);
        {
            let mut wakeup_q = WAKEUP_Q.get().lock_save_irq();
            wakeup_q
                .events
                .insert((when, wake_id), WakeupKind::Timer(tid, id, callback));
            if let Some(next_deadline) = wakeup_q.earliest_deadline() {
                self.driver.schedule_interrupt(Some(next_deadline));
            }
        }
        ArchImpl::restore_interrupt_state(irq_flags);
    }

    pub fn remove_scheduled_timer(&self, tid: Tid, id: u64) {
        let irq_flags = ArchImpl::disable_interrupts();
        {
            let mut wakeup_q = WAKEUP_Q.get().lock_save_irq();
            wakeup_q.events.retain(|_, what| {
                if let WakeupKind::Timer(event_tid, event_id, _) = what {
                    !(*event_tid == tid && *event_id == id)
                } else {
                    true
                }
            });
            if let Some(next_deadline) = wakeup_q.earliest_deadline() {
                self.driver.schedule_interrupt(Some(next_deadline));
            }
        }
        ArchImpl::restore_interrupt_state(irq_flags);
    }

    /// Schedule a preemption event for the current CPU.
    pub fn schedule_preempt(&self, when: Instant) {
        let irq_flags = ArchImpl::disable_interrupts();
        {
            let mut wake_q = WAKEUP_Q.get().lock_save_irq();
            wake_q.preempt = Some(when);
            if let Some(next_deadline) = wake_q.earliest_deadline() {
                self.driver.schedule_interrupt(Some(next_deadline));
            }
        }
        ArchImpl::restore_interrupt_state(irq_flags);
    }

    /// Arms the hardware timer on the current CPU so that the next scheduled
    /// `WakeupEvent` (or the fallback preemption tick) will fire.
    /// Secondary CPUs should call this right after they have enabled their
    /// interrupt controller so that they start receiving timer interrupts.
    pub fn kick_current_cpu(&self) {
        let irq_flags = ArchImpl::disable_interrupts();
        {
            let wake_q = WAKEUP_Q.get().lock_save_irq();
            let next_deadline = wake_q.earliest_deadline().or_else(|| {
                // Fallback: re-use the same 15 ms periodic tick as the primary CPU.
                Some(self.driver.now() + Duration::from_millis(15))
            });
            self.driver.schedule_interrupt(next_deadline);
        }
        ArchImpl::restore_interrupt_state(irq_flags);
    }
}

/// Convenience function for obtaining the current system time. If no
/// `SYS_TIMER` has been setup by the kernel yet, returns a zero duration.
pub fn uptime() -> Duration {
    #[cfg(target_arch = "x86_64")]
    if SYS_TIMER.get().is_some()
        && let Some(ns) = x86_64_apic::monotonic_uptime_ns()
    {
        return Duration::from_nanos(ns);
    }
    SYS_TIMER
        .get()
        .map(|timer| timer.uptime())
        .unwrap_or(Duration::ZERO)
}

/// Returns the current instant, if the system timer has been initialised.
pub fn now() -> Option<Instant> {
    SYS_TIMER.get().map(|timer| timer.driver.now())
}

/// Puts the current task to sleep for `duration`. If no timer driver has yet
/// been loaded, the function returns without sleeping.
pub async fn sleep(duration: Duration) {
    // A sleep of zero duration returns now.
    if duration.is_zero() {
        return;
    }

    if let Some(timer) = SYS_TIMER.get() {
        timer.sleep(duration).await;
    }
}

/// Puts the current task to sleep until the absolute timer instant `when`.
pub async fn sleep_until(when: Instant) {
    if let Some(timer) = SYS_TIMER.get() {
        if timer.driver.now() >= when {
            return;
        }
        SleepFuture {
            timer,
            when,
            registered: None,
        }
        .await;
    }
}

/// Arms the per-CPU hardware timer for the current core.
/// See [`SysTimer::kick_current_cpu`]
pub fn kick_current_cpu() {
    if let Some(timer) = SYS_TIMER.get() {
        timer.kick_current_cpu();
    }
}

/// Arms a preemption timer for the running task on this CPU.
/// Called by the scheduler every time it issues a new eligible virtual deadline.
pub fn schedule_preempt(when: Instant) {
    if let Some(timer) = SYS_TIMER.get() {
        timer.schedule_preempt(when);
    }
}

pub static SYS_TIMER: OnceLock<Arc<SysTimer>> = OnceLock::new();

static NEXT_WAKE_ID: AtomicU64 = AtomicU64::new(1);

per_cpu_shared! {
    static WAKEUP_Q: SpinLock<WakeupQueue> = || SpinLock::new(WakeupQueue::new());
}
