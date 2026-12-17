use crate::register_test;
use std::{
    cell::Cell,
    hint::black_box,
    sync::{Arc, Barrier},
    thread,
};

thread_local! {
    static YIELD_MARKER: Cell<usize> = const { Cell::new(0) };
}

fn set_watchdog(seconds: i64) {
    // Every registered test runs in a child process. Turn a lost-thread/join
    // hang into a failed test, even if the corrupted thread cannot panic.
    unsafe {
        assert_ne!(libc::signal(libc::SIGALRM, libc::SIG_DFL), libc::SIG_ERR);
        let timer = libc::itimerval {
            it_interval: libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            it_value: libc::timeval {
                tv_sec: seconds,
                tv_usec: 0,
            },
        };
        assert_eq!(
            libc::setitimer(libc::ITIMER_REAL, &timer, std::ptr::null_mut()),
            0
        );
    }
}

fn test_sched_yield_context() {
    set_watchdog(60);
    let barrier = Arc::new(Barrier::new(2));
    let threads: Vec<_> = (1..=2)
        .map(|marker| {
            let barrier = barrier.clone();
            thread::spawn(move || {
                let tid = unsafe { libc::syscall(libc::SYS_gettid) };
                let stack_marker = [marker; 16];
                let stack_address = black_box(stack_marker.as_ptr());
                YIELD_MARKER.set(marker);
                barrier.wait();

                for _ in 0..10_000 {
                    assert_eq!(unsafe { libc::sched_yield() }, 0);
                    assert_eq!(unsafe { libc::syscall(libc::SYS_gettid) }, tid);
                    assert_eq!(YIELD_MARKER.get(), marker);
                    assert_eq!(black_box(stack_marker.as_ptr()), stack_address);
                    assert_eq!(black_box(stack_marker), [marker; 16]);
                }
                marker
            })
        })
        .collect();

    for (index, thread) in threads.into_iter().enumerate() {
        assert_eq!(thread.join().unwrap(), index + 1);
    }

    set_watchdog(0);
}

register_test!(test_sched_yield_context);

fn cbs_snapshot(report: &str, id: u64) -> (u64, u64, bool) {
    let prefix = format!("part[{id}] ");
    let line = report
        .lines()
        .find(|l| l.trim_start().starts_with(&prefix))
        .unwrap();
    let field = |key: &str| {
        line.split_whitespace()
            .find_map(|s| s.strip_prefix(key))
            .unwrap()
    };
    (
        field("rt_budget=").parse().unwrap(),
        field("cbs_repl=").parse().unwrap(),
        field("cbs_throttled=").parse().unwrap(),
    )
}

fn test_cbs_runtime_contention() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
    use std::time::{Duration, Instant};

    const PARTITION_ACL: u64 = 0x4d4f_5357;
    const SET_CBS_BUDGET: u64 = 0x4d4f_5358;
    const LIMIT: Duration = Duration::from_secs(3);
    set_watchdog(6); // Also bound scope exit if a deferred worker never wakes.
    let start = Instant::now();
    let stop = AtomicBool::new(false);
    let ids = [AtomicU64::new(0), AtomicU64::new(0)];
    let work = [AtomicU64::new(0), AtomicU64::new(0)];
    thread::scope(|scope| {
        // Leave the lower-priority server runnable across several FIFO refills.
        for (i, budget, period) in [
            (0, 900_000_000u64, 2_000_000_000u64),
            (1, 20_000_000, 150_000_000),
        ] {
            let id = &ids[i];
            let progress = &work[i];
            let stopped = &stop;
            scope.spawn(move || {
                let part = unsafe {
                    libc::syscall(libc::SYS_prctl, PARTITION_ACL, 3u64, 0u64, 0u64, 0u64)
                };
                assert!(part > 0);
                assert_eq!(
                    unsafe {
                        libc::syscall(libc::SYS_prctl, SET_CBS_BUDGET, budget, period, 0u64, 0u64)
                    },
                    0
                );
                if i == 1 {
                    let mut param: libc::sched_param = unsafe { std::mem::zeroed() };
                    param.sched_priority = 50;
                    assert_eq!(
                        unsafe {
                            libc::syscall(libc::SYS_sched_setscheduler, 0, libc::SCHED_FIFO, &param)
                        },
                        0,
                        "{}",
                        std::io::Error::last_os_error()
                    );
                }
                id.store(part as u64, SeqCst);
                while !stopped.load(SeqCst) && start.elapsed() < LIMIT {
                    for j in 0..10_000 {
                        black_box(j);
                    }
                    progress.fetch_add(1, SeqCst);
                }
            });
        }
        while ids.iter().any(|id| id.load(SeqCst) == 0) {
            assert!(start.elapsed() < LIMIT, "CBS setup timed out");
            thread::yield_now();
        }
        let [low, high] = ids.each_ref().map(|id| id.load(SeqCst));
        assert_ne!(low, high);
        let mut suspended = None;
        let mut cycles = 0;
        let mut peer_ran = false;
        while start.elapsed() < LIMIT && cycles < 2 {
            // Bracket counter reads with telemetry: never charge post-refill
            // work to an earlier exhaustion if preempted inside /proc/kdebug.
            let [peer, fifo] = work.each_ref().map(|n| n.load(SeqCst));
            let report = std::fs::read_to_string("/proc/kdebug").unwrap();
            let (remaining, _, blocked) = cbs_snapshot(&report, low);
            assert!(
                !blocked && remaining > 0,
                "sibling ran out before FIFO resumed"
            );
            let (budget, repl, throttled) = cbs_snapshot(&report, high);
            if let Some((base, before, sibling, when)) = suspended {
                assert!(
                    start.elapsed() - when < Duration::from_millis(400),
                    "FIFO starved"
                );
                if repl == base {
                    assert!(throttled && budget == 0);
                    assert_eq!(fifo, before, "FIFO ran while throttled");
                    peer_ran |= peer > sibling;
                } else if throttled {
                    // On one CPU the observer may only run once FIFO has
                    // exhausted the *next* grant. Require actual work too.
                    assert_eq!(repl, base + 1);
                    let elapsed = start.elapsed() - when;
                    // Setup can consume part of the first observation window.
                    if cycles > 0 {
                        assert!(
                            elapsed >= Duration::from_millis(75),
                            "early refill: {elapsed:?}"
                        );
                    }
                    // The refill can race the pre-snapshot counter read.
                    let fifo = work[1].load(SeqCst);
                    assert!(fifo > before, "no FIFO work after refill");
                    assert!(peer_ran, "sibling stalled while FIFO throttled");
                    cycles += 1;
                    println!(
                        "CBS contention: FIFO {high} refill={repl} elapsed={elapsed:?} work={} sibling {low} work={} budget={remaining}",
                        fifo - before,
                        peer - sibling
                    );
                    suspended = None;
                    peer_ran = false;
                }
            }
            if suspended.is_none() && throttled {
                assert_eq!(budget, 0);
                suspended = Some((
                    repl,
                    work[1].load(SeqCst),
                    work[0].load(SeqCst),
                    start.elapsed(),
                ));
            }
            thread::yield_now();
        }
        stop.store(true, SeqCst);
        assert_eq!(cycles, 2, "missing consecutive FIFO replenishments");
    });
    set_watchdog(0);
}

register_test!(test_cbs_runtime_contention);

fn test_cbs_runtime() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
    use std::time::{Duration, Instant};

    const PARTITION_ACL: u64 = 0x4d4f_5357;
    const SET_CBS_BUDGET: u64 = 0x4d4f_5358;
    const BUDGET: u64 = 30_000_000;
    const PERIOD: u64 = 300_000_000;

    // Only the worker opts in. A correctly suspended worker cannot observe
    // its own throttle flag, so the independent peer must sample it.
    let stop = Arc::new(AtomicBool::new(false));
    let progress = Arc::new(AtomicU64::new(0));
    let partition = Arc::new(AtomicU64::new(0));
    let worker = {
        let stop = stop.clone();
        let progress = progress.clone();
        let partition = partition.clone();
        thread::spawn(move || {
            let id =
                unsafe { libc::syscall(libc::SYS_prctl, PARTITION_ACL, 3u64, 0u64, 0u64, 0u64) };
            assert!(id > 0);
            assert_eq!(
                unsafe {
                    libc::syscall(libc::SYS_prctl, SET_CBS_BUDGET, BUDGET, PERIOD, 0u64, 0u64)
                },
                0
            );
            partition.store(id as u64, SeqCst);
            while !stop.load(SeqCst) {
                for i in 0..100_000 {
                    black_box(i);
                }
                progress.fetch_add(1, SeqCst);
            }
        })
    };
    let start = Instant::now();
    while partition.load(SeqCst) == 0 {
        assert!(start.elapsed() < Duration::from_secs(3));
        thread::yield_now();
    }
    let id = partition.load(SeqCst);
    let snapshot = || cbs_snapshot(&std::fs::read_to_string("/proc/kdebug").unwrap(), id);
    let mut exhausted = None;
    let mut continued = 0;
    let mut observed_at = None;
    let mut peer_progress = 0;
    let mut replenished = false;
    while start.elapsed() < Duration::from_secs(3) {
        // Read before the snapshot so a refill racing with the read cannot
        // attribute post-refill work to the exhausted period.
        let iterations = progress.load(SeqCst);
        let (budget, repl, throttled) = snapshot();
        assert!(budget <= BUDGET);
        if exhausted.is_none() && throttled {
            assert_eq!(budget, 0);
            exhausted = Some((repl, progress.load(SeqCst)));
            observed_at = Some(Instant::now());
            println!("CBS exhausted: budget={budget} repl={repl} throttled={throttled}");
        } else if let Some((base, before)) = exhausted {
            if repl == base {
                assert!(throttled);
                assert_eq!(budget, 0);
                continued = iterations - before;
                peer_progress += 1;
            }
            if repl > base && !throttled && budget > 0 && iterations > before {
                let paused = observed_at.unwrap().elapsed();
                println!(
                    "CBS replenished: budget={budget} repl={repl} throttled={throttled} paused={paused:?}"
                );
                assert!(paused >= Duration::from_millis(100));
                replenished = true;
                break;
            }
        }
        thread::yield_now();
    }
    stop.store(true, SeqCst);
    worker.join().unwrap();
    let (_, before) = exhausted.expect("no exhausted CBS server observed");
    println!("CBS: peer progress={peer_progress} workload iterations while throttled={continued}");
    assert!(before > 0);
    assert!(replenished);
    assert!(peer_progress > 0);
    assert_eq!(
        continued, 0,
        "workload kept executing with exhausted CBS budget"
    );
}

register_test!(test_cbs_runtime);

fn test_cbs_runtime_idle_refill() {
    use std::time::{Duration, Instant};

    // No polling peer or sleep timer to drive the runqueue. The CBS timer
    // must wake an otherwise idle CPU and resume this task on its own.
    const SET_CBS_BUDGET: u64 = 0x4d4f_5358;
    let start = Instant::now();
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_prctl,
                SET_CBS_BUDGET,
                30_000_000u64,
                300_000_000u64,
                0u64,
                0u64,
            )
        },
        0
    );
    let mut previous = start.elapsed();
    let mut pauses = 0;
    while previous < Duration::from_secs(2) {
        for i in 0..100_000 {
            black_box(i);
        }
        let elapsed = start.elapsed();
        if elapsed - previous >= Duration::from_millis(100) {
            pauses += 1;
            if pauses == 2 {
                break;
            }
        }
        previous = elapsed;
    }
    assert_eq!(pauses, 2, "expected two timer-driven CBS suspensions");
}

register_test!(test_cbs_runtime_idle_refill);

fn test_cbs_runtime_remote_refill() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
    use std::time::{Duration, Instant};

    const SET_CBS_BUDGET: u64 = 0x4d4f_5358;
    const BUDGET: u64 = 10_000_000;
    let tid = Arc::new(AtomicU64::new(0));
    let progress = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let worker = {
        let tid = tid.clone();
        let progress = progress.clone();
        let stop = stop.clone();
        thread::spawn(move || {
            assert_eq!(
                unsafe {
                    libc::syscall(
                        libc::SYS_prctl,
                        SET_CBS_BUDGET,
                        BUDGET,
                        2_000_000_000u64,
                        0u64,
                        0u64,
                    )
                },
                0
            );
            tid.store(unsafe { libc::syscall(libc::SYS_gettid) } as u64, SeqCst);
            while !stop.load(SeqCst) {
                progress.fetch_add(1, SeqCst);
            }
        })
    };
    let start = Instant::now();
    while tid.load(SeqCst) == 0 {
        assert!(start.elapsed() < Duration::from_secs(3));
        thread::yield_now();
    }
    thread::sleep(Duration::from_millis(70));
    let before = progress.load(SeqCst);
    assert_ne!(before, 0);
    thread::sleep(Duration::from_millis(30));
    assert_eq!(progress.load(SeqCst), before, "worker did not throttle");

    // sched_attr v0: size and SCHED_DEADLINE, flags, nice/priority, Q, D, P.
    let attr = [48u64 | (6 << 32), 0, 0, BUDGET, 100_000_000, 100_000_000];
    let start = Instant::now();
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_sched_setattr,
                tid.load(SeqCst),
                attr.as_ptr(),
                0u64,
            )
        },
        0
    );
    while progress.load(SeqCst) == before && start.elapsed() < Duration::from_millis(500) {
        thread::sleep(Duration::from_millis(5));
    }
    let elapsed = start.elapsed();
    stop.store(true, SeqCst);
    println!("CBS remote refill: {elapsed:?}");
    assert!(elapsed < Duration::from_millis(500), "stale CBS deadline");
    worker.join().unwrap();
}

register_test!(test_cbs_runtime_remote_refill);
