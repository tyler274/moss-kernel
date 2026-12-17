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

fn test_sched_yield_context() {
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
                tv_sec: 60,
                tv_usec: 0,
            },
        };
        assert_eq!(
            libc::setitimer(libc::ITIMER_REAL, &timer, std::ptr::null_mut()),
            0
        );
    }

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

    unsafe {
        let timer: libc::itimerval = std::mem::zeroed();
        assert_eq!(
            libc::setitimer(libc::ITIMER_REAL, &timer, std::ptr::null_mut()),
            0
        );
    }
}

register_test!(test_sched_yield_context);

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
    let prefix = format!("part[{id}] ");
    let snapshot = || {
        let report = std::fs::read_to_string("/proc/kdebug").unwrap();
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
            field("rt_budget=").parse::<u64>().unwrap(),
            field("cbs_repl=").parse::<u64>().unwrap(),
            field("cbs_throttled=").parse::<bool>().unwrap(),
        )
    };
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
