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

    // Start the competing thread before opting the caller into a partition.
    let stop = Arc::new(AtomicBool::new(false));
    let progress = Arc::new(AtomicU64::new(0));
    let peer = {
        let stop = stop.clone();
        let progress = progress.clone();
        thread::spawn(move || {
            while !stop.load(SeqCst) {
                progress.fetch_add(1, SeqCst);
                thread::yield_now();
            }
        })
    };
    let id = unsafe { libc::syscall(libc::SYS_prctl, PARTITION_ACL, 3u64, 0u64, 0u64, 0u64) };
    assert!(id > 0);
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
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_prctl, SET_CBS_BUDGET, BUDGET, PERIOD, 0u64, 0u64) },
        0
    );
    let start = Instant::now();
    let mut exhausted = None;
    let mut continued = 0;
    let mut replenished = false;
    while start.elapsed() < Duration::from_secs(3) {
        for i in 0..100_000 {
            black_box(i);
        }
        let (budget, repl, throttled) = snapshot();
        assert!(budget <= BUDGET);
        if exhausted.is_none() && throttled {
            assert_eq!(budget, 0);
            exhausted = Some((repl, progress.load(SeqCst)));
            println!("CBS exhausted: budget={budget} repl={repl} throttled={throttled}");
        } else if let Some((base, _)) = exhausted {
            if repl == base && throttled && budget == 0 {
                continued += 1;
            }
            if repl > base && !throttled && budget > 0 {
                println!("CBS replenished: budget={budget} repl={repl} throttled={throttled}");
                replenished = true;
                break;
            }
        }
    }
    let end = progress.load(SeqCst);
    stop.store(true, SeqCst);
    peer.join().unwrap();
    let (_, before) = exhausted.expect("no exhausted CBS server observed");
    println!(
        "CBS: peer progress={} workload iterations while throttled={continued}",
        end - before
    );
    assert!(replenished);
    assert!(end > before);
    assert_eq!(
        continued, 0,
        "workload kept executing with exhausted CBS budget"
    );
}

register_test!(test_cbs_runtime);
