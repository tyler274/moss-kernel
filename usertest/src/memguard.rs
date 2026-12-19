use crate::register_test;
use std::{
    fs,
    io::Error as IoError,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const PR_MOSS_SET_MEMGUARD: u64 = 0x4d4f_5365;
const MEMGUARD_FLAG_REGULATED: u64 = 1 << 0;
const MEMGUARD_FLAG_DISARM: u64 = 1 << 1;

#[derive(Debug, Default)]
struct MemGuardHeader<'a> {
    availability: &'a str,
    provenance: &'a str,
    backend: &'a str,
    event: &'a str,
    counter_bits: u32,
    overflow_irq: bool,
}

#[derive(Debug, Default)]
struct CoreLine<'a> {
    mode: &'a str,
    budget: u64,
    used: u64,
    throttled: bool,
    throttles: u64,
    overruns: u64,
    periods: u64,
    overflow_irqs: u64,
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix(key))
        .unwrap_or_else(|| panic!("missing field '{key}' in kdebug line: {line}"))
}

fn parse_header(kdebug: &str) -> MemGuardHeader<'_> {
    let line = kdebug
        .lines()
        .find(|l| l.starts_with("memguard: "))
        .unwrap_or_else(|| panic!("missing memguard header in /proc/kdebug:\n{kdebug}"));
    MemGuardHeader {
        availability: field(line, "availability="),
        provenance: field(line, "provenance="),
        backend: field(line, "backend="),
        event: field(line, "event="),
        counter_bits: field(line, "counter_bits=").parse().unwrap(),
        overflow_irq: field(line, "overflow_irq=").parse().unwrap(),
    }
}

fn parse_core(kdebug: &str, cpu: usize) -> CoreLine<'_> {
    let prefix = format!("mg[{cpu}] ");
    let line = kdebug
        .lines()
        .map(str::trim_start)
        .find(|l| l.starts_with(&prefix))
        .unwrap_or_else(|| panic!("missing {prefix}line in /proc/kdebug:\n{kdebug}"));
    CoreLine {
        mode: field(line, "mode="),
        budget: field(line, "budget=").parse().unwrap(),
        used: field(line, "used=").parse().unwrap(),
        throttled: field(line, "throttled=").parse().unwrap(),
        throttles: field(line, "throttles=").parse().unwrap(),
        overruns: field(line, "overruns=").parse().unwrap(),
        periods: field(line, "periods=").parse().unwrap(),
        overflow_irqs: field(line, "overflow_irqs=").parse().unwrap(),
    }
}

fn pin_current_thread(cpu: usize) -> bool {
    unsafe {
        let mut set: libc::cpu_set_t = core::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, core::mem::size_of::<libc::cpu_set_t>(), &raw const set) == 0
    }
}

fn online_cpus() -> usize {
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if n > 0 { n as usize } else { 1 }
}

fn prctl_memguard(core: u64, budget: u64, period_ns: u64, flags: u64) -> i64 {
    unsafe {
        libc::syscall(
            libc::SYS_prctl,
            PR_MOSS_SET_MEMGUARD,
            core,
            budget,
            period_ns,
            flags,
        )
    }
}

fn test_memguard_pmu_regulation() {
    let kdebug = fs::read_to_string("/proc/kdebug").expect("read /proc/kdebug");
    let hdr = parse_header(&kdebug);
    let mg0_init = parse_core(&kdebug, 0);
    assert!(
        matches!(hdr.availability, "unavailable" | "count_only" | "overflow"),
        "unexpected availability: {}",
        hdr.availability
    );
    assert!(
        matches!(hdr.provenance, "bare_metal" | "guest" | "unknown"),
        "unexpected provenance: {}",
        hdr.provenance
    );
    assert_eq!(mg0_init.mode, "off");

    // Reject unknown flag bits fail-closed with EINVAL.
    assert_eq!(prctl_memguard(0, 1000, 10_000_000, 1 << 7), -1);
    assert_eq!(IoError::last_os_error().raw_os_error(), Some(libc::EINVAL));

    let pinned = pin_current_thread(0);
    assert!(pinned, "failed to pin test thread to CPU 0");

    if hdr.availability != "overflow" {
        assert_eq!(
            prctl_memguard(0, 1000, 10_000_000, MEMGUARD_FLAG_REGULATED),
            -1,
            "regulated MemGuard must fail closed when availability={}",
            hdr.availability
        );
        assert_eq!(
            IoError::last_os_error().raw_os_error(),
            Some(libc::EOPNOTSUPP)
        );
        let after = fs::read_to_string("/proc/kdebug").expect("read /proc/kdebug");
        assert_eq!(parse_core(&after, 0).mode, "off");
        eprintln!(
            "memguard: provenance={} availability={} backend={} event={} bits={} irq={} (regulated admission failed closed with EOPNOTSUPP)",
            hdr.provenance,
            hdr.availability,
            hdr.backend,
            hdr.event,
            hdr.counter_bits,
            hdr.overflow_irq,
        );
        return;
    }

    assert!(hdr.overflow_irq && hdr.counter_bits > 0);
    let cpus = online_cpus();
    let stop = Arc::new(AtomicBool::new(false));
    let compute_iters = Arc::new(AtomicU64::new(0));
    let stream_iters = Arc::new(AtomicU64::new(0));

    let compute_handle = if cpus >= 2 {
        let stop_c = Arc::clone(&stop);
        let iters_c = Arc::clone(&compute_iters);
        Some(thread::spawn(move || {
            let _ = pin_current_thread(1);
            let mut acc = 0x9E37_79B9_7F4A_7C15u64;
            let mut n = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                for _ in 0..1024 {
                    acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                }
                n = n.saturating_add(1024);
            }
            core::hint::black_box(acc);
            iters_c.store(n, Ordering::Release);
        }))
    } else {
        None
    };

    let stop_s = Arc::clone(&stop);
    let iters_s = Arc::clone(&stream_iters);
    let arm_ok = Arc::new(AtomicBool::new(false));
    let arm_ok_s = Arc::clone(&arm_ok);
    let stream_handle = thread::spawn(move || {
        assert!(pin_current_thread(0), "pin streamer to CPU 0");
        let rc = prctl_memguard(0, 256, 10_000_000, MEMGUARD_FLAG_REGULATED);
        assert_eq!(
            rc,
            0,
            "failed to arm regulated MemGuard on CPU 0: {:?}",
            IoError::last_os_error()
        );
        arm_ok_s.store(true, Ordering::Release);

        // 16 MiB buffer touched at cache-line stride to drive LLC misses.
        let mut buf = vec![0u8; 16 * 1024 * 1024];
        let mut passes = 0u64;
        while !stop_s.load(Ordering::Relaxed) {
            let mut idx = 0usize;
            while idx < buf.len() {
                buf[idx] = buf[idx].wrapping_add(1);
                idx += 64;
            }
            passes = passes.saturating_add(1);
        }
        core::hint::black_box(buf[0]);
        iters_s.store(passes, Ordering::Release);

        assert_eq!(prctl_memguard(0, 0, 0, MEMGUARD_FLAG_DISARM), 0);
    });

    while !arm_ok.load(Ordering::Acquire) {
        thread::yield_now();
    }
    let start = Instant::now();
    thread::sleep(Duration::from_millis(80));
    let armed_kdebug = fs::read_to_string("/proc/kdebug").expect("read /proc/kdebug");
    let mg0_armed = parse_core(&armed_kdebug, 0);
    stop.store(true, Ordering::Release);

    stream_handle.join().expect("join streamer");
    if let Some(h) = compute_handle {
        h.join().expect("join compute");
    }
    let elapsed_ms = start.elapsed().as_millis();

    let after_kdebug = fs::read_to_string("/proc/kdebug").expect("read /proc/kdebug");
    let mg0_after = parse_core(&after_kdebug, 0);

    assert_eq!(mg0_armed.mode, "regulated");
    assert_eq!(mg0_armed.budget, 256);
    assert_eq!(mg0_after.mode, "off");
    assert!(
        mg0_armed.overflow_irqs > mg0_init.overflow_irqs
            || mg0_armed.throttles > mg0_init.throttles
            || mg0_armed.periods > mg0_init.periods,
        "expected PMU activity on armed core 0 (provenance={}): {mg0_armed:?}",
        hdr.provenance
    );

    let prov_note = if hdr.provenance == "guest" {
        "virtual PMU in guest (not a bare-metal interference bound)"
    } else {
        "hardware PMU on bare metal"
    };
    eprintln!(
        "memguard: {prov_note}; backend={} event={} cpus={cpus} elapsed_ms={elapsed_ms} \
used={} throttled={} throttles={} overruns={} periods={} overflow_irqs={} stream_passes={} compute_iters={}",
        hdr.backend,
        hdr.event,
        mg0_armed.used,
        mg0_armed.throttled,
        mg0_armed.throttles,
        mg0_armed.overruns,
        mg0_armed.periods,
        mg0_armed.overflow_irqs,
        stream_iters.load(Ordering::Acquire),
        compute_iters.load(Ordering::Acquire),
    );
}

register_test!(test_memguard_pmu_regulation);
