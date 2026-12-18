//! Kernel performance telemetry (`libkernel-perf`) and `MOSSTRC1` trace
//! stream (`libkernel-ttd`) exposed via `SYS_perf_event_open` and `/proc/moss_trace`.

use alloc::{boxed::Box, collections::VecDeque, format, string::String, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::{
    mem::{size_of, zeroed},
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};
use libkernel::{
    error::{KernelError, Result},
    fs::OpenFlags,
    memory::{
        PAGE_SIZE,
        address::{TUA, UA},
    },
};
#[cfg(target_arch = "x86_64")]
use libkernel_perf::pmu::{CPUID_AMD_IBS, CPUID_AMD_PERFMON_V2};
use libkernel_perf::{
    abi::{
        PERF_ATTR_SIZE_VER5, PERF_ATTR_SIZE_VER8, PerfEventAttr, PerfEventMmapPage, PerfRecordType,
        PerfTypeId,
    },
    hist::LatencyHist,
    pmu::{IbsCapabilities, PerfMonV2Capabilities},
    ring::PerfRingBuf,
};
use libkernel_ttd::{
    trace::{TRACE_MAGIC, TRACE_RECORD_LEN, TraceEventKind, TraceRecord},
    wire::{MAX_PAYLOAD_LEN, WireChannel, encode_frame_alloc},
};

use crate::{
    drivers::timer::uptime,
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    memory::{
        shared_anon::SharedAnon,
        uaccess::{UserCopyable, copy_from_user, copy_from_user_slice, validate_user_buf},
    },
    process::fd_table::{Fd, FdFlags},
    sched::{current_work, syscall_ctx::ProcessCtx},
    sync::SpinLock,
};

const MAX_TRACE_RECORDS: usize = 1024;
const PERF_EVENT_ATTR_MIN_SIZE: usize = 64;
const PERF_FLAG_FD_CLOEXEC: usize = 1 << 3;
const PERF_ALLOWED_FLAGS: usize = 0x0F;

const PERF_EVENT_IOC_ENABLE: usize = 0x2400;
const PERF_EVENT_IOC_DISABLE: usize = 0x2401;
const PERF_EVENT_IOC_RESET: usize = 0x2403;

static SCHED_HIST: LatencyHist = LatencyHist::new();
static SYSCALL_HIST: LatencyHist = LatencyHist::new();
static VFS_HIST: LatencyHist = LatencyHist::new();
static PERF_SAMPLE_RING: PerfRingBuf<4096> = PerfRingBuf::new();
static TRACE_SEQ: AtomicU64 = AtomicU64::new(1);
static TRACE_LOG: SpinLock<VecDeque<TraceRecord>> = SpinLock::new(VecDeque::new());

/// Records a scheduler wake/switch latency sample (ns) in `O(1)`.
#[inline]
pub fn record_sched_latency_ns(ns: u64, pid: u32) {
    SCHED_HIST.record(ns);
    record_trace_event(TraceEventKind::SchedSwitch, 0, pid, ns, 0);
}

/// Records a syscall dispatch latency sample (ns) in `O(1)`.
#[inline]
pub fn record_syscall_latency_ns(ns: u64) {
    SYSCALL_HIST.record(ns);
}

/// Records a VFS read/write latency sample (ns) in `O(1)`.
#[inline]
pub fn record_vfs_latency_ns(ns: u64) {
    VFS_HIST.record(ns);
}

/// Appends one `MOSSTRC1` trace event record into the bounded kernel trace log.
pub fn record_trace_event(kind: TraceEventKind, flags: u8, pid: u32, arg0: u64, arg1: u64) {
    let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts_ns = uptime().as_nanos() as u64;
    let cpu = crate::kernel::cpu_id::CpuId::this().value() as u16;
    let rec = TraceRecord {
        seq,
        timestamp_ns: ts_ns,
        cpu,
        kind,
        flags,
        pid,
        arg0,
        arg1,
    };
    let mut log = TRACE_LOG.lock_save_irq();
    if log.len() >= MAX_TRACE_RECORDS {
        log.pop_front();
    }
    log.push_back(rec);
}

/// Probes Zen 5 `PerfMonV2` (`CPUID 0x8000_0022`) and `IBS` (`CPUID 0x8000_001B`)
/// capabilities on x86_64 (returning defaults on other targets).
pub fn detect_pmu_caps() -> (PerfMonV2Capabilities, IbsCapabilities) {
    #[cfg(target_arch = "x86_64")]
    {
        let pm = crate::arch::x86_64::cpu_ops::cpuid(CPUID_AMD_PERFMON_V2, 0);
        let ibs = crate::arch::x86_64::cpu_ops::cpuid(CPUID_AMD_IBS, 0);
        (
            PerfMonV2Capabilities::from_cpuid(pm.eax, pm.ebx, pm.ecx, pm.edx),
            IbsCapabilities::from_cpuid_eax(ibs.eax),
        )
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        (PerfMonV2Capabilities::default(), IbsCapabilities::default())
    }
}

/// Serializes buffered kernel telemetry into a valid `MOSSTRC1` `.mosstrace` blob.
pub fn export_moss_trace_bytes() -> Vec<u8> {
    let snapshot: Vec<TraceRecord> = {
        let log = TRACE_LOG.lock_save_irq();
        if log.is_empty() {
            alloc::vec![TraceRecord {
                seq: 0,
                timestamp_ns: uptime().as_nanos() as u64,
                cpu: 0,
                kind: TraceEventKind::BranchCheckpoint,
                flags: 0,
                pid: 1,
                arg0: SYSCALL_HIST.snapshot().count(),
                arg1: VFS_HIST.snapshot().count(),
            }]
        } else {
            log.iter().copied().collect()
        }
    };
    let mut out = Vec::with_capacity(TRACE_MAGIC.len() + snapshot.len() * TRACE_RECORD_LEN);
    out.extend_from_slice(&TRACE_MAGIC);
    let mut enc = [0u8; TRACE_RECORD_LEN];
    for rec in &snapshot {
        rec.encode_le(&mut enc);
        out.extend_from_slice(&enc);
    }
    out
}

/// Encodes buffered `MOSSTRC1` trace (`Ch1`) and `libkernel-perf` telemetry
/// (`Ch2`) into a concatenated `moss-wire` COBS + CRC32 stream for `/proc/moss_wire`.
pub fn export_moss_wire_bytes() -> Vec<u8> {
    let trace = export_moss_trace_bytes();
    let perf_txt = export_moss_perf_text();
    let mut out = Vec::new();
    let mut seq = 1u32;

    for chunk in trace.chunks(MAX_PAYLOAD_LEN) {
        if let Ok(frame) = encode_frame_alloc(WireChannel::Telemetry, 0, seq, chunk) {
            out.extend_from_slice(&frame);
            seq = seq.wrapping_add(1);
        }
    }
    for chunk in perf_txt.as_bytes().chunks(MAX_PAYLOAD_LEN) {
        if let Ok(frame) = encode_frame_alloc(WireChannel::GdbRsp, 0, seq, chunk) {
            out.extend_from_slice(&frame);
            seq = seq.wrapping_add(1);
        }
    }
    out
}

/// Formats `O(1)` latency histograms + PMU capability summary for `/proc/moss_perf`.
pub fn export_moss_perf_text() -> String {
    let (pmu, ibs) = detect_pmu_caps();
    let sc = SYSCALL_HIST.snapshot();
    let vfs = VFS_HIST.snapshot();
    let sch = SCHED_HIST.snapshot();
    format!(
        "pmu: perfmon_v2={} core_pmc={} lbr_v2={} lbr_depth={} ibs_valid={} ibs_l3_miss={}\n\
syscall: count={} p50_ns={} p95_ns={} p99_ns={} max_ns={}\n\
vfs:     count={} p50_ns={} p95_ns={} p99_ns={} max_ns={}\n\
sched:   count={} p50_ns={} p95_ns={} p99_ns={} max_ns={}\n\
ring:    capacity={} len={} dropped={}\n",
        pmu.perfmon_v2,
        pmu.num_core_pmc,
        pmu.lbr_v2,
        pmu.lbr_stack_size,
        ibs.feature_flags_valid,
        ibs.l3_miss_only,
        sc.count(),
        sc.percentile_ppm(500_000),
        sc.percentile_ppm(950_000),
        sc.percentile_ppm(990_000),
        sc.max(),
        vfs.count(),
        vfs.percentile_ppm(500_000),
        vfs.percentile_ppm(950_000),
        vfs.percentile_ppm(990_000),
        vfs.max(),
        sch.count(),
        sch.percentile_ppm(500_000),
        sch.percentile_ppm(950_000),
        sch.percentile_ppm(990_000),
        sch.max(),
        PERF_SAMPLE_RING.capacity(),
        PERF_SAMPLE_RING.len(),
        PERF_SAMPLE_RING.dropped_records(),
    )
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct UserU32(u32);
// SAFETY: `u32` is a plain POD integer.
unsafe impl UserCopyable for UserU32 {}

struct PerfEventFileOps {
    attr: PerfEventAttr,
    enabled: AtomicBool,
    base_value: AtomicU64,
    accumulated: AtomicU64,
    start_ns: AtomicU64,
    mmap_page: Arc<SharedAnon>,
}

impl PerfEventFileOps {
    fn new(attr: PerfEventAttr) -> Self {
        let disabled = (attr.flags & 1) != 0;
        let mmap_page = Arc::new(SharedAnon::new());
        mmap_page.truncate(PAGE_SIZE);

        let (pmu, _) = detect_pmu_caps();
        let page = PerfEventMmapPage {
            data_offset: PAGE_SIZE as u64,
            pmc_width: if pmu.perfmon_v2 { 48 } else { 0 },
            index: u32::from(pmu.perfmon_v2),
            ..PerfEventMmapPage::default()
        };
        // SAFETY: `PerfEventMmapPage` is a `#[repr(C)]` POD struct initialized with default bytes.
        let bytes = unsafe {
            core::slice::from_raw_parts(
                (&raw const page) as *const u8,
                size_of::<PerfEventMmapPage>(),
            )
        };
        let _ = mmap_page.write_at(0, bytes);

        let now_ns = uptime().as_nanos() as u64;
        let initial = raw_counter_sample(&attr, now_ns);
        Self {
            attr,
            enabled: AtomicBool::new(!disabled),
            base_value: AtomicU64::new(initial),
            accumulated: AtomicU64::new(0),
            start_ns: AtomicU64::new(now_ns),
            mmap_page,
        }
    }

    fn running_delta(&self) -> u64 {
        let now_ns = uptime().as_nanos() as u64;
        let cur = raw_counter_sample(&self.attr, now_ns);
        let base = self.base_value.load(Ordering::Acquire);
        cur.saturating_sub(base)
    }

    fn current_value(&self) -> u64 {
        let acc = self.accumulated.load(Ordering::Acquire);
        if !self.enabled.load(Ordering::Acquire) {
            return acc;
        }
        acc.saturating_add(self.running_delta())
    }
}

fn raw_counter_sample(attr: &PerfEventAttr, now_ns: u64) -> u64 {
    match attr.kind {
        x if x == PerfTypeId::Software as u32 => match attr.config {
            // PERF_COUNT_SW_CPU_CLOCK / TASK_CLOCK
            0 | 1 => now_ns,
            // Context switches / page faults / migrations approximated from telemetry
            3 | 2 => SYSCALL_HIST.snapshot().count().saturating_add(1),
            _ => VFS_HIST.snapshot().count().saturating_add(now_ns & 0xFF),
        },
        _ => {
            #[cfg(target_arch = "x86_64")]
            {
                // Monotonic cycle-scale fallback when HW PMU counters aren't virtualized.
                let ts = now_ns;
                match attr.config {
                    // Instructions / branches / cache misses proportional to cycle progress
                    1 => ts.saturating_mul(2),
                    _ => ts,
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                now_ns
            }
        }
    }
}

#[async_trait]
impl FileOps for PerfEventFileOps {
    async fn readat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        if count < size_of::<u64>() {
            return Err(KernelError::InvalidValue);
        }
        let val = self.current_value();
        let _ =
            PERF_SAMPLE_RING.try_push_record(PerfRecordType::Read as u32, 0, &val.to_le_bytes());
        let bytes = val.to_le_bytes();
        crate::memory::uaccess::copy_to_user_slice(&bytes, buf).await?;
        Ok(size_of::<u64>())
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn core::future::Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    fn mmap_shared(&mut self, offset: u64, len: usize) -> Option<Result<(Arc<SharedAnon>, u64)>> {
        if offset != 0 || len == 0 || len > PAGE_SIZE {
            return Some(Err(KernelError::InvalidValue));
        }
        Some(Ok((self.mmap_page.clone(), 0)))
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, _argp: usize) -> Result<usize> {
        let now_ns = uptime().as_nanos() as u64;
        match request {
            PERF_EVENT_IOC_ENABLE => {
                if !self.enabled.swap(true, Ordering::AcqRel) {
                    let cur = raw_counter_sample(&self.attr, now_ns);
                    self.base_value.store(cur, Ordering::Release);
                    self.start_ns.store(now_ns, Ordering::Release);
                }
                Ok(0)
            }
            PERF_EVENT_IOC_DISABLE => {
                if self.enabled.swap(false, Ordering::AcqRel) {
                    let delta = self.running_delta();
                    self.accumulated.fetch_add(delta, Ordering::AcqRel);
                }
                Ok(0)
            }
            PERF_EVENT_IOC_RESET => {
                self.accumulated.store(0, Ordering::Release);
                let cur = raw_counter_sample(&self.attr, now_ns);
                self.base_value.store(cur, Ordering::Release);
                self.start_ns.store(now_ns, Ordering::Release);
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
    }
}

pub async fn sys_perf_event_open(
    ctx: &ProcessCtx,
    attr_ptr: TUA<PerfEventAttr>,
    pid: i32,
    cpu: i32,
    group_fd: i32,
    flags: usize,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    if (flags & !PERF_ALLOWED_FLAGS) != 0 || pid < -1 || cpu < -1 {
        return Err(KernelError::InvalidValue);
    }
    if pid == -1 && cpu == -1 {
        return Err(KernelError::InvalidValue);
    }
    {
        use libkernel::proc::caps::CapabilitiesFlags;
        let caller = current_work();
        if pid == -1 {
            let creds = caller.creds.lock_save_irq();
            let caller_euid: u32 = creds.euid().into();
            let permitted = caller_euid == 0
                || creds.caps().is_capable(CapabilitiesFlags::CAP_PERFMON)
                || creds.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN);
            if !permitted {
                return Err(KernelError::NotPermitted);
            }
        } else if pid > 0 {
            let target = crate::process::find_task_by_tid(crate::process::Tid::from_pid_t(pid))
                .ok_or(KernelError::NoProcess)?;
            crate::process::ptrace::check_ptrace_or_vm_access(
                &caller,
                &target,
                libkernel_security::ptrace::PtraceMode::Read,
            )?;
        }
    }
    if group_fd != -1 {
        let _ = ctx
            .shared()
            .fd_table
            .lock_save_irq()
            .get(Fd(group_fd))
            .ok_or(KernelError::BadFd)?;
    }

    validate_user_buf(attr_ptr.to_untyped(), PERF_EVENT_ATTR_MIN_SIZE)?;
    let size_ptr =
        TUA::<UserU32>::from_value(attr_ptr.value().checked_add(4).ok_or(KernelError::Fault)?);
    let raw_size = copy_from_user(size_ptr).await?.0;
    let user_size = if raw_size == 0 {
        PERF_EVENT_ATTR_MIN_SIZE
    } else {
        raw_size as usize
    };
    if !(PERF_EVENT_ATTR_MIN_SIZE..=(PAGE_SIZE / 2)).contains(&user_size) {
        return Err(KernelError::InvalidValue);
    }

    let copy_len = user_size.min(size_of::<PerfEventAttr>());
    validate_user_buf(attr_ptr.to_untyped(), copy_len)?;
    // SAFETY: `PerfEventAttr` is `#[repr(C)]` plain POD data and zeroed before copying `copy_len` bytes.
    let mut attr: PerfEventAttr = unsafe { zeroed() };
    // SAFETY: `attr` points to `size_of::<PerfEventAttr>()` writable bytes and `copy_len <= size_of::<PerfEventAttr>()`.
    let dst_slice =
        unsafe { core::slice::from_raw_parts_mut((&raw mut attr) as *mut u8, copy_len) };
    copy_from_user_slice(attr_ptr.to_untyped(), dst_slice).await?;
    attr.size = (user_size as u32).clamp(PERF_ATTR_SIZE_VER5, PERF_ATTR_SIZE_VER8);
    attr.validate().map_err(|_| KernelError::InvalidValue)?;
    if attr.kind > PerfTypeId::Breakpoint as u32 {
        return Err(KernelError::NotSupported);
    }

    let file = Arc::new(OpenFile::new(
        Box::new(PerfEventFileOps::new(attr)),
        OpenFlags::O_RDWR | OpenFlags::O_CLOEXEC,
    ));
    let fd_flags = if (flags & PERF_FLAG_FD_CLOEXEC) != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    let fd = current_work()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, fd_flags)?;
    let _ = Duration::from_nanos(0);
    Ok(fd.as_raw() as usize)
}
