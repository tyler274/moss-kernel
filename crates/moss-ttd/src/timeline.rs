//! TimeMachine `EventAnalyzer`, Chrome/Perfetto JSON exporter, and folded-stack
//! exporter for `.mosstrace` streams (`M7.7e` / `RT-M7`).

use crate::replay::{CHECKPOINT_FLAG_MEM_WRITE, CHECKPOINT_FLAG_REG_WRITE, TraceStream};
use libkernel_ttd::trace::TraceEventKind;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Aggregate timeline telemetry computed by [`EventAnalyzer`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimelineSummary {
    /// Total `.mosstrace` records analyzed.
    pub total_records: usize,
    /// `SchedSwitch` count.
    pub sched_switches: usize,
    /// `DeadlineAdmit` count.
    pub deadline_admits: usize,
    /// `PiBoost` count.
    pub pi_boosts: usize,
    /// `FaultRecover` count.
    pub fault_recovers: usize,
    /// `IrqEnterExit` count.
    pub irq_events: usize,
    /// `ZioStage` count.
    pub zio_stages: usize,
    /// Execution checkpoint count (`BranchCheckpoint`, `flags == 0`).
    pub checkpoints: usize,
    /// Memory write record count.
    pub mem_writes: usize,
    /// Register write record count.
    pub reg_writes: usize,
    /// Total span from earliest to latest timestamp in nanoseconds.
    pub duration_ns: u64,
}

/// Analyzer over a [`TraceStream`] producing summaries, Perfetto JSON, and
/// folded stack profiles.
pub struct EventAnalyzer;

impl EventAnalyzer {
    /// Computes aggregate event counts and trace duration over `stream`.
    pub fn summarize(stream: &TraceStream) -> TimelineSummary {
        let recs = stream.records();
        let mut s = TimelineSummary {
            total_records: recs.len(),
            ..TimelineSummary::default()
        };
        if let (Some(first), Some(last)) = (recs.first(), recs.last()) {
            s.duration_ns = last.timestamp_ns.saturating_sub(first.timestamp_ns);
        }
        for r in recs {
            match r.kind {
                TraceEventKind::SchedSwitch => s.sched_switches += 1,
                TraceEventKind::DeadlineAdmit => s.deadline_admits += 1,
                TraceEventKind::PiBoost => s.pi_boosts += 1,
                TraceEventKind::FaultRecover => s.fault_recovers += 1,
                TraceEventKind::IrqEnterExit => s.irq_events += 1,
                TraceEventKind::ZioStage => s.zio_stages += 1,
                TraceEventKind::BranchCheckpoint => {
                    if r.flags == CHECKPOINT_FLAG_MEM_WRITE {
                        s.mem_writes += 1;
                    } else if r.flags == CHECKPOINT_FLAG_REG_WRITE {
                        s.reg_writes += 1;
                    } else {
                        s.checkpoints += 1;
                    }
                }
            }
        }
        s
    }
}

/// Exports `stream` as Chrome/Perfetto Trace Event JSON (`B`/`E`/`X`/`i` +
/// `process_name`/`thread_name` metadata).
pub fn export_perfetto_json(stream: &TraceStream) -> String {
    let recs = stream.records();
    let mut pids = BTreeSet::new();
    let mut threads = BTreeSet::new();
    for r in recs {
        pids.insert(r.pid);
        threads.insert((r.pid, r.cpu));
    }

    let mut out = String::from("{\"traceEvents\":[");
    let mut first = true;

    for pid in pids {
        if !first {
            out.push(',');
        }
        first = false;
        let pname = if pid == 0 {
            String::from("moss-kernel")
        } else {
            format!("task-{pid}")
        };
        let _ = write!(
            out,
            "{{\"name\":\"process_name\",\"ph\":\"M\",\"pid\":{pid},\"args\":{{\"name\":\"{pname}\"}}}}"
        );
    }

    for (pid, cpu) in threads {
        if !first {
            out.push(',');
        }
        first = false;
        let _ = write!(
            out,
            "{{\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":{pid},\"tid\":{cpu},\"args\":{{\"name\":\"cpu-{cpu}\"}}}}"
        );
    }

    for r in recs {
        if !first {
            out.push(',');
        }
        first = false;
        let ts_us = r.timestamp_ns as f64 / 1000.0;
        let pid = r.pid;
        let tid = r.cpu;
        let seq = r.seq;

        match r.kind {
            TraceEventKind::SchedSwitch => {
                let _ = write!(
                    out,
                    "{{\"name\":\"sched_switch\",\"cat\":\"sched\",\"ph\":\"i\",\"s\":\"t\",\"ts\":{ts_us:.3},\"pid\":{pid},\"tid\":{tid},\"args\":{{\"seq\":{seq},\"prev\":{},\"next\":{}}}}}",
                    r.arg0, r.arg1
                );
            }
            TraceEventKind::DeadlineAdmit => {
                let _ = write!(
                    out,
                    "{{\"name\":\"deadline_admit\",\"cat\":\"rt\",\"ph\":\"i\",\"s\":\"t\",\"ts\":{ts_us:.3},\"pid\":{pid},\"tid\":{tid},\"args\":{{\"seq\":{seq},\"period_ns\":{},\"runtime_ns\":{}}}}}",
                    r.arg0, r.arg1
                );
            }
            TraceEventKind::PiBoost => {
                let _ = write!(
                    out,
                    "{{\"name\":\"pi_boost\",\"cat\":\"sync\",\"ph\":\"i\",\"s\":\"t\",\"ts\":{ts_us:.3},\"pid\":{pid},\"tid\":{tid},\"args\":{{\"seq\":{seq},\"lock\":{},\"prio\":{}}}}}",
                    r.arg0, r.arg1
                );
            }
            TraceEventKind::FaultRecover => {
                let _ = write!(
                    out,
                    "{{\"name\":\"fault_recover\",\"cat\":\"rt\",\"ph\":\"i\",\"s\":\"p\",\"ts\":{ts_us:.3},\"pid\":{pid},\"tid\":{tid},\"args\":{{\"seq\":{seq},\"vector\":{},\"fault_addr\":\"0x{:x}\"}}}}",
                    r.arg0, r.arg1
                );
            }
            TraceEventKind::IrqEnterExit => {
                let ph = if (r.flags & 1) == 0 { "B" } else { "E" };
                let _ = write!(
                    out,
                    "{{\"name\":\"irq\",\"cat\":\"irq\",\"ph\":\"{ph}\",\"ts\":{ts_us:.3},\"pid\":{pid},\"tid\":{tid},\"args\":{{\"seq\":{seq},\"irq\":{}}}}}",
                    r.arg0
                );
            }
            TraceEventKind::ZioStage => {
                let _ = write!(
                    out,
                    "{{\"name\":\"zio_stage\",\"cat\":\"zfs\",\"ph\":\"i\",\"s\":\"t\",\"ts\":{ts_us:.3},\"pid\":{pid},\"tid\":{tid},\"args\":{{\"seq\":{seq},\"txg\":{},\"stage\":{}}}}}",
                    r.arg0, r.arg1
                );
            }
            TraceEventKind::BranchCheckpoint => {
                if r.flags == CHECKPOINT_FLAG_MEM_WRITE {
                    let _ = write!(
                        out,
                        "{{\"name\":\"mem_write\",\"cat\":\"ttd\",\"ph\":\"i\",\"s\":\"t\",\"ts\":{ts_us:.3},\"pid\":{pid},\"tid\":{tid},\"args\":{{\"seq\":{seq},\"addr\":\"0x{:x}\",\"val\":\"0x{:x}\"}}}}",
                        r.arg0, r.arg1
                    );
                } else if r.flags == CHECKPOINT_FLAG_REG_WRITE {
                    let _ = write!(
                        out,
                        "{{\"name\":\"reg_write\",\"cat\":\"ttd\",\"ph\":\"i\",\"s\":\"t\",\"ts\":{ts_us:.3},\"pid\":{pid},\"tid\":{tid},\"args\":{{\"seq\":{seq},\"reg\":{},\"val\":\"0x{:x}\"}}}}",
                        r.arg0, r.arg1
                    );
                } else {
                    let _ = write!(
                        out,
                        "{{\"name\":\"checkpoint\",\"cat\":\"ttd\",\"ph\":\"i\",\"s\":\"t\",\"ts\":{ts_us:.3},\"pid\":{pid},\"tid\":{tid},\"args\":{{\"seq\":{seq},\"rip\":\"0x{:x}\",\"sp\":\"0x{:x}\"}}}}",
                        r.arg0, r.arg1
                    );
                }
            }
        }
    }

    out.push_str("],\"displayTimeUnit\":\"ns\"}");
    out
}

/// Exports `stream` as deterministic FlameGraph folded stacks (`stack count\n`).
pub fn export_folded_stacks(stream: &TraceStream) -> String {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for r in stream.records() {
        let leaf = match r.kind {
            TraceEventKind::SchedSwitch => String::from("sched_switch"),
            TraceEventKind::DeadlineAdmit => String::from("deadline_admit"),
            TraceEventKind::PiBoost => String::from("pi_boost"),
            TraceEventKind::FaultRecover => format!("fault_recover;vec_{}", r.arg0),
            TraceEventKind::IrqEnterExit => format!("irq;vec_{}", r.arg0),
            TraceEventKind::ZioStage => format!("zfs;zio_stage_{}", r.arg1),
            TraceEventKind::BranchCheckpoint => {
                if r.flags == CHECKPOINT_FLAG_MEM_WRITE {
                    format!("ttd;mem_write;0x{:x}", r.arg0)
                } else if r.flags == CHECKPOINT_FLAG_REG_WRITE {
                    format!("ttd;reg_write;r{}", r.arg0)
                } else {
                    format!("ttd;checkpoint;0x{:x}", r.arg0)
                }
            }
        };
        let key = format!("cpu{};pid{};{leaf}", r.cpu, r.pid);
        *counts.entry(key).or_insert(0) += 1;
    }

    let mut out = String::new();
    for (stack, count) in counts {
        let _ = writeln!(out, "{stack} {count}");
    }
    out
}
