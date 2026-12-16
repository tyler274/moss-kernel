//! `.mosstrace` binary event records and `WriteIndex` reverse-watchpoint
//! query index (`M7.7a` / `M7.7e`).

use alloc::vec::Vec;

/// `.mosstrace` file/stream header magic (`b"MOSSTRC1"`).
pub const TRACE_MAGIC: [u8; 8] = *b"MOSSTRC1";
/// Fixed little-endian byte size of one serialized [`TraceRecord`].
pub const TRACE_RECORD_LEN: usize = 40;

/// Kind of kernel execution or subsystem event recorded in `.mosstrace`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TraceEventKind {
    /// Context switch between tasks/threads.
    SchedSwitch = 1,
    /// EDF / RT deadline admission decision.
    DeadlineAdmit = 2,
    /// Priority-inheritance mutex boost/unboost.
    PiBoost = 3,
    /// Safe fault recovery / `SafeResumeCheckpoint` event.
    FaultRecover = 4,
    /// Interrupt entry or exit.
    IrqEnterExit = 5,
    /// ZFS ZIO pipeline stage transition.
    ZioStage = 6,
    /// Deterministic branch/execution checkpoint for time-travel replay.
    BranchCheckpoint = 7,
}

impl TraceEventKind {
    /// Decodes a raw event kind byte.
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::SchedSwitch),
            2 => Some(Self::DeadlineAdmit),
            3 => Some(Self::PiBoost),
            4 => Some(Self::FaultRecover),
            5 => Some(Self::IrqEnterExit),
            6 => Some(Self::ZioStage),
            7 => Some(Self::BranchCheckpoint),
            _ => None,
        }
    }
}

/// Errors produced by `.mosstrace` decoding or [`WriteIndex`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceError {
    /// Input slice was shorter than [`TRACE_RECORD_LEN`].
    Truncated,
    /// Event kind byte did not match any [`TraceEventKind`].
    UnknownEventKind,
    /// Write entry had an invalid access width (must be 1, 2, 4, or 8 bytes).
    InvalidWidth,
    /// Duplicate `(addr, seq)` or `(cpu, reg, seq)` entry.
    DuplicateSeq,
}

/// Fixed 40-byte `.mosstrace` binary event record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceRecord {
    /// Monotonic global trace sequence number.
    pub seq: u64,
    /// Monotonic timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Logical CPU ID.
    pub cpu: u16,
    /// Event classification.
    pub kind: TraceEventKind,
    /// Event-specific flags.
    pub flags: u8,
    /// Process / task identifier.
    pub pid: u32,
    /// First event-specific payload word.
    pub arg0: u64,
    /// Second event-specific payload word.
    pub arg1: u64,
}

impl TraceRecord {
    /// Serializes this record into a 40-byte little-endian buffer.
    pub fn encode_le(&self, dst: &mut [u8; TRACE_RECORD_LEN]) {
        dst[0..8].copy_from_slice(&self.seq.to_le_bytes());
        dst[8..16].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        dst[16..18].copy_from_slice(&self.cpu.to_le_bytes());
        dst[18] = self.kind as u8;
        dst[19] = self.flags;
        dst[20..24].copy_from_slice(&self.pid.to_le_bytes());
        dst[24..32].copy_from_slice(&self.arg0.to_le_bytes());
        dst[32..40].copy_from_slice(&self.arg1.to_le_bytes());
    }

    /// Decodes a 40-byte little-endian `.mosstrace` record.
    pub fn decode_le(src: &[u8]) -> Result<Self, TraceError> {
        if src.len() < TRACE_RECORD_LEN {
            return Err(TraceError::Truncated);
        }
        let kind = TraceEventKind::from_u8(src[18]).ok_or(TraceError::UnknownEventKind)?;
        Ok(Self {
            seq: u64::from_le_bytes(src[0..8].try_into().expect("8-byte seq")),
            timestamp_ns: u64::from_le_bytes(src[8..16].try_into().expect("8-byte ts")),
            cpu: u16::from_le_bytes([src[16], src[17]]),
            kind,
            flags: src[19],
            pid: u32::from_le_bytes([src[20], src[21], src[22], src[23]]),
            arg0: u64::from_le_bytes(src[24..32].try_into().expect("8-byte arg0")),
            arg1: u64::from_le_bytes(src[32..40].try_into().expect("8-byte arg1")),
        })
    }
}

/// Recorded memory write indexed by `(addr, seq)` for reverse-watchpoint queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemWriteEntry {
    /// Written virtual/physical address.
    pub addr: u64,
    /// Trace sequence number at which the write occurred.
    pub seq: u64,
    /// Value written (zero-extended if `size < 8`).
    pub val: u64,
    /// Write width in bytes (`1`, `2`, `4`, or `8`).
    pub size: u8,
    /// CPU that performed the write.
    pub cpu: u16,
}

/// Recorded register write indexed by `(cpu, reg, seq)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegWriteEntry {
    /// CPU identifier.
    pub cpu: u16,
    /// Architecture register index.
    pub reg: u16,
    /// Trace sequence number at which the write occurred.
    pub seq: u64,
    /// New register value.
    pub val: u64,
}

/// Sorted binary-search index answering *"Who last wrote `addr` (or `(cpu, reg)`)
/// at or before `seq`?"* in `O(log N)` time inside `#![no_std]` + `alloc`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WriteIndex {
    mem_writes: Vec<MemWriteEntry>,
    reg_writes: Vec<RegWriteEntry>,
}

impl WriteIndex {
    /// Creates an empty [`WriteIndex`].
    pub const fn new() -> Self {
        Self {
            mem_writes: Vec::new(),
            reg_writes: Vec::new(),
        }
    }

    /// Returns the number of indexed memory writes.
    pub fn mem_len(&self) -> usize {
        self.mem_writes.len()
    }

    /// Returns the number of indexed register writes.
    pub fn reg_len(&self) -> usize {
        self.reg_writes.len()
    }

    /// Inserts a memory write entry, maintaining `(addr, seq)` sorted order.
    pub fn record_mem_write(&mut self, entry: MemWriteEntry) -> Result<(), TraceError> {
        if !matches!(entry.size, 1 | 2 | 4 | 8) {
            return Err(TraceError::InvalidWidth);
        }
        let pos = self
            .mem_writes
            .partition_point(|e| (e.addr, e.seq) < (entry.addr, entry.seq));
        if let Some(existing) = self.mem_writes.get(pos)
            && existing.addr == entry.addr
            && existing.seq == entry.seq
        {
            return Err(TraceError::DuplicateSeq);
        }
        self.mem_writes.insert(pos, entry);
        Ok(())
    }

    /// Inserts a register write entry, maintaining `(cpu, reg, seq)` sorted order.
    pub fn record_reg_write(&mut self, entry: RegWriteEntry) -> Result<(), TraceError> {
        let pos = self
            .reg_writes
            .partition_point(|e| (e.cpu, e.reg, e.seq) < (entry.cpu, entry.reg, entry.seq));
        if let Some(existing) = self.reg_writes.get(pos)
            && existing.cpu == entry.cpu
            && existing.reg == entry.reg
            && existing.seq == entry.seq
        {
            return Err(TraceError::DuplicateSeq);
        }
        self.reg_writes.insert(pos, entry);
        Ok(())
    }

    /// Binary-searches for the latest memory write to `addr` with `seq <= at_or_before_seq`.
    pub fn last_mem_write(&self, addr: u64, at_or_before_seq: u64) -> Option<&MemWriteEntry> {
        let idx = self
            .mem_writes
            .partition_point(|e| (e.addr, e.seq) <= (addr, at_or_before_seq));
        if idx == 0 {
            return None;
        }
        let candidate = &self.mem_writes[idx - 1];
        if candidate.addr == addr {
            Some(candidate)
        } else {
            None
        }
    }

    /// Binary-searches for the latest write to `(cpu, reg)` with `seq <= at_or_before_seq`.
    pub fn last_reg_write(
        &self,
        cpu: u16,
        reg: u16,
        at_or_before_seq: u64,
    ) -> Option<&RegWriteEntry> {
        let idx = self
            .reg_writes
            .partition_point(|e| (e.cpu, e.reg, e.seq) <= (cpu, reg, at_or_before_seq));
        if idx == 0 {
            return None;
        }
        let candidate = &self.reg_writes[idx - 1];
        if candidate.cpu == cpu && candidate.reg == reg {
            Some(candidate)
        } else {
            None
        }
    }
}
