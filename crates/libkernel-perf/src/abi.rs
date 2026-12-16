//! Linux `perf_event_open(2)` `#[repr(C)]` UAPI descriptors and sample layouts.

use crate::PerfError;
use bitflags::bitflags;
use core::mem::size_of;

/// Linux `PERF_ATTR_SIZE_VER5` (`112` bytes, adds `aux_watermark`/`sample_max_stack`).
pub const PERF_ATTR_SIZE_VER5: u32 = 112;
/// Linux `PERF_ATTR_SIZE_VER8` (`136` bytes).
pub const PERF_ATTR_SIZE_VER8: u32 = 136;

/// Event type field (`perf_event_attr.type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum PerfTypeId {
    /// Architectural hardware event (`PERF_TYPE_HARDWARE`).
    Hardware = 0,
    /// Kernel software event (`PERF_TYPE_SOFTWARE`).
    Software = 1,
    /// Kernel tracepoint (`PERF_TYPE_TRACEPOINT`).
    Tracepoint = 2,
    /// Hardware cache event (`PERF_TYPE_HW_CACHE`).
    HwCache = 3,
    /// Raw PMU event encoding (`PERF_TYPE_RAW`).
    Raw = 4,
    /// Hardware breakpoint (`PERF_TYPE_BREAKPOINT`).
    Breakpoint = 5,
}

bitflags! {
    /// Sample payload fields requested in `perf_event_attr.sample_type`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PerfSampleFormat: u64 {
        /// Instruction pointer (`PERF_SAMPLE_IP`).
        const IP = 1 << 0;
        /// Process/thread ID (`PERF_SAMPLE_TID`).
        const TID = 1 << 1;
        /// Timestamp (`PERF_SAMPLE_TIME`).
        const TIME = 1 << 2;
        /// Effective address (`PERF_SAMPLE_ADDR`).
        const ADDR = 1 << 3;
        /// Counter read format (`PERF_SAMPLE_READ`).
        const READ = 1 << 4;
        /// Callchain frames (`PERF_SAMPLE_CALLCHAIN`).
        const CALLCHAIN = 1 << 5;
        /// Sample ID (`PERF_SAMPLE_ID`).
        const ID = 1 << 6;
        /// CPU index (`PERF_SAMPLE_CPU`).
        const CPU = 1 << 7;
        /// Sample period (`PERF_SAMPLE_PERIOD`).
        const PERIOD = 1 << 8;
        /// Stream ID (`PERF_SAMPLE_STREAM_ID`).
        const STREAM_ID = 1 << 9;
        /// Raw hardware sample (`PERF_SAMPLE_RAW`).
        const RAW = 1 << 10;
        /// LBR branch stack (`PERF_SAMPLE_BRANCH_STACK`).
        const BRANCH_STACK = 1 << 11;
        /// User registers (`PERF_SAMPLE_REGS_USER`).
        const REGS_USER = 1 << 12;
        /// User stack dump (`PERF_SAMPLE_STACK_USER`).
        const STACK_USER = 1 << 13;
        /// Sample weight (`PERF_SAMPLE_WEIGHT`).
        const WEIGHT = 1 << 14;
        /// Data source encoding (`PERF_SAMPLE_DATA_SRC`).
        const DATA_SRC = 1 << 15;
        /// Physical address (`PERF_SAMPLE_PHYS_ADDR`).
        const PHYS_ADDR = 1 << 19;
    }
}

/// Record type values stored in `PerfEventHeader.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum PerfRecordType {
    /// Executable mmap record (`PERF_RECORD_MMAP`).
    Mmap = 1,
    /// Lost-samples marker (`PERF_RECORD_LOST`).
    Lost = 2,
    /// Task comm change (`PERF_RECORD_COMM`).
    Comm = 3,
    /// Task exit (`PERF_RECORD_EXIT`).
    Exit = 4,
    /// PMI throttle (`PERF_RECORD_THROTTLE`).
    Throttle = 5,
    /// PMI unthrottle (`PERF_RECORD_UNTHROTTLE`).
    Unthrottle = 6,
    /// Task fork (`PERF_RECORD_FORK`).
    Fork = 7,
    /// Counter read (`PERF_RECORD_READ`).
    Read = 8,
    /// Sample record (`PERF_RECORD_SAMPLE`).
    Sample = 9,
    /// Extended mmap2 record (`PERF_RECORD_MMAP2`).
    Mmap2 = 10,
}

/// Linux `struct perf_event_attr` (`PERF_ATTR_SIZE_VER8`, 136 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct PerfEventAttr {
    /// Event type (`PerfTypeId`).
    pub kind: u32,
    /// Struct size in bytes (`PERF_ATTR_SIZE_VER5..=PERF_ATTR_SIZE_VER8`).
    pub size: u32,
    /// Type-specific event configuration.
    pub config: u64,
    /// Sample period or frequency (`sample_freq`).
    pub sample_period: u64,
    /// Bitmask of `PerfSampleFormat` fields.
    pub sample_type: u64,
    /// Bitmask of `read_format` fields.
    pub read_format: u64,
    /// Packed boolean configuration flags (disabled, inherit, freq, exclude_kernel, ...).
    pub flags: u64,
    /// Wakeup events or watermark threshold.
    pub wakeup_events: u32,
    /// Hardware breakpoint type.
    pub bp_type: u32,
    /// Breakpoint address or `config1`.
    pub config1: u64,
    /// Breakpoint length or `config2`.
    pub config2: u64,
    /// Branch sample type bitmask.
    pub branch_sample_type: u64,
    /// User register mask.
    pub sample_regs_user: u64,
    /// User stack dump size in bytes.
    pub sample_stack_user: u32,
    /// Clock ID used for timestamps.
    pub clockid: i32,
    /// Interrupt register mask.
    pub sample_regs_intr: u64,
    /// AUX buffer watermark.
    pub aux_watermark: u32,
    /// Maximum number of stack frames in callchains.
    pub sample_max_stack: u16,
    /// Reserved alignment field.
    pub reserved_2: u16,
    /// AUX sample size.
    pub aux_sample_size: u32,
    /// Reserved (`sig_data` low padding).
    pub reserved_3: u32,
    /// User-supplied `SIGTRAP` data.
    pub sig_data: u64,
    /// Extension configuration (`config3`).
    pub config3: u64,
}

const _: () = assert!(size_of::<PerfEventAttr>() == PERF_ATTR_SIZE_VER8 as usize);

impl Default for PerfEventAttr {
    fn default() -> Self {
        Self {
            kind: PerfTypeId::Hardware as u32,
            size: PERF_ATTR_SIZE_VER8,
            config: 0,
            sample_period: 0,
            sample_type: 0,
            read_format: 0,
            flags: 0,
            wakeup_events: 0,
            bp_type: 0,
            config1: 0,
            config2: 0,
            branch_sample_type: 0,
            sample_regs_user: 0,
            sample_stack_user: 0,
            clockid: 0,
            sample_regs_intr: 0,
            aux_watermark: 0,
            sample_max_stack: 0,
            reserved_2: 0,
            aux_sample_size: 0,
            reserved_3: 0,
            sig_data: 0,
            config3: 0,
        }
    }
}

impl PerfEventAttr {
    /// Validates attribute struct size and supported `sample_type` flags.
    pub fn validate(&self) -> Result<(), PerfError> {
        if self.size < PERF_ATTR_SIZE_VER5 || self.size > PERF_ATTR_SIZE_VER8 {
            return Err(PerfError::InvalidValue);
        }
        if PerfSampleFormat::from_bits(self.sample_type).is_none() {
            return Err(PerfError::ReservedBitSet);
        }
        Ok(())
    }
}

/// Linux `struct perf_event_mmap_page` metadata header (`1088` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct PerfEventMmapPage {
    /// Version number of this struct (`1`).
    pub version: u32,
    /// Lowest version this is compatible with.
    pub compat_version: u32,
    /// Seqlock counter for user-space `rdpmc` reads.
    pub lock: u32,
    /// Hardware counter index (`0` = disabled).
    pub index: u32,
    /// Value added to hardware `rdpmc` result.
    pub offset: i64,
    /// Total time event was enabled (ns).
    pub time_enabled: u64,
    /// Total time event was running (ns).
    pub time_running: u64,
    /// Capability flags (`cap_user_rdpmc`, `cap_user_time`, ...).
    pub capabilities: u64,
    /// Hardware counter bit width (`48` on Zen 5).
    pub pmc_width: u16,
    /// Fixed-point shift for `time_mult`.
    pub time_shift: u16,
    /// Fixed-point multiplier converting TSC to ns.
    pub time_mult: u32,
    /// TSC offset at counter start.
    pub time_offset: u64,
    /// Zero time offset for monotonic/raw clocks.
    pub time_zero: u64,
    /// Size of mapped `perf_event_mmap_page` header (`1088`).
    pub size: u32,
    /// Reserved padding (`4` bytes).
    pub reserved_1: u32,
    /// Cycles/time offset.
    pub time_cycles: u64,
    /// Cycles mask.
    pub time_mask: u64,
    /// Reserved ABI expansion space (`116 * 8 = 928` bytes).
    pub reserved: [u64; 116],
    /// Monotonic byte offset written by kernel producer.
    pub data_head: u64,
    /// Monotonic byte offset consumed by user space.
    pub data_tail: u64,
    /// Byte offset where ring data begins (`4096`).
    pub data_offset: u64,
    /// Size of the data ring buffer in bytes (power of two).
    pub data_size: u64,
    /// AUX ring head offset.
    pub aux_head: u64,
    /// AUX ring tail offset.
    pub aux_tail: u64,
    /// AUX ring offset.
    pub aux_offset: u64,
    /// AUX ring size.
    pub aux_size: u64,
}

const _: () = assert!(size_of::<PerfEventMmapPage>() == 1088);

impl Default for PerfEventMmapPage {
    fn default() -> Self {
        Self {
            version: 1,
            compat_version: 1,
            lock: 0,
            index: 0,
            offset: 0,
            time_enabled: 0,
            time_running: 0,
            capabilities: 0,
            pmc_width: 48,
            time_shift: 0,
            time_mult: 0,
            time_offset: 0,
            time_zero: 0,
            size: size_of::<Self>() as u32,
            reserved_1: 0,
            time_cycles: 0,
            time_mask: 0,
            reserved: [0; 116],
            data_head: 0,
            data_tail: 0,
            data_offset: 4096,
            data_size: 0,
            aux_head: 0,
            aux_tail: 0,
            aux_offset: 0,
            aux_size: 0,
        }
    }
}

/// Linux `struct perf_event_header` (`8` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct PerfEventHeader {
    /// Record type (`PerfRecordType`).
    pub kind: u32,
    /// Miscellaneous flags (`PERF_RECORD_MISC_*`).
    pub misc: u16,
    /// Total record size in bytes including this 8-byte header.
    pub size: u16,
}

const _: () = assert!(size_of::<PerfEventHeader>() == 8);

impl PerfEventHeader {
    /// Encodes this 8-byte header into little-endian bytes.
    pub const fn to_le_bytes(self) -> [u8; 8] {
        let k = self.kind.to_le_bytes();
        let m = self.misc.to_le_bytes();
        let s = self.size.to_le_bytes();
        [k[0], k[1], k[2], k[3], m[0], m[1], s[0], s[1]]
    }

    /// Decodes an 8-byte little-endian `PerfEventHeader`.
    pub const fn from_le_bytes(bytes: [u8; 8]) -> Self {
        Self {
            kind: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            misc: u16::from_le_bytes([bytes[4], bytes[5]]),
            size: u16::from_le_bytes([bytes[6], bytes[7]]),
        }
    }
}

/// Decoded kernel/user sample payload emitted into `PerfRingBuf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PerfSampleRecord {
    /// Sample instruction pointer.
    pub ip: u64,
    /// Process ID (`tgid`).
    pub pid: u32,
    /// Thread ID (`tid`).
    pub tid: u32,
    /// Monotonic timestamp in nanoseconds.
    pub time_ns: u64,
    /// Sampled CPU core index.
    pub cpu: u32,
    /// Sample weight / latency in cycles or nanoseconds.
    pub weight: u32,
    /// Sample period.
    pub period: u64,
    /// Effective data address (`0` if N/A).
    pub addr: u64,
    /// Physical address (`0` if N/A).
    pub phys_addr: u64,
}

impl PerfSampleRecord {
    /// Encoded payload byte length (`56` bytes).
    pub const ENCODED_LEN: usize = 56;

    /// Encodes the sample into a fixed 56-byte little-endian payload.
    pub const fn to_le_bytes(self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        let ip = self.ip.to_le_bytes();
        let pid = self.pid.to_le_bytes();
        let tid = self.tid.to_le_bytes();
        let time = self.time_ns.to_le_bytes();
        let cpu = self.cpu.to_le_bytes();
        let weight = self.weight.to_le_bytes();
        let period = self.period.to_le_bytes();
        let addr = self.addr.to_le_bytes();
        let phys = self.phys_addr.to_le_bytes();

        let mut i = 0;
        while i < 8 {
            out[i] = ip[i];
            out[16 + i] = time[i];
            out[32 + i] = period[i];
            out[40 + i] = addr[i];
            out[48 + i] = phys[i];
            i += 1;
        }
        let mut j = 0;
        while j < 4 {
            out[8 + j] = pid[j];
            out[12 + j] = tid[j];
            out[24 + j] = cpu[j];
            out[28 + j] = weight[j];
            j += 1;
        }
        out
    }

    /// Decodes a 56-byte little-endian payload produced by `to_le_bytes`.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, PerfError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(PerfError::CorruptRecord);
        }
        Ok(Self {
            ip: u64::from_le_bytes(
                bytes[0..8]
                    .try_into()
                    .map_err(|_| PerfError::CorruptRecord)?,
            ),
            pid: u32::from_le_bytes(
                bytes[8..12]
                    .try_into()
                    .map_err(|_| PerfError::CorruptRecord)?,
            ),
            tid: u32::from_le_bytes(
                bytes[12..16]
                    .try_into()
                    .map_err(|_| PerfError::CorruptRecord)?,
            ),
            time_ns: u64::from_le_bytes(
                bytes[16..24]
                    .try_into()
                    .map_err(|_| PerfError::CorruptRecord)?,
            ),
            cpu: u32::from_le_bytes(
                bytes[24..28]
                    .try_into()
                    .map_err(|_| PerfError::CorruptRecord)?,
            ),
            weight: u32::from_le_bytes(
                bytes[28..32]
                    .try_into()
                    .map_err(|_| PerfError::CorruptRecord)?,
            ),
            period: u64::from_le_bytes(
                bytes[32..40]
                    .try_into()
                    .map_err(|_| PerfError::CorruptRecord)?,
            ),
            addr: u64::from_le_bytes(
                bytes[40..48]
                    .try_into()
                    .map_err(|_| PerfError::CorruptRecord)?,
            ),
            phys_addr: u64::from_le_bytes(
                bytes[48..56]
                    .try_into()
                    .map_err(|_| PerfError::CorruptRecord)?,
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_record_and_header_roundtrip() {
        let hdr = PerfEventHeader {
            kind: PerfRecordType::Sample as u32,
            misc: 2,
            size: (8 + PerfSampleRecord::ENCODED_LEN) as u16,
        };
        assert_eq!(PerfEventHeader::from_le_bytes(hdr.to_le_bytes()), hdr);

        let rec = PerfSampleRecord {
            ip: 0xFFFF_8000_0001_2345,
            pid: 42,
            tid: 43,
            time_ns: 987_654_321,
            cpu: 3,
            weight: 120,
            period: 10_000,
            addr: 0x1000,
            phys_addr: 0x2000_0000,
        };
        assert_eq!(PerfSampleRecord::from_le_bytes(&rec.to_le_bytes()), Ok(rec));
    }

    #[test]
    fn attr_validation_rejects_bad_size_and_reserved_sample_bits() {
        let mut attr = PerfEventAttr::default();
        assert_eq!(attr.validate(), Ok(()));
        attr.size = 16;
        assert_eq!(attr.validate(), Err(PerfError::InvalidValue));
        // `PERF_ATTR_SIZE_VER4` (104) predates the minimum accepted `VER5` (112).
        attr.size = 104;
        assert_eq!(attr.validate(), Err(PerfError::InvalidValue));
        attr.size = PERF_ATTR_SIZE_VER5;
        assert_eq!(PERF_ATTR_SIZE_VER5, 112);
        assert_eq!(attr.validate(), Ok(()));
        attr.size = PERF_ATTR_SIZE_VER8;
        attr.sample_type = 1 << 63;
        assert_eq!(attr.validate(), Err(PerfError::ReservedBitSet));
    }
}
