//! Bounded-buffer live `moss-wire` multiplexed receiver bridge (`M7.7e`).

use crate::replay::TtdError;
use libkernel_ttd::trace::{TRACE_MAGIC, TRACE_RECORD_LEN, TraceRecord};
use libkernel_ttd::wire::{MAX_RAW_FRAME_LEN, WireChannel, WireStreamDecoder};
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::net::TcpListener;
use std::path::Path;

/// Default maximum capture bytes accepted by [`WireMuxBridge`] (16 MiB).
pub const DEFAULT_MAX_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
/// Hard ceiling for `max_bytes` (64 MiB).
pub const HARD_MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;

/// Configuration bounds for [`WireMuxBridge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeConfig {
    /// Optional cap on total valid frames to process before stopping.
    pub max_frames: Option<usize>,
    /// Maximum raw serial bytes to read from the stream (capped at 64 MiB).
    pub max_bytes: usize,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            max_frames: None,
            max_bytes: DEFAULT_MAX_CAPTURE_BYTES,
        }
    }
}

/// Statistics produced by [`WireMuxBridge::pump`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BridgeStats {
    /// Total raw serial bytes read from the input stream.
    pub bytes_read: usize,
    /// Total CRC-verified `moss-wire` frames decoded.
    pub frames_decoded: usize,
    /// Total malformed/CRC-failed frames skipped.
    pub bad_frames: usize,
    /// `Ch0` console bytes written.
    pub console_bytes: usize,
    /// `Ch1` `.mosstrace` records incrementally validated and written.
    pub trace_records_written: usize,
    /// `Ch2` GDB RSP / telemetry bytes written.
    pub gdb_bytes: usize,
    /// `Ch3` `moss-dev-mcp` RPC bytes written.
    pub mcp_bytes: usize,
}

/// Incremental `.mosstrace` (`MOSSTRC1`) writer validating incoming `Ch1` frames.
pub struct IncrementalTraceWriter<W: Write> {
    writer: W,
    header_written: bool,
    checked_magic: bool,
    pending: Vec<u8>,
    records_written: usize,
}

impl<W: Write> IncrementalTraceWriter<W> {
    /// Wraps `writer` to emit a valid `MOSSTRC1` header and complete 40-byte records.
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            header_written: false,
            checked_magic: false,
            pending: Vec::with_capacity(TRACE_RECORD_LEN),
            records_written: 0,
        }
    }

    /// Returns the number of complete 40-byte records written so far.
    pub fn records_written(&self) -> usize {
        self.records_written
    }

    /// Feeds `Ch1` bytes, stripping an optional leading `MOSSTRC1` magic and
    /// validating every 40-byte [`TraceRecord`] before flushing it to `writer`.
    pub fn push_bytes(&mut self, data: &[u8]) -> Result<(), TtdError> {
        self.pending.extend_from_slice(data);

        if !self.checked_magic {
            if self.pending.len() < TRACE_MAGIC.len() {
                return Ok(());
            }
            if self.pending.starts_with(&TRACE_MAGIC) {
                self.pending.drain(..TRACE_MAGIC.len());
            }
            self.checked_magic = true;
        }

        if !self.header_written {
            self.writer.write_all(&TRACE_MAGIC)?;
            self.header_written = true;
        }

        let complete_len = (self.pending.len() / TRACE_RECORD_LEN) * TRACE_RECORD_LEN;
        if complete_len > 0 {
            for chunk in self.pending[..complete_len]
                .as_chunks::<TRACE_RECORD_LEN>()
                .0
            {
                TraceRecord::decode_le(chunk)?;
                self.writer.write_all(chunk)?;
                self.records_written += 1;
            }
            self.pending.drain(..complete_len);
        }
        Ok(())
    }

    /// Flushes the underlying writer, failing closed if partial record bytes remain.
    pub fn finish(&mut self) -> Result<(), TtdError> {
        if !self.header_written && self.pending.is_empty() {
            self.writer.write_all(&TRACE_MAGIC)?;
            self.header_written = true;
        }
        if !self.pending.is_empty() {
            return Err(TtdError::InvalidTraceFormat(
                "truncated trailing bytes in Ch1 .mosstrace stream",
            ));
        }
        self.writer.flush()?;
        Ok(())
    }
}

/// Live bounded-buffer `moss-wire` multiplex receiver routing `Ch0..Ch3`.
pub struct WireMuxBridge<C: Write, T: Write, G: Write, M: Write> {
    console_out: C,
    trace_out: IncrementalTraceWriter<T>,
    gdb_out: G,
    mcp_out: M,
    cfg: BridgeConfig,
}

impl<C: Write, T: Write, G: Write, M: Write> WireMuxBridge<C, T, G, M> {
    /// Creates a new [`WireMuxBridge`] with bounded config `cfg`.
    pub fn new(console_out: C, trace_out: T, gdb_out: G, mcp_out: M, cfg: BridgeConfig) -> Self {
        let clamped = BridgeConfig {
            max_frames: cfg.max_frames,
            max_bytes: cfg.max_bytes.min(HARD_MAX_CAPTURE_BYTES),
        };
        Self {
            console_out,
            trace_out: IncrementalTraceWriter::new(trace_out),
            gdb_out,
            mcp_out,
            cfg: clamped,
        }
    }

    /// Pumps `moss-wire` frames from `reader` until EOF, `max_frames`, or `max_bytes`.
    pub fn pump<R: Read>(&mut self, mut reader: R) -> Result<BridgeStats, TtdError> {
        let mut decoder = WireStreamDecoder::new();
        let mut scratch = [0u8; MAX_RAW_FRAME_LEN];
        let mut buf = [0u8; 4096];
        let mut stats = BridgeStats::default();

        loop {
            if let Some(limit) = self.cfg.max_frames
                && stats.frames_decoded >= limit
            {
                break;
            }
            if stats.bytes_read >= self.cfg.max_bytes {
                break;
            }
            let max_read = (self.cfg.max_bytes - stats.bytes_read).min(buf.len());
            let n = reader.read(&mut buf[..max_read])?;
            if n == 0 {
                break;
            }
            stats.bytes_read += n;

            for &b in &buf[..n] {
                if let Some(res) = decoder.push_byte(b, &mut scratch) {
                    match res {
                        Ok(frame) => {
                            stats.frames_decoded += 1;
                            match frame.header.channel {
                                WireChannel::Console => {
                                    self.console_out.write_all(frame.payload)?;
                                    stats.console_bytes += frame.payload.len();
                                }
                                WireChannel::Telemetry => {
                                    self.trace_out.push_bytes(frame.payload)?;
                                    stats.trace_records_written = self.trace_out.records_written();
                                }
                                WireChannel::GdbRsp => {
                                    self.gdb_out.write_all(frame.payload)?;
                                    stats.gdb_bytes += frame.payload.len();
                                }
                                WireChannel::McpRpc => {
                                    self.mcp_out.write_all(frame.payload)?;
                                    stats.mcp_bytes += frame.payload.len();
                                }
                            }
                            if let Some(limit) = self.cfg.max_frames
                                && stats.frames_decoded >= limit
                            {
                                break;
                            }
                        }
                        Err(_) => stats.bad_frames += 1,
                    }
                }
            }
        }

        self.console_out.flush()?;
        self.trace_out.finish()?;
        self.gdb_out.flush()?;
        self.mcp_out.flush()?;
        stats.trace_records_written = self.trace_out.records_written();
        Ok(stats)
    }
}

/// Captures a live `moss-wire` stream from `reader` into `out_trace` (and optional `console_log`).
pub fn capture_stream_once<R: Read>(
    reader: R,
    out_trace: &Path,
    console_log: Option<&Path>,
    cfg: BridgeConfig,
) -> Result<BridgeStats, TtdError> {
    let trace_file = BufWriter::new(File::create(out_trace)?);
    let mut bridge: WireMuxBridge<Box<dyn Write>, BufWriter<File>, io::Sink, io::Sink> =
        match console_log {
            Some(path) => WireMuxBridge::new(
                Box::new(BufWriter::new(File::create(path)?)),
                trace_file,
                io::sink(),
                io::sink(),
                cfg,
            ),
            None => WireMuxBridge::new(
                Box::new(io::sink()),
                trace_file,
                io::sink(),
                io::sink(),
                cfg,
            ),
        };
    bridge.pump(reader)
}

/// Binds a TCP listener on `listen_addr`, accepts one `moss-wire` connection,
/// and captures it into `out_trace` (and optional `console_log`).
pub fn capture_tcp_once(
    listen_addr: &str,
    out_trace: &Path,
    console_log: Option<&Path>,
    cfg: BridgeConfig,
) -> Result<BridgeStats, TtdError> {
    let listener = TcpListener::bind(listen_addr)?;
    let (stream, _) = listener.accept()?;
    capture_stream_once(stream, out_trace, console_log, cfg)
}
