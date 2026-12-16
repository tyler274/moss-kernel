//! GDB Remote Serial Protocol reverse-debugging server (`M7.7b`).

use crate::replay::{ReplayCursor, StopReason, TraceStream, TtdError};
use libkernel_ttd::gdb_rsp::{
    GdbCommand, RspError, encode_hex, encode_packet_alloc, parse_hex_u32, parse_hex_u64,
    parse_packet, reverse_supported_reply,
};
use std::io::{Read, Write};
use std::net::TcpListener;

const NUM_X86_64_GPRS: usize = 17;
const MAX_RSP_BUF_LEN: usize = 64 * 1024;

/// Synchronous GDB RSP reverse-debugging server over `R: Read, W: Write`.
pub struct RspServer<R, W> {
    reader: R,
    writer: W,
    cursor: ReplayCursor,
    rx_buf: Vec<u8>,
}

impl<R: Read, W: Write> RspServer<R, W> {
    /// Creates a new [`RspServer`] positioned at the end of `trace`.
    pub fn new(reader: R, writer: W, trace: TraceStream) -> Self {
        Self {
            reader,
            writer,
            cursor: ReplayCursor::new_at_end(trace),
            rx_buf: Vec::new(),
        }
    }

    /// Returns a reference to the underlying [`ReplayCursor`].
    pub fn cursor(&self) -> &ReplayCursor {
        &self.cursor
    }

    /// Runs the GDB RSP packet loop until `D` (detach), `k` (kill), or EOF.
    pub fn run(&mut self) -> Result<(), TtdError> {
        let mut chunk = [0u8; 1024];
        loop {
            while let Some(done) = self.try_process_one()? {
                if done {
                    return Ok(());
                }
            }
            let n = self.reader.read(&mut chunk)?;
            if n == 0 {
                return Ok(());
            }
            if self.rx_buf.len().saturating_add(n) > MAX_RSP_BUF_LEN {
                return Err(TtdError::InvalidArgument(
                    "RSP packet exceeds 64 KiB buffer".into(),
                ));
            }
            self.rx_buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn try_process_one(&mut self) -> Result<Option<bool>, TtdError> {
        match parse_packet(&self.rx_buf) {
            Ok((pkt, consumed)) => {
                self.writer.write_all(b"+")?;
                let (reply, should_exit) = Self::handle_command(&mut self.cursor, pkt.command);
                self.rx_buf.drain(..consumed);
                self.writer.write_all(&reply)?;
                self.writer.flush()?;
                Ok(Some(should_exit))
            }
            Err(RspError::Incomplete) => Ok(None),
            Err(RspError::BadChecksum) => {
                self.writer.write_all(b"-")?;
                self.writer.flush()?;
                if let Some(pos) = self.rx_buf.iter().position(|&b| b == b'#') {
                    let drop_end = (pos + 3).min(self.rx_buf.len());
                    self.rx_buf.drain(..drop_end);
                } else {
                    self.rx_buf.clear();
                }
                Ok(Some(false))
            }
            Err(_) => {
                // Resynchronize to the next '$' start marker if present.
                if let Some(pos) = self.rx_buf.iter().position(|&b| b == b'$')
                    && pos > 0
                {
                    self.rx_buf.drain(..pos);
                    return Ok(Some(false));
                }
                self.rx_buf.clear();
                Ok(Some(false))
            }
        }
    }

    fn handle_command(cursor: &mut ReplayCursor, cmd: GdbCommand<'_>) -> (Vec<u8>, bool) {
        match cmd {
            GdbCommand::QuerySupported(_) => (reverse_supported_reply(4096), false),
            GdbCommand::QueryHaltReason => (
                Self::format_stop_reply(
                    cursor,
                    StopReason::TracePoint {
                        seq: cursor.current_seq(),
                    },
                ),
                false,
            ),
            GdbCommand::ReadRegisters => (Self::encode_all_regs(cursor), false),
            GdbCommand::ReadMemory { addr, len } => {
                (Self::encode_mem_read(cursor, addr, len), false)
            }
            GdbCommand::InsertWatchpoint { kind, addr, len } => {
                cursor.insert_watchpoint(kind, addr, len);
                (encode_packet_alloc(b"OK"), false)
            }
            GdbCommand::RemoveWatchpoint { kind, addr, len } => {
                cursor.remove_watchpoint(kind, addr, len);
                (encode_packet_alloc(b"OK"), false)
            }
            GdbCommand::ReverseContinue => {
                let stop = cursor.continue_backward();
                (Self::format_stop_reply(cursor, stop), false)
            }
            GdbCommand::ReverseStep => {
                let stop = cursor.step_backward();
                (Self::format_stop_reply(cursor, stop), false)
            }
            GdbCommand::Continue(_) => {
                let stop = cursor.continue_forward();
                (Self::format_stop_reply(cursor, stop), false)
            }
            GdbCommand::Step(_) => {
                let stop = cursor.step_forward();
                (Self::format_stop_reply(cursor, stop), false)
            }
            GdbCommand::Detach | GdbCommand::Kill => (encode_packet_alloc(b"OK"), true),
            GdbCommand::Other(body) if body.starts_with(b"p") => {
                if let Ok(reg) = parse_hex_u32(&body[1..]).and_then(|r| {
                    u16::try_from(r).map_err(|_| libkernel_ttd::gdb_rsp::RspError::InvalidPayload)
                }) {
                    let cpu = cursor.current_record().map_or(0, |r| r.cpu);
                    let val = cursor.read_reg(cpu, reg).unwrap_or(0);
                    let mut hex = [0u8; 16];
                    let n = encode_hex(&val.to_le_bytes(), &mut hex).unwrap_or(0);
                    (encode_packet_alloc(&hex[..n]), false)
                } else {
                    (encode_packet_alloc(b"E01"), false)
                }
            }
            GdbCommand::Other(body) if body.starts_with(b"qC") => {
                let pid = cursor.current_record().map_or(1, |r| r.pid.max(1));
                let s = format!("QC{pid:x}");
                (encode_packet_alloc(s.as_bytes()), false)
            }
            GdbCommand::Other(body) if body.starts_with(b"qfThreadInfo") => {
                let pid = cursor.current_record().map_or(1, |r| r.pid.max(1));
                let s = format!("m{pid:x}");
                (encode_packet_alloc(s.as_bytes()), false)
            }
            GdbCommand::Other(body) if body == b"qsThreadInfo" => {
                (encode_packet_alloc(b"l"), false)
            }
            GdbCommand::Other(body) if body.starts_with(b"qMossLastWriter:") => {
                if let Ok(addr) = parse_hex_u64(&body[b"qMossLastWriter:".len()..]) {
                    if let Some(entry) = cursor
                        .stream()
                        .last_writer_before(addr, cursor.current_seq())
                    {
                        let s = format!("{:x},{:x},{:x}", entry.seq, entry.cpu, entry.val);
                        (encode_packet_alloc(s.as_bytes()), false)
                    } else {
                        (encode_packet_alloc(b"E02"), false)
                    }
                } else {
                    (encode_packet_alloc(b"E01"), false)
                }
            }
            _ => (encode_packet_alloc(b""), false),
        }
    }

    fn format_stop_reply(cursor: &ReplayCursor, stop: StopReason) -> Vec<u8> {
        let pid = cursor.current_record().map_or(1, |r| r.pid.max(1));
        match stop {
            StopReason::WatchpointHit { addr, .. } => {
                let s = format!("T05watch:{addr:x};thread:{pid:x};");
                encode_packet_alloc(s.as_bytes())
            }
            StopReason::TracePoint { .. }
            | StopReason::BeginningOfTrace { .. }
            | StopReason::EndOfTrace { .. } => {
                let s = format!("T05thread:{pid:x};");
                encode_packet_alloc(s.as_bytes())
            }
        }
    }

    fn encode_all_regs(cursor: &ReplayCursor) -> Vec<u8> {
        let cpu = cursor.current_record().map_or(0, |r| r.cpu);
        let mut raw = Vec::with_capacity(NUM_X86_64_GPRS * 8);
        for reg in 0..NUM_X86_64_GPRS {
            let val = cursor.read_reg(cpu, reg as u16).unwrap_or(0);
            raw.extend_from_slice(&val.to_le_bytes());
        }
        let mut hex = vec![0u8; raw.len() * 2];
        let n = encode_hex(&raw, &mut hex).unwrap_or(0);
        encode_packet_alloc(&hex[..n])
    }

    fn encode_mem_read(cursor: &ReplayCursor, addr: u64, len: u32) -> Vec<u8> {
        if len > 4096 {
            return encode_packet_alloc(b"E14");
        }
        let n = len as usize;
        let mut raw = vec![0u8; n];
        let mut off = 0usize;
        while off < n {
            let cur = addr.saturating_add(off as u64);
            let aligned = cur & !7;
            if let Some(val) = cursor.read_mem_u64(aligned) {
                let bytes = val.to_le_bytes();
                let byte_off = (cur - aligned) as usize;
                raw[off] = bytes[byte_off];
            }
            off += 1;
        }
        let mut hex = vec![0u8; n * 2];
        let hex_len = encode_hex(&raw, &mut hex).unwrap_or(0);
        encode_packet_alloc(&hex[..hex_len])
    }
}

/// Binds a TCP listener at `listen_addr` and serves one GDB RSP reverse session.
pub fn serve_tcp_once(listen_addr: &str, trace: TraceStream) -> Result<(), TtdError> {
    let listener = TcpListener::bind(listen_addr)?;
    let (stream, _) = listener.accept()?;
    let reader = stream.try_clone()?;
    let mut server = RspServer::new(reader, stream, trace);
    server.run()
}
