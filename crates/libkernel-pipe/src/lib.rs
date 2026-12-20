//! Pure-safe POSIX pipe read, write, EOF, `EAGAIN`, and `SIGPIPE` / `EPIPE`
//! decision policy.
//!
//! Async ring-buffer waiting (`KPipe` / `CondVar`) stays in `src/fs/pipe.rs`.
//! This crate encodes the exact ordering rule that readers drain buffered data
//! before observing EOF, while writers check reader closure before enqueueing.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Default inode mode bits for anonymous POSIX pipes (`0o0600`).
pub const PIPE_INODE_MODE: u16 = 0o0600;

/// Outcome of a non-blocking pipe read attempt after checking the buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonblockReadDecision {
    /// Bytes were read from the ring buffer.
    Bytes(usize),
    /// Buffer is empty and writer end is closed (`EOF`).
    Eof,
    /// Buffer is empty and writer end is still open (`EAGAIN`).
    WouldBlock,
}

/// Outcome of polling a blocking pipe reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockingReadPoll {
    /// Ring buffer produced data (checked before `writer_gone`).
    DataReady,
    /// Ring buffer is empty and writer end is closed (`EOF`).
    Eof,
    /// Keep waiting.
    Pending,
}

/// Outcome of polling a pipe writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WritePoll {
    /// Reader end is closed — raise `SIGPIPE` and return `EPIPE`.
    BrokenPipe,
    /// Ring buffer accepted or can accept data.
    DataReady,
    /// Keep waiting.
    Pending,
}

/// Decides the result of an `O_NONBLOCK` pipe read.
#[must_use]
pub const fn decide_nonblock_read(bytes_read: usize, writer_gone: bool) -> NonblockReadDecision {
    if bytes_read > 0 {
        NonblockReadDecision::Bytes(bytes_read)
    } else if writer_gone {
        NonblockReadDecision::Eof
    } else {
        NonblockReadDecision::WouldBlock
    }
}

/// Decides the poll order for a blocking pipe reader (drain before EOF).
#[must_use]
pub const fn decide_blocking_read(read_ready: bool, writer_gone: bool) -> BlockingReadPoll {
    if read_ready {
        BlockingReadPoll::DataReady
    } else if writer_gone {
        BlockingReadPoll::Eof
    } else {
        BlockingReadPoll::Pending
    }
}

/// Decides the poll order for a pipe writer (check closed reader before write).
#[must_use]
pub const fn decide_write(reader_gone: bool, write_ready: bool) -> WritePoll {
    if reader_gone {
        WritePoll::BrokenPipe
    } else if write_ready {
        WritePoll::DataReady
    } else {
        WritePoll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_drains_before_eof_and_writer_checks_closed_first() {
        assert_eq!(
            decide_nonblock_read(16, true),
            NonblockReadDecision::Bytes(16)
        );
        assert_eq!(decide_nonblock_read(0, true), NonblockReadDecision::Eof);
        assert_eq!(
            decide_nonblock_read(0, false),
            NonblockReadDecision::WouldBlock
        );

        assert_eq!(
            decide_blocking_read(true, true),
            BlockingReadPoll::DataReady
        );
        assert_eq!(decide_blocking_read(false, true), BlockingReadPoll::Eof);
        assert_eq!(
            decide_blocking_read(false, false),
            BlockingReadPoll::Pending
        );

        assert_eq!(decide_write(true, true), WritePoll::BrokenPipe);
        assert_eq!(decide_write(false, true), WritePoll::DataReady);
        assert_eq!(decide_write(false, false), WritePoll::Pending);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_drain_before_eof_and_epipe_priority() {
        let n: usize = kani::any();
        let gone: bool = kani::any();
        if n > 0 {
            assert_eq!(
                decide_nonblock_read(n, gone),
                NonblockReadDecision::Bytes(n)
            );
        }
        let rw: bool = kani::any();
        if gone {
            assert_eq!(decide_write(true, rw), WritePoll::BrokenPipe);
        }
    }
}
