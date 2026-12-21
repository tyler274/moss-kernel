//! Resource limits, accounting, and error taxonomy for ZFS Channel Programs.

use core::fmt;

/// Default instruction ceiling matching OpenZFS `ZCP_DEFAULT_INSTRLIMIT`.
pub const ZCP_DEFAULT_INSTRLIMIT: u64 = 10_000_000;
/// Hard maximum instruction ceiling matching OpenZFS `ZCP_MAX_INSTRLIMIT`.
pub const ZCP_MAX_INSTRLIMIT: u64 = 100_000_000;
/// Default memory ceiling in bytes matching OpenZFS `ZCP_DEFAULT_MEMLIMIT` (10 MiB).
pub const ZCP_DEFAULT_MEMLIMIT: usize = 10 * 1024 * 1024;
/// Hard maximum memory ceiling in bytes matching OpenZFS `ZCP_MAX_MEMLIMIT` (100 MiB).
pub const ZCP_MAX_MEMLIMIT: usize = 100 * 1024 * 1024;
/// Default maximum Lua call-frame depth.
pub const ZCP_DEFAULT_CALL_DEPTH: usize = 32;
/// Hard maximum Lua call-frame depth.
pub const ZCP_MAX_CALL_DEPTH: usize = 64;
/// Maximum parser recursion depth preventing host/kernel stack overflow on nested input.
pub const ZCP_MAX_PARSE_DEPTH: usize = 64;
/// Maximum channel program source length in bytes (256 KiB).
pub const ZCP_MAX_PROGRAM_BYTES: usize = 256 * 1024;
/// Maximum diagnostic error or debug string length retained per message.
pub const ZCP_MAX_ERROR_BYTES: usize = 4096;
/// Maximum total number of `zfs.debug(...)` lines retained per execution.
pub const ZCP_MAX_LOG_LINES: usize = 256;
/// Maximum token count accepted during lexing.
pub const ZCP_MAX_TOKENS: usize = 65_536;

/// Execution budget and mode governing a single ZCP invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZcpLimits {
    /// Maximum VM/AST evaluation steps allowed before aborting with [`ZcpError::InstrLimitExceeded`].
    pub instr_limit: u64,
    /// Maximum tracked heap bytes allowed before aborting with [`ZcpError::MemLimitExceeded`].
    pub mem_limit: usize,
    /// Maximum nested function call frames allowed.
    pub max_call_depth: usize,
    /// When `true` (`zfs program -n` read-only / dry-run mode), `zfs.sync.*` fails closed
    /// with [`ZcpError::ReadOnlyViolation`] and any transaction is unconditionally rolled back.
    pub read_only: bool,
}

impl Default for ZcpLimits {
    fn default() -> Self {
        Self::default_sync()
    }
}

impl ZcpLimits {
    /// Default limits for a read-write synchronizing channel program.
    #[inline]
    pub const fn default_sync() -> Self {
        Self {
            instr_limit: ZCP_DEFAULT_INSTRLIMIT,
            mem_limit: ZCP_DEFAULT_MEMLIMIT,
            max_call_depth: ZCP_DEFAULT_CALL_DEPTH,
            read_only: false,
        }
    }

    /// Default limits for a read-only (`-n`) dry-run channel program.
    #[inline]
    pub const fn dry_run() -> Self {
        Self {
            instr_limit: ZCP_DEFAULT_INSTRLIMIT,
            mem_limit: ZCP_DEFAULT_MEMLIMIT,
            max_call_depth: ZCP_DEFAULT_CALL_DEPTH,
            read_only: true,
        }
    }

    /// Validate that all ceilings are strictly positive and within OpenZFS hard bounds.
    #[inline]
    pub const fn validate(self) -> Result<(), ZcpError> {
        if self.instr_limit == 0 || self.instr_limit > ZCP_MAX_INSTRLIMIT {
            return Err(ZcpError::InvalidLimit);
        }
        if self.mem_limit == 0 || self.mem_limit > ZCP_MAX_MEMLIMIT {
            return Err(ZcpError::InvalidLimit);
        }
        if self.max_call_depth == 0 || self.max_call_depth > ZCP_MAX_CALL_DEPTH {
            return Err(ZcpError::InvalidLimit);
        }
        Ok(())
    }
}

/// Live instruction and memory consumption tracker for a ZCP invocation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZcpUsage {
    /// Instructions/steps consumed so far.
    pub instrs_used: u64,
    /// Currently allocated tracked bytes.
    pub mem_used: usize,
    /// Peak tracked bytes observed during execution.
    pub mem_peak: usize,
}

impl ZcpUsage {
    /// Create a zeroed usage tracker.
    #[inline]
    pub const fn new() -> Self {
        Self {
            instrs_used: 0,
            mem_used: 0,
            mem_peak: 0,
        }
    }

    /// Charge one evaluation step against `limit`.
    #[inline]
    pub const fn consume_instr(&mut self, limit: u64) -> Result<(), ZcpError> {
        let Some(next) = self.instrs_used.checked_add(1) else {
            return Err(ZcpError::InstrLimitExceeded);
        };
        if next > limit {
            return Err(ZcpError::InstrLimitExceeded);
        }
        self.instrs_used = next;
        Ok(())
    }

    /// Charge `bytes` of tracked allocation against `limit`, updating `mem_peak`.
    #[inline]
    pub const fn try_alloc(&mut self, bytes: usize, limit: usize) -> Result<(), ZcpError> {
        let Some(next) = self.mem_used.checked_add(bytes) else {
            return Err(ZcpError::MemLimitExceeded);
        };
        if next > limit {
            return Err(ZcpError::MemLimitExceeded);
        }
        self.mem_used = next;
        if next > self.mem_peak {
            self.mem_peak = next;
        }
        Ok(())
    }

    /// Release `bytes` previously charged via [`Self::try_alloc`] (saturating at `0`).
    #[inline]
    pub const fn release(&mut self, bytes: usize) {
        self.mem_used = self.mem_used.saturating_sub(bytes);
    }
}

/// Transaction finalization decision for a channel program run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZcpTxDisposition {
    /// Program succeeded in read-write mode; mutations are committed.
    Commit,
    /// Program failed or ran in read-only dry-run mode; mutations are rolled back.
    Rollback,
}

/// Determine whether a ZCP transaction may commit (`read_only == false && succeeded == true`).
#[inline]
pub const fn decide_tx_disposition(read_only: bool, succeeded: bool) -> ZcpTxDisposition {
    if !read_only && succeeded {
        ZcpTxDisposition::Commit
    } else {
        ZcpTxDisposition::Rollback
    }
}

/// Structured errors returned by ZCP lexing, parsing, execution, and host callbacks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZcpError {
    /// Invalid resource limit in [`ZcpLimits`].
    InvalidLimit,
    /// Program source exceeds [`ZCP_MAX_PROGRAM_BYTES`].
    ProgramTooLarge,
    /// Lexical syntax error at 1-based `line`.
    LexError {
        /// 1-based source line number.
        line: usize,
        /// Concise diagnostic message.
        message: alloc::string::String,
    },
    /// Parse or nesting-depth error at 1-based `line`.
    ParseError {
        /// 1-based source line number.
        line: usize,
        /// Concise diagnostic message.
        message: alloc::string::String,
    },
    /// Runtime error raised by program (`error(...)`, `assert(...)`, or invalid call).
    RuntimeError {
        /// Concise diagnostic message.
        message: alloc::string::String,
    },
    /// Operand or argument type mismatch.
    TypeError(&'static str),
    /// Integer division or modulo by zero (or `i64::MIN / -1`).
    DivByZero,
    /// Execution exceeded [`ZcpLimits::instr_limit`].
    InstrLimitExceeded,
    /// Tracked memory exceeded [`ZcpLimits::mem_limit`].
    MemLimitExceeded,
    /// Function call recursion exceeded [`ZcpLimits::max_call_depth`].
    CallDepthExceeded,
    /// `zfs.sync.*` invoked while running in read-only (`-n`) dry-run mode.
    ReadOnlyViolation,
    /// Host denied the requested operation (`EPERM`).
    PermissionDenied,
    /// Dataset, snapshot, bookmark, hold, or property does not exist (`ENOENT`).
    NotFound,
    /// Dataset, snapshot, bookmark, or hold already exists (`EEXIST`).
    AlreadyExists,
    /// Target dataset is busy or holds active dependents (`EBUSY`).
    Busy,
    /// Dataset/property/tag name exceeds ZFS limit (`ENAMETOOLONG`).
    NameTooLong,
    /// Invalid host argument (`EINVAL`).
    InvalidArg,
}

impl ZcpError {
    /// Convert this error into its negative Linux/OpenZFS `errno` code.
    #[inline]
    pub const fn to_errno(&self) -> i32 {
        match self {
            Self::InvalidLimit | Self::InvalidArg => -22, // EINVAL
            Self::ProgramTooLarge => -7,                  // E2BIG
            Self::LexError { .. } | Self::ParseError { .. } => -22, // EINVAL
            Self::RuntimeError { .. } | Self::TypeError(_) | Self::DivByZero => -5, // EIO
            Self::InstrLimitExceeded => -62,              // ETIME
            Self::MemLimitExceeded => -12,                // ENOMEM
            Self::CallDepthExceeded => -75,               // EOVERFLOW
            Self::ReadOnlyViolation => -30,               // EROFS
            Self::PermissionDenied => -1,                 // EPERM
            Self::NotFound => -2,                         // ENOENT
            Self::AlreadyExists => -17,                   // EEXIST
            Self::Busy => -16,                            // EBUSY
            Self::NameTooLong => -36,                     // ENAMETOOLONG
        }
    }

    /// Positive errno integer returned by `zfs.check.*` / `zfs.sync.*` inside Lua scripts.
    #[inline]
    pub const fn to_lua_errno(&self) -> i64 {
        -(self.to_errno() as i64)
    }
}

impl fmt::Display for ZcpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimit => write!(f, "invalid channel program limit"),
            Self::ProgramTooLarge => write!(f, "channel program exceeds max source size"),
            Self::LexError { line, message } => write!(f, "line {line}: lex error: {message}"),
            Self::ParseError { line, message } => write!(f, "line {line}: parse error: {message}"),
            Self::RuntimeError { message } => write!(f, "runtime error: {message}"),
            Self::TypeError(msg) => write!(f, "type error: {msg}"),
            Self::DivByZero => write!(f, "arithmetic error: division by zero or overflow"),
            Self::InstrLimitExceeded => write!(f, "channel program timed out (instr limit)"),
            Self::MemLimitExceeded => write!(f, "channel program exhausted memory limit"),
            Self::CallDepthExceeded => write!(f, "channel program exceeded call depth limit"),
            Self::ReadOnlyViolation => write!(f, "zfs.sync.* disallowed in read-only mode"),
            Self::PermissionDenied => write!(f, "permission denied"),
            Self::NotFound => write!(f, "object not found"),
            Self::AlreadyExists => write!(f, "object already exists"),
            Self::Busy => write!(f, "dataset is busy"),
            Self::NameTooLong => write!(f, "name too long"),
            Self::InvalidArg => write!(f, "invalid argument"),
        }
    }
}
