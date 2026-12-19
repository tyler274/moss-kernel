//! Pure-safe `#![no_std]` BPF hook policy, `bpf_sock_read_xattr`, `dt(4)` minimal-trace
//! profile, `AF_XDP` / `sch_bpf` Qdisc models, and `hid-bpf` rewrite engine.
//!
//! All modules are `#![forbid(unsafe_code)]`, bounded, and overflow-checked so they can
//! be used safely on hot kernel paths and formally verified with Kani and Verus.

use alloc::collections::{BTreeMap, BinaryHeap};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::fmt;

use crate::verifier::KfuncFlags;

/// Required xattr namespace prefix for `bpf_sock_read_xattr()`.
pub const USER_XATTR_PREFIX: &str = "user.";
/// Maximum accepted xattr name length in bytes (matching Linux `XATTR_NAME_MAX`).
pub const MAX_XATTR_NAME_LEN: usize = 255;
/// Maximum stored or copied xattr value length in bytes for bounded RCU/spinlock reads.
pub const MAX_XATTR_VALUE_LEN: usize = 1024;
/// Kernel command-line key selecting the [`BpfHookProfile`].
pub const BPF_HOOKS_CMDLINE_KEY: &str = "moss.bpf_hooks";

/// Example `systemd --user` socket xattr controlling Varlink connect allowance.
pub const SYSTEMD_VARLINK_ALLOW_KEY: &str = "user.systemd.varlink_allow";
/// Example `systemd --user` socket xattr overriding the per-socket connection rate limit.
pub const SYSTEMD_RATE_LIMIT_KEY: &str = "user.systemd.rate_limit";

/// Maximum accepted HID report descriptor or input report length in bytes.
pub const MAX_HID_REPORT_LEN: usize = 4096;
/// Maximum number of fixup rules accepted in a single atomic `hid-bpf` rewrite pass.
pub const MAX_HID_FIXUP_RULES: usize = 32;

/// Error returned by BPF LSM xattr, trace-profile, `AF_XDP`, `sch_bpf`, and `hid-bpf` hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookError {
    /// Invalid argument or malformed value (`-EINVAL`).
    InvalidArg,
    /// Xattr key is empty, overlong, contains NUL, or outside the `user.*` namespace (`-EINVAL`).
    InvalidNamespace,
    /// `bpf_sock_read_xattr()` called without holding an RCU read lock (`-EPERM`).
    MissingRcuLock,
    /// Sleeping context rejected because `KF_SPINLOCK_SAFE` is required (`-EPERM`).
    SleepableContextDisallowed,
    /// Caller buffer is smaller than the xattr value (`-ERANGE`).
    BufferTooSmall,
    /// Requested xattr key is not present on the socket (`-ENODATA`).
    XattrNotFound,
    /// Hook kind is unconditionally blocked by `moss.bpf_hooks=minimal-trace` (`-EPERM`).
    DisallowedByMinimalTrace,
    /// All BPF hooks are disabled (`moss.bpf_hooks=off`) (`-EPERM`).
    HooksDisabled,
    /// Unrecognized `moss.bpf_hooks=` value (`-EINVAL`).
    InvalidProfileValue,
    /// `AF_XDP` descriptor falls outside its UMEM region or frame bounds (`-EFAULT`).
    UmemOutOfBounds,
    /// Arithmetic overflow while checking offsets, lengths, or bounds (`-EOVERFLOW`).
    Overflow,
    /// `sch_bpf` queue reached its bounded capacity (`-ENOBUFS`).
    QueueFull,
    /// `sch_bpf` enqueue rejected an untrusted or stale [`SkbToken`] (`-EINVAL`).
    InvalidSkbToken,
    /// HID descriptor or report exceeds [`MAX_HID_REPORT_LEN`] (`-EMSGSIZE`).
    HidReportTooLarge,
    /// HID fixup rule extends past the report buffer or exceeds [`MAX_HID_REPORT_LEN`] (`-EFAULT`).
    HidPatchOutOfBounds,
    /// Fixup rule slice exceeds [`MAX_HID_FIXUP_RULES`] (`-E2BIG`).
    TooManyFixups,
    /// Socket LSM policy denied the operation (`-EACCES`).
    PolicyDenied,
}

impl HookError {
    /// Convert this error to its negative Linux `errno` code.
    #[inline]
    pub const fn to_errno(self) -> i32 {
        match self {
            Self::InvalidArg | Self::InvalidNamespace | Self::InvalidProfileValue => -22,
            Self::InvalidSkbToken => -22,
            Self::MissingRcuLock
            | Self::SleepableContextDisallowed
            | Self::DisallowedByMinimalTrace
            | Self::HooksDisabled => -1,
            Self::BufferTooSmall => -34,
            Self::XattrNotFound => -61,
            Self::UmemOutOfBounds | Self::HidPatchOutOfBounds => -14,
            Self::Overflow => -75,
            Self::QueueFull => -105,
            Self::HidReportTooLarge => -90,
            Self::TooManyFixups => -7,
            Self::PolicyDenied => -13,
        }
    }
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArg => f.write_str("invalid hook argument"),
            Self::InvalidNamespace => f.write_str("xattr key must be valid user.* namespace"),
            Self::MissingRcuLock => f.write_str("KF_RCU context required"),
            Self::SleepableContextDisallowed => {
                f.write_str("sleepable context disallowed under KF_SPINLOCK_SAFE")
            }
            Self::BufferTooSmall => f.write_str("xattr output buffer too small"),
            Self::XattrNotFound => f.write_str("socket xattr not found"),
            Self::DisallowedByMinimalTrace => {
                f.write_str("hook disallowed by moss.bpf_hooks=minimal-trace")
            }
            Self::HooksDisabled => f.write_str("BPF hooks disabled (moss.bpf_hooks=off)"),
            Self::InvalidProfileValue => f.write_str("invalid moss.bpf_hooks profile value"),
            Self::UmemOutOfBounds => f.write_str("AF_XDP descriptor outside UMEM/frame bounds"),
            Self::Overflow => f.write_str("arithmetic overflow in hook bounds check"),
            Self::QueueFull => f.write_str("sch_bpf queue is full"),
            Self::InvalidSkbToken => f.write_str("untrusted or stale skb token"),
            Self::HidReportTooLarge => f.write_str("HID report exceeds MAX_HID_REPORT_LEN"),
            Self::HidPatchOutOfBounds => f.write_str("HID fixup rule out of bounds"),
            Self::TooManyFixups => f.write_str("too many HID fixup rules"),
            Self::PolicyDenied => f.write_str("BPF LSM socket policy denied"),
        }
    }
}

// ---------------------------------------------------------------------------
// 1. BPF LSM + `bpf_sock_read_xattr()` (`KF_RCU` / `KF_SPINLOCK_SAFE`, Linux 7.3)
// ---------------------------------------------------------------------------

/// Verifier/runtime kfunc flags advertised for `bpf_sock_read_xattr()`.
#[inline]
pub const fn sock_read_xattr_kfunc_flags() -> KfuncFlags {
    KfuncFlags::KF_SPINLOCK_SAFE
}

/// Execution context validated before invoking `bpf_sock_read_xattr()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockXattrCtx {
    /// Whether the caller holds an active RCU read lock (`KF_RCU`).
    pub in_rcu_read_lock: bool,
    /// Whether the current hook context is permitted to sleep.
    pub in_sleepable_ctx: bool,
    /// Whether `KF_SPINLOCK_SAFE` non-sleeping constraints are enforced.
    pub require_spinlock_safe: bool,
}

impl SockXattrCtx {
    /// Returns a standard non-sleepable `KF_RCU` + `KF_SPINLOCK_SAFE` context.
    #[inline]
    pub const fn rcu_spinlock_safe() -> Self {
        Self {
            in_rcu_read_lock: true,
            in_sleepable_ctx: false,
            require_spinlock_safe: true,
        }
    }

    /// Returns a `KF_RCU` context that is allowed to sleep when `KF_SPINLOCK_SAFE` is not required.
    #[inline]
    pub const fn rcu_sleepable() -> Self {
        Self {
            in_rcu_read_lock: true,
            in_sleepable_ctx: true,
            require_spinlock_safe: false,
        }
    }

    /// Validates that RCU and `KF_SPINLOCK_SAFE` preconditions hold.
    #[inline]
    pub const fn validate(self) -> Result<(), HookError> {
        if !self.in_rcu_read_lock {
            return Err(HookError::MissingRcuLock);
        }
        if self.require_spinlock_safe && self.in_sleepable_ctx {
            return Err(HookError::SleepableContextDisallowed);
        }
        Ok(())
    }
}

/// Validates raw byte representation of an xattr key against the strict `user.*` policy.
///
/// Rejects:
/// - empty keys,
/// - bare `"user."` with no suffix,
/// - keys longer than [`MAX_XATTR_NAME_LEN`],
/// - keys containing NUL bytes,
/// - any namespace other than `"user."` (including `security.*`, `trusted.*`, `system.*`).
#[inline]
pub const fn validate_user_xattr_key_bytes(key: &[u8]) -> Result<(), HookError> {
    let prefix = USER_XATTR_PREFIX.as_bytes();
    if key.is_empty() || key.len() > MAX_XATTR_NAME_LEN || key.len() <= prefix.len() {
        return Err(HookError::InvalidNamespace);
    }
    let mut i = 0;
    while i < prefix.len() {
        if key[i] != prefix[i] {
            return Err(HookError::InvalidNamespace);
        }
        i += 1;
    }
    let mut j = prefix.len();
    while j < key.len() {
        if key[j] == 0 {
            return Err(HookError::InvalidNamespace);
        }
        j += 1;
    }
    Ok(())
}

/// Validates a UTF-8 xattr key against the strict `user.*` namespace policy.
#[inline]
pub const fn validate_user_xattr_key(key: &str) -> Result<(), HookError> {
    validate_user_xattr_key_bytes(key.as_bytes())
}

/// Bounded per-socket `user.*` extended attribute store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SockXattrStore {
    entries: BTreeMap<String, Vec<u8>>,
}

impl SockXattrStore {
    /// Creates an empty socket xattr store.
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Inserts or replaces a `user.*` xattr value (bounded by [`MAX_XATTR_VALUE_LEN`]).
    pub fn set(&mut self, key: &str, value: &[u8]) -> Result<(), HookError> {
        validate_user_xattr_key(key)?;
        if value.len() > MAX_XATTR_VALUE_LEN {
            return Err(HookError::InvalidArg);
        }
        self.entries.insert(key.to_string(), value.to_vec());
        Ok(())
    }

    /// Removes a `user.*` xattr entry if present.
    pub fn remove(&mut self, key: &str) -> Result<bool, HookError> {
        validate_user_xattr_key(key)?;
        Ok(self.entries.remove(key).is_some())
    }

    /// Returns the number of stored attributes.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no attributes are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the raw stored slice for an already-validated key.
    #[inline]
    fn get_raw(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(Vec::as_slice)
    }
}

/// Validates context, key namespace, and output buffer bounds before copying an xattr value.
///
/// Returns the exact number of bytes copied into `out`.
pub fn bpf_sock_read_xattr_bytes(
    ctx: SockXattrCtx,
    key: &[u8],
    value: &[u8],
    out: &mut [u8],
) -> Result<usize, HookError> {
    ctx.validate()?;
    validate_user_xattr_key_bytes(key)?;
    if value.len() > MAX_XATTR_VALUE_LEN {
        return Err(HookError::InvalidArg);
    }
    if value.len() > out.len() {
        return Err(HookError::BufferTooSmall);
    }
    out[..value.len()].copy_from_slice(value);
    Ok(value.len())
}

/// Linux 7.3 `bpf_sock_read_xattr()` helper (`KF_RCU` / `KF_SPINLOCK_SAFE`).
///
/// Reads a `user.*` extended attribute from `store` into `out` and returns the exact
/// number of bytes written. Rejects missing RCU locks, sleepable contexts when
/// `KF_SPINLOCK_SAFE` is required, non-`user.*` keys, and undersized output buffers.
pub fn bpf_sock_read_xattr(
    store: &SockXattrStore,
    ctx: SockXattrCtx,
    key: &str,
    out: &mut [u8],
) -> Result<usize, HookError> {
    ctx.validate()?;
    validate_user_xattr_key(key)?;
    let value = store.get_raw(key).ok_or(HookError::XattrNotFound)?;
    if value.len() > MAX_XATTR_VALUE_LEN {
        return Err(HookError::InvalidArg);
    }
    if value.len() > out.len() {
        return Err(HookError::BufferTooSmall);
    }
    out[..value.len()].copy_from_slice(value);
    Ok(value.len())
}

/// Socket LSM hook point evaluated by [`evaluate_systemd_sock_policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockLsmHook {
    /// Socket bind hook (`socket_bind`).
    Bind,
    /// Socket connect hook (`socket_connect`).
    Connect,
}

/// Authorization decision returned by socket LSM policy evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockPolicyDecision {
    /// Permit the socket operation.
    Allow,
    /// Deny the socket operation.
    Deny,
}

/// Policy knobs for the example `systemd --user` Varlink/rate-limit socket evaluator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemdSockPolicy {
    /// Default upper bound on connections per second when no stricter xattr override exists.
    pub max_conn_rate: u32,
    /// When `true`, `Connect` requires `user.systemd.varlink_allow` to be `"1"` or `"true"`.
    pub require_varlink_allow_on_connect: bool,
}

impl Default for SystemdSockPolicy {
    fn default() -> Self {
        Self {
            max_conn_rate: 64,
            require_varlink_allow_on_connect: true,
        }
    }
}

fn parse_bool_xattr(bytes: &[u8]) -> Option<bool> {
    match bytes {
        b"1" | b"true" => Some(true),
        b"0" | b"false" => Some(false),
        _ => None,
    }
}

fn parse_u32_xattr(bytes: &[u8]) -> Option<u32> {
    let s = core::str::from_utf8(bytes).ok()?;
    s.parse::<u32>().ok()
}

/// Evaluates an example `systemd --user` socket LSM rule using `bpf_sock_read_xattr()`.
///
/// Context errors (missing RCU read lock or forbidden sleepable context) propagate as
/// `Err(...)` rather than failing open. Malformed policy xattrs fail closed with
/// [`SockPolicyDecision::Deny`].
pub fn evaluate_systemd_sock_policy(
    hook: SockLsmHook,
    store: &SockXattrStore,
    ctx: SockXattrCtx,
    current_rate: u32,
    policy: SystemdSockPolicy,
) -> Result<SockPolicyDecision, HookError> {
    let mut buf = [0u8; 64];

    // Check optional per-socket rate cap override; stricter of xattr and policy wins.
    let effective_limit = match bpf_sock_read_xattr(store, ctx, SYSTEMD_RATE_LIMIT_KEY, &mut buf) {
        Ok(n) => match parse_u32_xattr(&buf[..n]) {
            Some(v) => v.min(policy.max_conn_rate),
            None => return Ok(SockPolicyDecision::Deny),
        },
        Err(HookError::XattrNotFound) => policy.max_conn_rate,
        Err(HookError::BufferTooSmall) => return Ok(SockPolicyDecision::Deny),
        Err(e) => return Err(e),
    };

    if current_rate > effective_limit {
        return Ok(SockPolicyDecision::Deny);
    }

    let varlink_opt = match bpf_sock_read_xattr(store, ctx, SYSTEMD_VARLINK_ALLOW_KEY, &mut buf) {
        Ok(n) => match parse_bool_xattr(&buf[..n]) {
            Some(v) => Some(v),
            None => return Ok(SockPolicyDecision::Deny),
        },
        Err(HookError::XattrNotFound) => None,
        Err(HookError::BufferTooSmall) => return Ok(SockPolicyDecision::Deny),
        Err(e) => return Err(e),
    };

    match hook {
        SockLsmHook::Bind => {
            if varlink_opt == Some(false) {
                Ok(SockPolicyDecision::Deny)
            } else {
                Ok(SockPolicyDecision::Allow)
            }
        }
        SockLsmHook::Connect => {
            if policy.require_varlink_allow_on_connect {
                if varlink_opt == Some(true) {
                    Ok(SockPolicyDecision::Allow)
                } else {
                    Ok(SockPolicyDecision::Deny)
                }
            } else if varlink_opt == Some(false) {
                Ok(SockPolicyDecision::Deny)
            } else {
                Ok(SockPolicyDecision::Allow)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. OpenBSD `dt(4)` / DTrace Minimal-Trace Profile
// ---------------------------------------------------------------------------

/// Tracing / instrumentation hook categories governed by [`BpfHookProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceHookKind {
    /// Dynamic kernel instruction probe (`kprobe` / `kretprobe`).
    Kprobe,
    /// Dynamic userspace instruction probe (`uprobe` / `uretprobe`).
    Uprobe,
    /// Return-value mutating trampoline (`fmod_ret`).
    FmodRet,
    /// Function entry trampoline (`fentry`).
    Fentry,
    /// Function exit trampoline (`fexit`).
    Fexit,
    /// Statically defined kernel tracepoint (`SDT`).
    Sdt,
    /// Statically defined userspace tracepoint (`USDT`).
    Usdt,
    /// Typed syscall entry/exit hook.
    Syscall,
    /// Typed kernel tracepoint (`tracepoint`).
    Tracepoint,
    /// Hardware/software PMU sampling hook (`perf_event`).
    Pmu,
}

impl TraceHookKind {
    /// All [`TraceHookKind`] variants in canonical order.
    pub const ALL: [Self; 10] = [
        Self::Kprobe,
        Self::Uprobe,
        Self::FmodRet,
        Self::Fentry,
        Self::Fexit,
        Self::Sdt,
        Self::Usdt,
        Self::Syscall,
        Self::Tracepoint,
        Self::Pmu,
    ];

    /// Returns `true` for allocation-free, bounded-WCET typed `dt(4)`-class hooks.
    #[inline]
    pub const fn is_bounded_typed_trace(self) -> bool {
        matches!(
            self,
            Self::Sdt | Self::Usdt | Self::Syscall | Self::Tracepoint | Self::Pmu
        )
    }

    /// Returns `true` for dynamic/trampoline/mutating probes prohibited in `minimal-trace`.
    #[inline]
    pub const fn is_dynamic_or_mutating(self) -> bool {
        matches!(
            self,
            Self::Kprobe | Self::Uprobe | Self::FmodRet | Self::Fentry | Self::Fexit
        )
    }
}

/// Boot-time BPF hook profile configured via `moss.bpf_hooks=full|minimal-trace|off`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfHookProfile {
    /// All supported hook kinds permitted (subject to verifier and capability checks).
    Full,
    /// OpenBSD `dt(4)`-inspired profile: only typed, allocation-free, bounded-WCET hooks.
    MinimalTrace,
    /// Fail-closed mode: all BPF hook attachments are rejected.
    Off,
}

impl BpfHookProfile {
    /// Parses the value component of `moss.bpf_hooks=<value>`.
    pub fn parse_cmdline_value(value: &str) -> Result<Self, HookError> {
        match value {
            "full" => Ok(Self::Full),
            "minimal-trace" => Ok(Self::MinimalTrace),
            "off" => Ok(Self::Off),
            _ => Err(HookError::InvalidProfileValue),
        }
    }

    /// Extracts `moss.bpf_hooks=<value>` from a whitespace-separated kernel command line.
    ///
    /// Defaults to [`Self::Off`] (fail-closed) when absent. If specified multiple times,
    /// the last occurrence wins; any unrecognized value returns [`HookError::InvalidProfileValue`].
    pub fn from_cmdline(cmdline: &str) -> Result<Self, HookError> {
        let mut selected = Self::Off;
        for token in cmdline.split_ascii_whitespace() {
            if let Some(rest) = token.strip_prefix(BPF_HOOKS_CMDLINE_KEY)
                && let Some(val) = rest.strip_prefix('=')
            {
                selected = Self::parse_cmdline_value(val)?;
            }
        }
        Ok(selected)
    }

    /// Returns the canonical CLI string representation of this profile.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::MinimalTrace => "minimal-trace",
            Self::Off => "off",
        }
    }

    /// Checks whether attaching a hook of `kind` is permitted under this profile.
    #[inline]
    pub const fn check_hook_allowed(self, kind: TraceHookKind) -> Result<(), HookError> {
        match self {
            Self::Full => Ok(()),
            Self::MinimalTrace => {
                if kind.is_bounded_typed_trace() {
                    Ok(())
                } else {
                    Err(HookError::DisallowedByMinimalTrace)
                }
            }
            Self::Off => Err(HookError::HooksDisabled),
        }
    }

    /// Boolean predicate matching [`Self::check_hook_allowed`].
    #[inline]
    pub const fn is_hook_allowed(self, kind: TraceHookKind) -> bool {
        self.check_hook_allowed(kind).is_ok()
    }
}

// ---------------------------------------------------------------------------
// 3. `netmap`/VALE-Inspired `AF_XDP` & `sch_bpf` Qdisc Model
// ---------------------------------------------------------------------------

/// `AF_XDP` verdict returned by an XDP program (`XDP_ABORTED`..=`XDP_REDIRECT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum XdpAction {
    /// Program error or invalid state; drop packet and increment abort counter.
    Aborted = 0,
    /// Drop packet immediately without allocating an skb.
    Drop = 1,
    /// Pass packet up to the regular network stack.
    Pass = 2,
    /// Transmit packet back out the ingress interface.
    Tx = 3,
    /// Redirect packet to another interface or `AF_XDP` socket ring.
    Redirect = 4,
}

impl XdpAction {
    /// Converts a raw integer verdict into [`XdpAction`].
    #[inline]
    pub const fn from_raw(raw: u32) -> Result<Self, HookError> {
        match raw {
            0 => Ok(Self::Aborted),
            1 => Ok(Self::Drop),
            2 => Ok(Self::Pass),
            3 => Ok(Self::Tx),
            4 => Ok(Self::Redirect),
            _ => Err(HookError::InvalidArg),
        }
    }

    /// Returns the Linux UAPI integer value for this verdict.
    #[inline]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Zero-copy `AF_XDP` ring descriptor referencing a packet slice inside a UMEM frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XdpRingDesc {
    /// Frame start address within the UMEM virtual address space.
    pub addr: u64,
    /// Packet payload length in bytes.
    pub len: u32,
    /// Leading headroom bytes before the packet payload within the frame.
    pub headroom: u32,
}

/// Bounds descriptor for an `AF_XDP` UMEM region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XdpUmemRegion {
    /// Base offset/address of the UMEM region.
    pub base: u64,
    /// Total byte size of the UMEM region.
    pub size: u64,
    /// Size of each fixed UMEM frame in bytes.
    pub frame_size: u32,
    /// Minimum required headroom before the packet payload.
    pub min_headroom: u32,
}

impl XdpUmemRegion {
    /// Validates that `desc` stays strictly within both its frame and the UMEM region.
    ///
    /// On success returns the validated `(packet_start, packet_end)` range where
    /// `self.base <= packet_start <= packet_end <= self.base + self.size` and
    /// `self.min_headroom <= desc.headroom && desc.headroom + desc.len <= self.frame_size`.
    #[inline]
    pub const fn validate_desc(&self, desc: XdpRingDesc) -> Result<(u64, u64), HookError> {
        if self.size == 0 || self.frame_size == 0 {
            return Err(HookError::InvalidArg);
        }
        if desc.headroom < self.min_headroom {
            return Err(HookError::UmemOutOfBounds);
        }
        let Some(frame_used) = desc.headroom.checked_add(desc.len) else {
            return Err(HookError::Overflow);
        };
        if frame_used > self.frame_size {
            return Err(HookError::UmemOutOfBounds);
        }
        let Some(region_end) = self.base.checked_add(self.size) else {
            return Err(HookError::Overflow);
        };
        if desc.addr < self.base {
            return Err(HookError::UmemOutOfBounds);
        }
        let Some(packet_start) = desc.addr.checked_add(desc.headroom as u64) else {
            return Err(HookError::Overflow);
        };
        let Some(packet_end) = packet_start.checked_add(desc.len as u64) else {
            return Err(HookError::Overflow);
        };
        if packet_end > region_end {
            return Err(HookError::UmemOutOfBounds);
        }
        Ok((packet_start, packet_end))
    }

    /// Validates `desc` and returns a zero-copy byte slice into a zero-based `umem` buffer.
    pub fn slice_packet<'a>(
        &self,
        umem: &'a [u8],
        desc: XdpRingDesc,
    ) -> Result<&'a [u8], HookError> {
        if self.base != 0 || self.size != umem.len() as u64 {
            return Err(HookError::InvalidArg);
        }
        let (start, end) = self.validate_desc(desc)?;
        let start_idx = usize::try_from(start).map_err(|_| HookError::Overflow)?;
        let end_idx = usize::try_from(end).map_err(|_| HookError::Overflow)?;
        umem.get(start_idx..end_idx)
            .ok_or(HookError::UmemOutOfBounds)
    }
}

/// Trusted packet ownership token presented to a `sch_bpf` `struct_ops` Qdisc.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkbToken {
    id: u64,
    epoch: u64,
    len: u32,
}

impl SkbToken {
    /// Mints a trusted token bound to `epoch`.
    #[inline]
    pub const fn mint(id: u64, epoch: u64, len: u32) -> Result<Self, HookError> {
        if id == 0 || len == 0 {
            return Err(HookError::InvalidSkbToken);
        }
        Ok(Self { id, epoch, len })
    }

    /// Returns an explicitly invalid sentinel token for testing fail-closed paths.
    #[inline]
    pub const fn invalid() -> Self {
        Self {
            id: 0,
            epoch: 0,
            len: 0,
        }
    }

    /// Checks whether this token is non-zero, non-empty, and matches `expected_epoch`.
    #[inline]
    pub const fn is_valid_for(self, expected_epoch: u64) -> bool {
        self.id != 0 && self.len != 0 && self.epoch == expected_epoch
    }

    /// Returns the token identifier.
    #[inline]
    pub const fn id(self) -> u64 {
        self.id
    }

    /// Returns the token epoch.
    #[inline]
    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    /// Returns the packet length in bytes.
    #[inline]
    pub const fn len(self) -> u32 {
        self.len
    }

    /// Returns `true` if the packet length is zero.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// Queued entry inside [`SchBpfQueue`], ordered by `(edt_ns, seq)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchBpfEntry {
    /// Earliest Departure Time in nanoseconds.
    pub edt_ns: u64,
    /// Monotonic enqueue sequence number for deterministic FIFO tie-breaking.
    pub seq: u64,
    /// Trusted packet token.
    pub token: SkbToken,
}

impl Ord for SchBpfEntry {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.edt_ns
            .cmp(&other.edt_ns)
            .then_with(|| self.seq.cmp(&other.seq))
            .then_with(|| self.token.id.cmp(&other.token.id))
    }
}

impl PartialOrd for SchBpfEntry {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Bounded Earliest Departure Time (`EDT`) queue modeling a `sch_bpf` `struct_ops` Qdisc.
#[derive(Debug)]
pub struct SchBpfQueue {
    capacity: usize,
    epoch: u64,
    next_seq: u64,
    heap: BinaryHeap<Reverse<SchBpfEntry>>,
}

impl SchBpfQueue {
    /// Creates a new bounded EDT queue with `capacity > 0` and initial token `epoch`.
    pub fn new(capacity: usize, epoch: u64) -> Result<Self, HookError> {
        if capacity == 0 {
            return Err(HookError::InvalidArg);
        }
        Ok(Self {
            capacity,
            epoch,
            next_seq: 0,
            heap: BinaryHeap::with_capacity(capacity.min(64)),
        })
    }

    /// Returns the configured maximum number of queued packets.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the current trusted token epoch.
    #[inline]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the number of currently queued packets.
    #[inline]
    pub fn len(&self) -> usize {
        self.heap.len()
    }

    /// Returns `true` if no packets are queued.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    /// Rotates the token epoch, invalidating tokens minted for previous epochs.
    #[inline]
    pub fn rotate_epoch(&mut self) -> Result<u64, HookError> {
        self.epoch = self.epoch.checked_add(1).ok_or(HookError::Overflow)?;
        Ok(self.epoch)
    }

    /// Enqueues a packet token with Earliest Departure Time `edt_ns`.
    ///
    /// Rejects untrusted/stale tokens with [`HookError::InvalidSkbToken`] and rejects
    /// enqueues past `capacity` with [`HookError::QueueFull`].
    pub fn enqueue(&mut self, token: SkbToken, edt_ns: u64) -> Result<(), HookError> {
        if !token.is_valid_for(self.epoch) {
            return Err(HookError::InvalidSkbToken);
        }
        if self.heap.len() >= self.capacity {
            return Err(HookError::QueueFull);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.checked_add(1).ok_or(HookError::Overflow)?;
        self.heap.push(Reverse(SchBpfEntry { edt_ns, seq, token }));
        Ok(())
    }

    /// Dequeues the packet with the earliest `(edt_ns, seq)`.
    pub fn dequeue(&mut self) -> Option<SchBpfEntry> {
        self.heap.pop().map(|Reverse(entry)| entry)
    }

    /// Dequeues the earliest packet only if its `edt_ns <= now_ns`.
    pub fn dequeue_ready(&mut self, now_ns: u64) -> Option<SchBpfEntry> {
        let peek = self.heap.peek()?;
        if peek.0.edt_ns <= now_ns {
            self.heap.pop().map(|Reverse(entry)| entry)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// 4. `hid-bpf` Descriptor & Report Rewrite Engine
// ---------------------------------------------------------------------------

/// Buffer kind targeted by a `hid-bpf` fixup rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidRewriteTarget {
    /// Device HID report descriptor rewrite (`hid_bpf_rdesc_fixup`).
    ReportDescriptor,
    /// Live HID input report rewrite (`hid_bpf_device_event`).
    InputReport,
}

/// Bounded in-place byte-patch rule for a HID report descriptor or input report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidFixupRule<'a> {
    /// Target buffer kind to which this rule applies.
    pub target: HidRewriteTarget,
    /// Starting byte offset inside the target buffer.
    pub offset: usize,
    /// Replacement bytes written to `buf[offset..offset + replacement.len()]`.
    pub replacement: &'a [u8],
}

/// Validates that a patch at `[offset, offset + patch_len)` fits within `buf_len`
/// and that both `buf_len` and `patch_len` stay within [`MAX_HID_REPORT_LEN`].
#[inline]
pub const fn validate_hid_fixup(
    buf_len: usize,
    offset: usize,
    patch_len: usize,
) -> Result<usize, HookError> {
    if buf_len > MAX_HID_REPORT_LEN {
        return Err(HookError::HidReportTooLarge);
    }
    if patch_len > MAX_HID_REPORT_LEN {
        return Err(HookError::HidPatchOutOfBounds);
    }
    let Some(end) = offset.checked_add(patch_len) else {
        return Err(HookError::Overflow);
    };
    if end > buf_len {
        return Err(HookError::HidPatchOutOfBounds);
    }
    Ok(end)
}

/// Applies a single `hid-bpf` fixup rule in-place if its target matches `target`.
///
/// Returns `Ok(true)` if the rule was applied, `Ok(false)` if skipped due to target
/// mismatch, or an error without modifying `buf`.
pub fn apply_hid_fixup(
    target: HidRewriteTarget,
    buf: &mut [u8],
    rule: &HidFixupRule<'_>,
) -> Result<bool, HookError> {
    if buf.len() > MAX_HID_REPORT_LEN {
        return Err(HookError::HidReportTooLarge);
    }
    if rule.target != target {
        return Ok(false);
    }
    let end = validate_hid_fixup(buf.len(), rule.offset, rule.replacement.len())?;
    buf[rule.offset..end].copy_from_slice(rule.replacement);
    Ok(true)
}

/// Atomically validates and applies a slice of `hid-bpf` fixup rules in-place.
///
/// All matching rules are bounds-checked before any byte in `buf` is modified, so a
/// rejected rule leaves `buf` completely unchanged. Returns the count of rules applied.
pub fn apply_hid_fixups(
    target: HidRewriteTarget,
    buf: &mut [u8],
    rules: &[HidFixupRule<'_>],
) -> Result<usize, HookError> {
    if buf.len() > MAX_HID_REPORT_LEN {
        return Err(HookError::HidReportTooLarge);
    }
    if rules.len() > MAX_HID_FIXUP_RULES {
        return Err(HookError::TooManyFixups);
    }
    // Pass 1: validate every matching rule before mutating `buf`.
    for rule in rules {
        if rule.target == target {
            let _ = validate_hid_fixup(buf.len(), rule.offset, rule.replacement.len())?;
        }
    }
    // Pass 2: apply validated rules in order.
    let mut applied = 0usize;
    for rule in rules {
        if rule.target == target {
            let end = rule.offset + rule.replacement.len();
            buf[rule.offset..end].copy_from_slice(rule.replacement);
            applied += 1;
        }
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn sock_read_xattr_enforces_rcu_spinlock_safe_namespace_and_bounds() {
        let mut store = SockXattrStore::new();
        assert!(store.set("user.systemd.varlink_allow", b"1").is_ok());
        assert!(store.set("user.systemd.rate_limit", b"4").is_ok());

        // Reject forbidden namespaces, empty, bare prefix, NUL, and overlong keys.
        for bad_key in [
            "",
            "user.",
            "user.bad\0key",
            "security.selinux",
            "trusted.overlay",
            "system.posix_acl_access",
        ] {
            assert_eq!(store.set(bad_key, b"x"), Err(HookError::InvalidNamespace));
        }
        let overlong = alloc::format!("user.{}", "a".repeat(MAX_XATTR_NAME_LEN));
        assert_eq!(store.set(&overlong, b"x"), Err(HookError::InvalidNamespace));

        // Oversized value rejected.
        let huge_val = vec![b'z'; MAX_XATTR_VALUE_LEN + 1];
        assert_eq!(store.set("user.big", &huge_val), Err(HookError::InvalidArg));

        let mut buf = [0u8; 8];
        // Missing RCU read lock rejected.
        assert_eq!(
            bpf_sock_read_xattr(
                &store,
                SockXattrCtx {
                    in_rcu_read_lock: false,
                    in_sleepable_ctx: false,
                    require_spinlock_safe: true,
                },
                "user.systemd.varlink_allow",
                &mut buf
            ),
            Err(HookError::MissingRcuLock)
        );
        // Sleeping context rejected when KF_SPINLOCK_SAFE is required.
        assert_eq!(
            bpf_sock_read_xattr(
                &store,
                SockXattrCtx {
                    in_rcu_read_lock: true,
                    in_sleepable_ctx: true,
                    require_spinlock_safe: true,
                },
                "user.systemd.varlink_allow",
                &mut buf
            ),
            Err(HookError::SleepableContextDisallowed)
        );
        // Non-user.* key rejected on read even under valid context.
        assert_eq!(
            bpf_sock_read_xattr(
                &store,
                SockXattrCtx::rcu_spinlock_safe(),
                "security.apparmor",
                &mut buf
            ),
            Err(HookError::InvalidNamespace)
        );
        // Undersized buffer rejected cleanly.
        let mut tiny = [0u8; 0];
        assert_eq!(
            bpf_sock_read_xattr(
                &store,
                SockXattrCtx::rcu_spinlock_safe(),
                "user.systemd.varlink_allow",
                &mut tiny
            ),
            Err(HookError::BufferTooSmall)
        );
        // Valid read returns exact byte count.
        let n = bpf_sock_read_xattr(
            &store,
            SockXattrCtx::rcu_spinlock_safe(),
            "user.systemd.varlink_allow",
            &mut buf,
        )
        .unwrap();
        assert_eq!(&buf[..n], b"1");
        assert_eq!(sock_read_xattr_kfunc_flags(), KfuncFlags::KF_SPINLOCK_SAFE);
    }

    #[test]
    fn systemd_sock_policy_evaluates_varlink_and_rate_limit() {
        let mut store = SockXattrStore::new();
        let ctx = SockXattrCtx::rcu_spinlock_safe();
        let policy = SystemdSockPolicy {
            max_conn_rate: 10,
            require_varlink_allow_on_connect: true,
        };

        // Without varlink_allow, Connect is denied (fail closed) while Bind is allowed.
        assert_eq!(
            evaluate_systemd_sock_policy(SockLsmHook::Connect, &store, ctx, 1, policy),
            Ok(SockPolicyDecision::Deny)
        );
        assert_eq!(
            evaluate_systemd_sock_policy(SockLsmHook::Bind, &store, ctx, 1, policy),
            Ok(SockPolicyDecision::Allow)
        );

        // Enable varlink_allow and set a stricter per-socket rate cap of 3.
        store.set(SYSTEMD_VARLINK_ALLOW_KEY, b"1").unwrap();
        store.set(SYSTEMD_RATE_LIMIT_KEY, b"3").unwrap();
        assert_eq!(
            evaluate_systemd_sock_policy(SockLsmHook::Connect, &store, ctx, 3, policy),
            Ok(SockPolicyDecision::Allow)
        );
        assert_eq!(
            evaluate_systemd_sock_policy(SockLsmHook::Connect, &store, ctx, 4, policy),
            Ok(SockPolicyDecision::Deny)
        );

        // Explicit deny blocks Bind too.
        store.set(SYSTEMD_VARLINK_ALLOW_KEY, b"false").unwrap();
        assert_eq!(
            evaluate_systemd_sock_policy(SockLsmHook::Bind, &store, ctx, 0, policy),
            Ok(SockPolicyDecision::Deny)
        );

        // Missing RCU propagates error rather than returning Allow/Deny.
        let no_rcu = SockXattrCtx {
            in_rcu_read_lock: false,
            in_sleepable_ctx: false,
            require_spinlock_safe: true,
        };
        assert_eq!(
            evaluate_systemd_sock_policy(SockLsmHook::Connect, &store, no_rcu, 0, policy),
            Err(HookError::MissingRcuLock)
        );
    }

    #[test]
    fn minimal_trace_and_off_profiles_enforce_dt4_boundary() {
        assert_eq!(
            BpfHookProfile::from_cmdline("console=ttyS0 quiet"),
            Ok(BpfHookProfile::Off)
        );
        assert_eq!(
            BpfHookProfile::from_cmdline("console=ttyS0 moss.bpf_hooks=minimal-trace"),
            Ok(BpfHookProfile::MinimalTrace)
        );
        assert_eq!(
            BpfHookProfile::from_cmdline("moss.bpf_hooks=full moss.bpf_hooks=off"),
            Ok(BpfHookProfile::Off)
        );
        assert_eq!(
            BpfHookProfile::parse_cmdline_value("unsafe"),
            Err(HookError::InvalidProfileValue)
        );

        for kind in TraceHookKind::ALL {
            assert_eq!(BpfHookProfile::Full.check_hook_allowed(kind), Ok(()));
            assert_eq!(
                BpfHookProfile::Off.check_hook_allowed(kind),
                Err(HookError::HooksDisabled)
            );
        }

        // MinimalTrace rejects dynamic/mutating hooks and permits bounded typed hooks.
        for blocked in [
            TraceHookKind::Kprobe,
            TraceHookKind::Uprobe,
            TraceHookKind::FmodRet,
            TraceHookKind::Fentry,
            TraceHookKind::Fexit,
        ] {
            assert_eq!(
                BpfHookProfile::MinimalTrace.check_hook_allowed(blocked),
                Err(HookError::DisallowedByMinimalTrace)
            );
        }
        for allowed in [
            TraceHookKind::Sdt,
            TraceHookKind::Usdt,
            TraceHookKind::Syscall,
            TraceHookKind::Tracepoint,
            TraceHookKind::Pmu,
        ] {
            assert_eq!(
                BpfHookProfile::MinimalTrace.check_hook_allowed(allowed),
                Ok(())
            );
        }
    }

    #[test]
    fn xdp_ring_bounds_and_sch_bpf_edt_queue() {
        assert_eq!(XdpAction::from_raw(0), Ok(XdpAction::Aborted));
        assert_eq!(XdpAction::from_raw(1), Ok(XdpAction::Drop));
        assert_eq!(XdpAction::from_raw(2), Ok(XdpAction::Pass));
        assert_eq!(XdpAction::from_raw(3), Ok(XdpAction::Tx));
        assert_eq!(XdpAction::from_raw(4), Ok(XdpAction::Redirect));
        assert_eq!(XdpAction::from_raw(5), Err(HookError::InvalidArg));

        let umem_buf = vec![0xAAu8; 4096];
        let region = XdpUmemRegion {
            base: 0,
            size: umem_buf.len() as u64,
            frame_size: 2048,
            min_headroom: 64,
        };
        let good = XdpRingDesc {
            addr: 2048,
            len: 512,
            headroom: 64,
        };
        assert_eq!(region.validate_desc(good), Ok((2112, 2624)));
        assert_eq!(region.slice_packet(&umem_buf, good).unwrap().len(), 512);

        // Insufficient headroom, frame overrun, region overrun, and overflow all rejected.
        assert_eq!(
            region.validate_desc(XdpRingDesc {
                addr: 0,
                len: 64,
                headroom: 32,
            }),
            Err(HookError::UmemOutOfBounds)
        );
        assert_eq!(
            region.validate_desc(XdpRingDesc {
                addr: 0,
                len: 2000,
                headroom: 64,
            }),
            Err(HookError::UmemOutOfBounds)
        );
        assert_eq!(
            region.validate_desc(XdpRingDesc {
                addr: 3900,
                len: 200,
                headroom: 64,
            }),
            Err(HookError::UmemOutOfBounds)
        );
        assert_eq!(
            region.validate_desc(XdpRingDesc {
                addr: u64::MAX - 16,
                len: 32,
                headroom: 64,
            }),
            Err(HookError::Overflow)
        );

        // sch_bpf EDT ordering, FIFO tie-break, bounded capacity, and token validation.
        let mut q = SchBpfQueue::new(3, 7).unwrap();
        let t1 = SkbToken::mint(1, 7, 128).unwrap();
        let t2 = SkbToken::mint(2, 7, 256).unwrap();
        let t3 = SkbToken::mint(3, 7, 64).unwrap();
        let t4 = SkbToken::mint(4, 7, 64).unwrap();
        let stale = SkbToken::mint(5, 6, 64).unwrap();

        assert_eq!(
            q.enqueue(SkbToken::invalid(), 100),
            Err(HookError::InvalidSkbToken)
        );
        assert_eq!(q.enqueue(stale, 100), Err(HookError::InvalidSkbToken));

        q.enqueue(t1, 300).unwrap();
        q.enqueue(t2, 100).unwrap();
        q.enqueue(t3, 100).unwrap();
        assert_eq!(q.enqueue(t4, 50), Err(HookError::QueueFull));

        assert!(q.dequeue_ready(99).is_none());
        let first = q.dequeue_ready(100).unwrap();
        assert_eq!(first.token.id(), 2);
        let second = q.dequeue().unwrap();
        assert_eq!(second.token.id(), 3);
        let third = q.dequeue().unwrap();
        assert_eq!(third.token.id(), 1);
        assert!(q.is_empty());

        let new_epoch = q.rotate_epoch().unwrap();
        assert_eq!(new_epoch, 8);
        assert_eq!(q.enqueue(t1, 10), Err(HookError::InvalidSkbToken));
    }

    #[test]
    fn hid_bpf_descriptor_and_report_rewrite_and_oob_rejection() {
        let mut rdesc = [0x05u8, 0x01, 0x09, 0x06, 0xA1, 0x01];
        let rules = [
            HidFixupRule {
                target: HidRewriteTarget::ReportDescriptor,
                offset: 2,
                replacement: &[0x09, 0x02],
            },
            HidFixupRule {
                target: HidRewriteTarget::InputReport,
                offset: 0,
                replacement: &[0xFF, 0xFF],
            },
        ];
        assert_eq!(
            apply_hid_fixups(HidRewriteTarget::ReportDescriptor, &mut rdesc, &rules),
            Ok(1)
        );
        assert_eq!(rdesc, [0x05, 0x01, 0x09, 0x02, 0xA1, 0x01]);

        let mut report = [0x01u8, 0x02, 0x03, 0x04];
        let original = report;
        // Second rule OOB -> atomic failure leaves buffer untouched.
        let bad_rules = [
            HidFixupRule {
                target: HidRewriteTarget::InputReport,
                offset: 0,
                replacement: &[0x99],
            },
            HidFixupRule {
                target: HidRewriteTarget::InputReport,
                offset: 3,
                replacement: &[0xAA, 0xBB],
            },
        ];
        assert_eq!(
            apply_hid_fixups(HidRewriteTarget::InputReport, &mut report, &bad_rules),
            Err(HookError::HidPatchOutOfBounds)
        );
        assert_eq!(report, original);

        // Overflow rejected cleanly.
        assert_eq!(
            validate_hid_fixup(16, usize::MAX - 2, 8),
            Err(HookError::Overflow)
        );

        // Oversized report buffer rejected.
        let mut huge = vec![0u8; MAX_HID_REPORT_LEN + 1];
        assert_eq!(
            apply_hid_fixups(HidRewriteTarget::InputReport, &mut huge, &[]),
            Err(HookError::HidReportTooLarge)
        );

        // Too many rules rejected.
        let too_many = [HidFixupRule {
            target: HidRewriteTarget::InputReport,
            offset: 0,
            replacement: &[],
        }; MAX_HID_FIXUP_RULES + 1];
        assert_eq!(
            apply_hid_fixups(HidRewriteTarget::InputReport, &mut report, &too_many),
            Err(HookError::TooManyFixups)
        );
    }
}
