//! Bounded, schema-validated `VMCALL` VTL-switch ABI and single-fetch bounce buffer.
//!
//! All `VTL0` -> `VTL1` requests are validated for identifier, payload length, alignment,
//! and non-overlap with `L0Private`/`Vtl1Private` memory, then copied **once** into an
//! L0-owned bounce buffer outside `VTL1` private pages before entering `VTL1`. Responses
//! are copied back out to `VTL0` only after an explicit `VTL1` completion transition, and
//! both internal buffers are zeroed when returning to `Idle`.

#[cfg(not(kani))]
use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

use crate::backend::{TrapReason, VbsError, VtlId};
use crate::npt::{VsmMemoryMap, ranges_overlap};

/// Zeroizes a byte slice with `core::hint::black_box` and a `SeqCst` compiler fence.
///
/// Uses pure safe Rust (`#![forbid(unsafe_code)]`) to discourage dead-store elimination
/// when scrubbing bounce buffers or `VTL1` key slots.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    #[cfg(not(kani))]
    {
        for byte in buf.iter_mut() {
            *byte = black_box(0u8);
            black_box(&*byte);
        }
        compiler_fence(Ordering::SeqCst);
    }
    #[cfg(kani)]
    {
        // Same exact byte-zeroing semantics without per-byte `black_box` pointer escapes
        // that cause CBMC symex explosion on 96-byte bounce buffers.
        let mut i = 0;
        while i < buf.len() {
            buf[i] = 0;
            i += 1;
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Default required byte alignment for `VMCALL` request/response buffers.
pub const DEFAULT_BOUNCE_ALIGN: u64 = 8;

/// Default maximum bounded payload size supported by a standard bounce channel.
pub const DEFAULT_MAX_BOUNCE_LEN: usize = 4096;

/// Half-open physical address range `[start, start + len)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysRange {
    /// Starting physical address.
    pub start: u64,
    /// Length in bytes.
    pub len: u64,
}

impl PhysRange {
    /// Constructs a validated `PhysRange`, rejecting `u64` end overflow.
    pub fn new(start: u64, len: u64) -> Result<Self, VbsError> {
        start.checked_add(len).ok_or(VbsError::AddressOverflow)?;
        Ok(Self { start, len })
    }

    /// Returns the exclusive end address `start + len`.
    pub fn end(self) -> Result<u64, VbsError> {
        self.start
            .checked_add(self.len)
            .ok_or(VbsError::AddressOverflow)
    }

    /// Returns `true` if `self` and `other` share any byte address.
    pub fn overlaps(self, other: Self) -> Result<bool, VbsError> {
        ranges_overlap(self.start, self.len, other.start, other.len)
    }
}

/// Strictly allowlisted `VMCALL` identifiers for `VTL0` -> `VTL1` transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum VmcallId {
    /// Health check / heartbeat to `VTL1`.
    Ping = 0x0001,
    /// Query `VTL1` security capability bitmap.
    GetCapability = 0x0002,
    /// Request `VTL1` verification of a kernel/module code measurement (`M8.6b`).
    VerifyModule = 0x0010,
    /// Request `VTL1` policy sealing operation.
    SealPolicy = 0x0011,
    /// Request a `VTL1`-protected attestation quote.
    ReadTpmQuote = 0x0020,
    /// Invoke a `VTL1` Moss-ZFS key-vault RPC (`M8.6c.1`).
    ZfsVaultRpc = 0x0030,
}

impl VmcallId {
    /// Decodes a raw `VMCALL` selector, rejecting unknown values fail-closed.
    pub const fn from_raw(raw: u64) -> Result<Self, VbsError> {
        match raw {
            0x0001 => Ok(Self::Ping),
            0x0002 => Ok(Self::GetCapability),
            0x0010 => Ok(Self::VerifyModule),
            0x0011 => Ok(Self::SealPolicy),
            0x0020 => Ok(Self::ReadTpmQuote),
            0x0030 => Ok(Self::ZfsVaultRpc),
            _ => Err(VbsError::InvalidVmcallId),
        }
    }

    /// Returns the raw numeric ABI identifier.
    #[inline]
    pub const fn as_raw(self) -> u64 {
        self as u64
    }
}

/// Explicit state machine governing a single `VTL0` -> `VTL1` `VMCALL` round-trip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmcallState {
    /// Channel is idle; `VTL0` may submit a new request.
    Idle,
    /// Request snapshot has been validated and copied once into L0-owned bounce memory.
    RequestCaptured,
    /// Execution is inside `VTL1`; only `VTL1` may post the response and complete.
    InVtl1,
    /// `VTL1` completed explicitly; `VTL0` may copy out the response once.
    ResponseReady,
}

/// Validated metadata header for a `VTL0` -> `VTL1` `VMCALL` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmcallRequestHeader {
    /// Allowlisted operation identifier.
    pub id: VmcallId,
    /// Caller-supplied request buffer address in `VTL0` space.
    pub req_gpa: u64,
    /// Request payload length in bytes.
    pub req_len: usize,
    /// Caller-supplied response buffer address in `VTL0` space.
    pub resp_gpa: u64,
    /// Capacity of the caller response buffer in bytes.
    pub resp_cap: usize,
}

/// L0-owned single-fetch copy-in / copy-out bounce channel outside `VTL1` private memory.
///
/// Once [`Self::begin_vmcall`] copies the request bytes into `req_buf`, subsequent changes
/// to the caller's memory cannot affect the snapshot delivered by [`Self::enter_vtl1`],
/// preventing TOCTOU / double-fetch attacks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BounceChannel<const MAX_LEN: usize = 256> {
    state: VmcallState,
    active_id: Option<VmcallId>,
    max_bounce_len: usize,
    align: u64,
    bounce_range: PhysRange,
    req_buf: [u8; MAX_LEN],
    req_len: usize,
    resp_buf: [u8; MAX_LEN],
    resp_len: usize,
    resp_dest_gpa: u64,
    resp_dest_cap: usize,
    snapshot_fetches: u64,
}

impl<const MAX_LEN: usize> BounceChannel<MAX_LEN> {
    /// Creates a new bounce channel after verifying alignment, capacity, and non-overlap
    /// with every `L0Private`, `Vtl1Private`, and `Wiping` frame in `mem_map`.
    pub fn new<const M: usize>(
        max_bounce_len: usize,
        align: u64,
        bounce_range: PhysRange,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<Self, VbsError> {
        if max_bounce_len == 0 || max_bounce_len > MAX_LEN {
            return Err(VbsError::UnalignedOrEmpty);
        }
        if align == 0 || !align.is_power_of_two() {
            return Err(VbsError::UnalignedOrEmpty);
        }
        bounce_range.end()?;
        if bounce_range.len < max_bounce_len as u64 {
            return Err(VbsError::Trap(TrapReason::BounceViolation));
        }
        if (bounce_range.start & (align - 1)) != 0 {
            return Err(VbsError::Trap(TrapReason::BounceViolation));
        }
        if mem_map.range_overlaps_private(bounce_range.start, bounce_range.len)? {
            return Err(VbsError::IsolationViolation);
        }
        Ok(Self {
            state: VmcallState::Idle,
            active_id: None,
            max_bounce_len,
            align,
            bounce_range,
            req_buf: [0u8; MAX_LEN],
            req_len: 0,
            resp_buf: [0u8; MAX_LEN],
            resp_len: 0,
            resp_dest_gpa: 0,
            resp_dest_cap: 0,
            snapshot_fetches: 0,
        })
    }

    /// Returns the current state of the `VMCALL` switch state machine.
    #[inline]
    pub const fn state(&self) -> VmcallState {
        self.state
    }

    /// Returns the configured maximum payload length for this channel.
    #[inline]
    pub const fn max_bounce_len(&self) -> usize {
        self.max_bounce_len
    }

    /// Returns the physical range of the L0-owned bounce buffer.
    #[inline]
    pub const fn bounce_range(&self) -> PhysRange {
        self.bounce_range
    }

    /// Returns the number of times the active request snapshot was fetched from `VTL0`.
    ///
    /// Always `0` when `Idle` and `1` during `RequestCaptured`, `InVtl1`, and `ResponseReady`.
    #[inline]
    pub const fn snapshot_fetches(&self) -> u64 {
        self.snapshot_fetches
    }

    /// Validates a `VTL0` `VMCALL` request and performs a single copy-in into L0-owned
    /// bounce memory (`Idle` -> `RequestCaptured`).
    pub fn begin_vmcall<const M: usize>(
        &mut self,
        caller: VtlId,
        header: VmcallRequestHeader,
        src_snapshot: &[u8],
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<(), VbsError> {
        if caller != VtlId::Vtl0 || self.state != VmcallState::Idle {
            return Err(VbsError::Trap(TrapReason::InvalidVmcall));
        }
        if header.req_len > self.max_bounce_len || header.resp_cap > self.max_bounce_len {
            return Err(VbsError::PayloadTooLarge);
        }
        if src_snapshot.len() != header.req_len {
            return Err(VbsError::Trap(TrapReason::BounceViolation));
        }
        let align_mask = self.align - 1;
        if (header.req_gpa & align_mask) != 0 || (header.resp_gpa & align_mask) != 0 {
            return Err(VbsError::Trap(TrapReason::BounceViolation));
        }

        let req_range = PhysRange::new(header.req_gpa, header.req_len as u64)?;
        let resp_range = PhysRange::new(header.resp_gpa, header.resp_cap as u64)?;

        if mem_map.range_overlaps_private(req_range.start, req_range.len)?
            || mem_map.range_overlaps_private(resp_range.start, resp_range.len)?
            || mem_map.range_overlaps_private(self.bounce_range.start, self.bounce_range.len)?
        {
            return Err(VbsError::Trap(TrapReason::BounceViolation));
        }
        if req_range.overlaps(self.bounce_range)? || resp_range.overlaps(self.bounce_range)? {
            return Err(VbsError::Trap(TrapReason::BounceViolation));
        }

        // Single-fetch copy-in: scrub stale bytes first, then copy caller snapshot once.
        self.req_buf = [0u8; MAX_LEN];
        self.resp_buf = [0u8; MAX_LEN];
        self.req_buf[..header.req_len].copy_from_slice(src_snapshot);
        self.req_len = header.req_len;
        self.resp_len = 0;
        self.resp_dest_gpa = header.resp_gpa;
        self.resp_dest_cap = header.resp_cap;
        self.active_id = Some(header.id);
        self.snapshot_fetches = 1;
        self.state = VmcallState::RequestCaptured;
        Ok(())
    }

    /// Hands the captured immutable request snapshot to `VTL1` (`RequestCaptured` -> `InVtl1`).
    pub fn enter_vtl1(&mut self) -> Result<(VmcallId, &[u8]), VbsError> {
        if self.state != VmcallState::RequestCaptured {
            return Err(VbsError::Trap(TrapReason::InvalidVmcall));
        }
        let id = self
            .active_id
            .ok_or(VbsError::Trap(TrapReason::InvalidVmcall))?;
        self.state = VmcallState::InVtl1;
        Ok((id, &self.req_buf[..self.req_len]))
    }

    /// Records the `VTL1` response and transitions `InVtl1` -> `ResponseReady`.
    pub fn complete_vtl1(&mut self, caller: VtlId, response: &[u8]) -> Result<(), VbsError> {
        if caller != VtlId::Vtl1 || self.state != VmcallState::InVtl1 {
            return Err(VbsError::Trap(TrapReason::InvalidVmcall));
        }
        if response.len() > self.resp_dest_cap || response.len() > self.max_bounce_len {
            return Err(VbsError::PayloadTooLarge);
        }
        self.resp_buf = [0u8; MAX_LEN];
        self.resp_buf[..response.len()].copy_from_slice(response);
        self.resp_len = response.len();
        self.state = VmcallState::ResponseReady;
        Ok(())
    }

    /// Copies the completed `VTL1` response back to `VTL0`, scrubs internal bounce buffers,
    /// and resets the state machine to `Idle`.
    pub fn copy_out_response(&mut self, caller: VtlId, dst: &mut [u8]) -> Result<usize, VbsError> {
        if caller != VtlId::Vtl0 || self.state != VmcallState::ResponseReady {
            return Err(VbsError::Trap(TrapReason::InvalidVmcall));
        }
        if dst.len() < self.resp_len {
            return Err(VbsError::Trap(TrapReason::BounceViolation));
        }
        let written = self.resp_len;
        dst[..written].copy_from_slice(&self.resp_buf[..written]);
        self.abort();
        Ok(written)
    }

    /// Immediately zeroizes the captured request buffer inside the bounce channel.
    ///
    /// Used by sensitive `VTL1` handlers (such as `SealAndRegister`) to scrub ingress
    /// key material before constructing or returning a response handle.
    pub fn zeroize_request_buf(&mut self) {
        zeroize_bytes(&mut self.req_buf);
        self.req_len = 0;
    }

    /// Returns a read-only view of the internal request buffer for post-scrub verification.
    #[cfg(any(test, kani))]
    pub fn request_buf_raw(&self) -> &[u8] {
        &self.req_buf
    }

    /// Returns a read-only view of the internal response buffer for leakage verification.
    #[cfg(any(test, kani))]
    pub fn response_buf_raw(&self) -> &[u8] {
        &self.resp_buf
    }

    /// Scrubs internal bounce buffers and resets the state machine to [`VmcallState::Idle`].
    pub fn abort(&mut self) {
        zeroize_bytes(&mut self.req_buf);
        zeroize_bytes(&mut self.resp_buf);
        self.req_len = 0;
        self.resp_len = 0;
        self.resp_dest_gpa = 0;
        self.resp_dest_cap = 0;
        self.active_id = None;
        self.snapshot_fetches = 0;
        self.state = VmcallState::Idle;
    }
}
