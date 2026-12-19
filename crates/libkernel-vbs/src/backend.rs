//! Arch-neutral thin-hypervisor backend trait, VTL identifiers, traps, and error types.

use core::fmt;

use crate::pinned::{PinnedCr, PinnedMsr};

/// Hardware virtualization backend architecture implementing VBS/VSM isolation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsmArch {
    /// AMD-V SVM with Nested Page Tables (`NPT`).
    AmdSvm,
    /// Intel VT-x with Extended Page Tables (`EPT`).
    IntelEpt,
    /// ARMv8/v9 EL2 hypervisor with Stage-2 translation tables.
    Arm64El2,
}

/// Virtual Trust Level identifier separating untrusted kernel (`VTL0`) from secure kernel (`VTL1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VtlId {
    /// Normal kernel world (untrusted relative to L0 and `VTL1`).
    Vtl0,
    /// Isolated trust world (`VTL1`).
    Vtl1,
}

impl VtlId {
    /// Return the opposing trust level.
    #[inline]
    pub const fn other(self) -> Self {
        match self {
            Self::Vtl0 => Self::Vtl1,
            Self::Vtl1 => Self::Vtl0,
        }
    }
}

/// Synchronous isolation trap raised to the L0 thin hypervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapReason {
    /// Nested / Stage-2 page fault (unmapped frame, private frame access, or permission violation).
    Npf,
    /// Attempt to clear a pinned control-register or `EFER` security bit.
    PinnedCrWrite,
    /// Attempt to alter a pinned MSR value (`MSR_LSTAR` or `MSR_CSTAR`).
    PinnedMsrWrite,
    /// Malformed, unauthorized, or out-of-order `VMCALL` VTL switch request.
    InvalidVmcall,
    /// Bounce buffer bounds, alignment, or private-memory overlap violation.
    BounceViolation,
}

impl fmt::Display for TrapReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Npf => "nested page fault",
            Self::PinnedCrWrite => "pinned CR/EFER write rejected",
            Self::PinnedMsrWrite => "pinned MSR write rejected",
            Self::InvalidVmcall => "invalid VMCALL VTL switch",
            Self::BounceViolation => "VMCALL bounce buffer violation",
        };
        f.write_str(label)
    }
}

/// Errors returned by `libkernel-vbs` isolation policy checks and state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VbsError {
    /// `VTL0` attempted to map, execute, or weaken isolation over a protected frame or register.
    IsolationViolation,
    /// Address, length, or alignment is invalid or zero where non-zero is required.
    UnalignedOrEmpty,
    /// Checked physical address range calculation overflowed `u64`.
    AddressOverflow,
    /// Overlapping or duplicate frame/mapping registration.
    RangeConflict,
    /// Fixed-capacity frame or NPT table is full.
    CapacityExceeded,
    /// Referenced physical frame or GPA mapping was not found.
    FrameNotFound,
    /// Invalid lifecycle transition (for example reclaiming without an explicit wipe step).
    InvalidTransition,
    /// Synchronous isolation trap raised to L0.
    Trap(TrapReason),
    /// Pinned register guard has already been locked from L0.
    AlreadyLocked,
    /// `VMCALL` request or response payload exceeded `max_bounce_len`.
    PayloadTooLarge,
    /// Unknown or disallowed `VmcallId` selector.
    InvalidVmcallId,
    /// Requested virtualization architecture is not supported by the active backend.
    UnsupportedArch,
}

impl fmt::Display for VbsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IsolationViolation => f.write_str("VBS/VSM isolation violation"),
            Self::UnalignedOrEmpty => f.write_str("unaligned or empty address range"),
            Self::AddressOverflow => f.write_str("physical address range overflow"),
            Self::RangeConflict => f.write_str("address range conflict"),
            Self::CapacityExceeded => f.write_str("table capacity exceeded"),
            Self::FrameNotFound => f.write_str("frame or mapping not found"),
            Self::InvalidTransition => f.write_str("invalid state transition"),
            Self::Trap(reason) => write!(f, "trap: {reason}"),
            Self::AlreadyLocked => f.write_str("pinned register guard already locked"),
            Self::PayloadTooLarge => f.write_str("VMCALL payload exceeds bounce buffer limit"),
            Self::InvalidVmcallId => f.write_str("invalid VMCALL identifier"),
            Self::UnsupportedArch => f.write_str("unsupported VSM backend architecture"),
        }
    }
}

/// Architecture-neutral thin-hypervisor backend interface implemented by L0 runtime code.
///
/// The policy crate validates all address-space, bounce-buffer, and register invariants
/// purely in safe Rust and delegates low-level hardware operations to a concrete backend.
pub trait VsmBackend {
    /// Hardware virtualization architecture represented by this backend.
    fn arch(&self) -> VsmArch;

    /// Currently active Virtual Trust Level on the executing logical processor.
    fn current_vtl(&self) -> VtlId;

    /// Switch execution context to `target` VTL after policy checks have succeeded.
    fn enter_vtl(&mut self, target: VtlId) -> Result<(), VbsError>;

    /// Invalidate cached Nested / Stage-2 TLB entries for `vtl`.
    fn invalidate_tlb(&mut self, vtl: VtlId) -> Result<(), VbsError>;

    /// Zero a 4 KiB physical page frame identified by page frame number `pfn` from L0.
    fn zero_frame(&mut self, pfn: u64) -> Result<(), VbsError>;

    /// Read the effective value of a pinned control register or `EFER`.
    fn read_pinned_cr(&self, reg: PinnedCr) -> u64;

    /// Read the effective value of a pinned MSR.
    fn read_pinned_msr(&self, msr: PinnedMsr) -> u64;

    /// Record or inject a synchronous isolation trap into the L0 monitor.
    fn raise_trap(&mut self, reason: TrapReason);
}
