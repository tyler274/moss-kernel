//! Pure-safe Kernel Address Space Isolation (ASI), `memfd_secret(2)`, and
//! AMD Zen 5 speculative-execution hygiene policy models.
//!
//! This module provides hardware-independent, `#![forbid(unsafe_code)]`
//! state machines and policy planners for:
//!
//! - **Boot-time configuration & per-partition overrides**
//!   ([`SecurityBootConfig`], [`AsiMode`], [`SpecMitigationMode`],
//!   [`PartitionSecurityOverride`]): parses `moss.asi=strict|vmm-only|off` and
//!   `moss.spec_mitigations=strict|balanced|off`, rejecting malformed or
//!   duplicate tokens cleanly. Untrusted partitions cannot opt out of
//!   isolation even if override flags are set directly.
//! - **ASI page-table view model** ([`AsiAddressSpaceModel`]): tracks
//!   [`KernelView::FullKernel`] versus [`KernelView::ReducedUntrusted`] across
//!   classified frames ([`FrameClass`]). Enforces that [`FrameClass::ZfsKey`],
//!   [`FrameClass::MemfdSecret`], and sibling [`FrameClass::TenantRam`] frames
//!   are strictly unmapped in `ReducedUntrusted`, and that `MemfdSecret` is
//!   never mapped in `FullKernel` either.
//! - **`memfd_secret(2)` frame store** ([`MemfdSecretStore`],
//!   [`ZeroizeGuard`]): models syscall `447` secret-only backing frames kept
//!   unmapped from kernel KVA and direct-map tables and marked non-swappable.
//!   Released frames are unconditionally zeroized and verified before
//!   re-entering the free pool; double-free, stale generations, out-of-range
//!   accesses, and KVA/direct-map/swap exposure attempts are rejected.
//! - **Zen 5 speculative-execution barrier planner** ([`Zen5SpecHygiene`]):
//!   maps [`CpuSpecCaps`], [`SecurityBootConfig`], [`TransitionKind`], and
//!   [`PartitionSecurityOverride`] to an exact [`BarrierPlan`], reporting
//!   explicit [`SpecFallbackFlags`] when hardware lacks a required mitigation.
//!
//! ## Pure-safe design
//!
//! This module forbids `unsafe` code and does not touch `CR3`, MSRs, or live
//! page tables directly. Architecture-specific wiring (`src/arch/x86_64/` and
//! `moss-ostd`) executes the transitions, `CR3` switches, and `IBPB`/`STIBP`/
//! `VERW` instructions planned here.

#![forbid(unsafe_code)]

use crate::PAGE_SIZE;
use alloc::{boxed::Box, vec, vec::Vec};
use core::hint::black_box;

/// Linux x86_64 syscall number for `memfd_secret(2)`.
pub const SYS_MEMFD_SECRET: u64 = 447;

/// Kernel Address Space Isolation (ASI) operating mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AsiMode {
    /// Switch to the reduced kernel view on all untrusted transitions
    /// (VM exits, generic I/O, syscall entry/exit).
    #[default]
    Strict,
    /// Switch to the reduced kernel view only on untrusted VM exits.
    VmmOnly,
    /// Disable ASI reduced-view `CR3` switches.
    Off,
}

impl AsiMode {
    /// Parses a canonical lowercase `moss.asi=` token value.
    pub fn from_str_token(value: &str) -> Result<Self, AsiConfigError> {
        match value {
            "strict" => Ok(Self::Strict),
            "vmm-only" => Ok(Self::VmmOnly),
            "off" => Ok(Self::Off),
            _ => Err(AsiConfigError::InvalidAsiValue),
        }
    }

    /// Returns the canonical lowercase cmdline representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::VmmOnly => "vmm-only",
            Self::Off => "off",
        }
    }
}

/// Speculative-execution mitigation mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SpecMitigationMode {
    /// Emit all applicable speculative-execution barriers on untrusted
    /// transitions.
    #[default]
    Strict,
    /// Selective barriers tailored to transition cost while keeping `IBPB`
    /// and `VERW` on high-risk boundaries.
    Balanced,
    /// Disable speculative-execution barriers (explicit opt-out only).
    Off,
}

impl SpecMitigationMode {
    /// Parses a canonical lowercase `moss.spec_mitigations=` token value.
    pub fn from_str_token(value: &str) -> Result<Self, AsiConfigError> {
        match value {
            "strict" => Ok(Self::Strict),
            "balanced" => Ok(Self::Balanced),
            "off" => Ok(Self::Off),
            _ => Err(AsiConfigError::InvalidSpecMitigationValue),
        }
    }

    /// Returns the canonical lowercase cmdline representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Balanced => "balanced",
            Self::Off => "off",
        }
    }
}

/// Errors produced when parsing `moss.asi` / `moss.spec_mitigations` tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsiConfigError {
    /// Value after `moss.asi=` is not one of `strict`, `vmm-only`, or `off`.
    InvalidAsiValue,
    /// Value after `moss.spec_mitigations=` is not one of `strict`,
    /// `balanced`, or `off`.
    InvalidSpecMitigationValue,
    /// A `moss.asi` or `moss.spec_mitigations` token lacked an `=` separator.
    MalformedToken,
    /// `moss.asi=` appeared more than once on the command line.
    DuplicateAsiOption,
    /// `moss.spec_mitigations=` appeared more than once on the command line.
    DuplicateSpecMitigationOption,
}

/// Parsed boot-time ASI and speculative-execution mitigation configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityBootConfig {
    /// Selected ASI mode (`moss.asi=`).
    pub asi_mode: AsiMode,
    /// Selected speculative-execution mitigation mode
    /// (`moss.spec_mitigations=`).
    pub spec_mode: SpecMitigationMode,
}

impl SecurityBootConfig {
    /// Parses `moss.asi=strict|vmm-only|off` and
    /// `moss.spec_mitigations=strict|balanced|off` from a kernel command line.
    ///
    /// Unrelated tokens are ignored. Invalid values, missing `=` separators,
    /// and duplicate occurrences of either key are rejected.
    pub fn parse_cmdline(cmdline: &str) -> Result<Self, AsiConfigError> {
        let mut asi_mode: Option<AsiMode> = None;
        let mut spec_mode: Option<SpecMitigationMode> = None;

        for token in cmdline.split_ascii_whitespace() {
            if token == "moss.asi" || token == "moss.spec_mitigations" {
                return Err(AsiConfigError::MalformedToken);
            }
            if let Some(value) = token.strip_prefix("moss.asi=") {
                if asi_mode.is_some() {
                    return Err(AsiConfigError::DuplicateAsiOption);
                }
                asi_mode = Some(AsiMode::from_str_token(value)?);
            } else if let Some(value) = token.strip_prefix("moss.spec_mitigations=") {
                if spec_mode.is_some() {
                    return Err(AsiConfigError::DuplicateSpecMitigationOption);
                }
                spec_mode = Some(SpecMitigationMode::from_str_token(value)?);
            }
        }

        Ok(Self {
            asi_mode: asi_mode.unwrap_or_default(),
            spec_mode: spec_mode.unwrap_or_default(),
        })
    }
}

/// Unique identifier for a tenant or guest VM isolation domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TenantId(pub u64);

/// Per-partition / per-VM override policy allowing explicitly trusted
/// low-latency paths (`RT-M8`, 400G RDMA, gaming fast paths) to opt out of
/// extra `CR3` switches and `IBPB`/`VERW` barriers while preserving strict
/// isolation for untrusted tenants.
///
/// All `skip_*` queries fail closed unless `trusted_fast_path` is `true`, so
/// even a directly constructed override cannot weaken an untrusted tenant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PartitionSecurityOverride {
    /// `true` only when the partition/VM is attested as a trusted fast-path
    /// domain.
    pub trusted_fast_path: bool,
    /// Opt out of extra ASI `CR3` switches on [`TransitionKind::TrustedRtFastPath`].
    pub skip_asi_cr3_switch: bool,
    /// Opt out of `IBPB` on [`TransitionKind::TrustedRtFastPath`].
    pub skip_ibpb: bool,
    /// Opt out of `VERW` buffer clear on [`TransitionKind::TrustedRtFastPath`].
    pub skip_verw: bool,
}

impl PartitionSecurityOverride {
    /// Strict isolation profile for untrusted tenants (no opt-outs).
    #[must_use]
    pub const fn strict_untrusted() -> Self {
        Self {
            trusted_fast_path: false,
            skip_asi_cr3_switch: false,
            skip_ibpb: false,
            skip_verw: false,
        }
    }

    /// Trusted fast-path profile for `RT-M8`, 400G RDMA, or gaming partitions
    /// opting out of extra `CR3` switches and `IBPB`/`VERW` barriers.
    #[must_use]
    pub const fn trusted_rt_fast_path() -> Self {
        Self {
            trusted_fast_path: true,
            skip_asi_cr3_switch: true,
            skip_ibpb: true,
            skip_verw: true,
        }
    }

    /// Returns `true` iff this override is internally consistent (no `skip_*`
    /// flags set without `trusted_fast_path`).
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.trusted_fast_path || (!self.skip_asi_cr3_switch && !self.skip_ibpb && !self.skip_verw)
    }

    /// Returns `true` iff skipping the ASI `CR3` switch is permitted.
    #[must_use]
    pub const fn allows_asi_skip(self) -> bool {
        self.trusted_fast_path && self.skip_asi_cr3_switch
    }

    /// Returns `true` iff skipping `IBPB` is permitted.
    #[must_use]
    pub const fn allows_ibpb_skip(self) -> bool {
        self.trusted_fast_path && self.skip_ibpb
    }

    /// Returns `true` iff skipping `VERW` is permitted.
    #[must_use]
    pub const fn allows_verw_skip(self) -> bool {
        self.trusted_fast_path && self.skip_verw
    }
}

/// Kernel page-table view managed by [`AsiAddressSpaceModel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelView {
    /// Complete kernel page tables (used only in trusted kernel execution).
    FullKernel,
    /// Restricted kernel page tables excluding `ZfsKey`, `MemfdSecret`, and
    /// sibling `TenantRam` frames.
    ReducedUntrusted,
}

/// Security classification of a physical frame tracked by ASI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameClass {
    /// Kernel executable text allowed in both full and reduced views.
    KernelText,
    /// Non-secret shared kernel data allowed in both views.
    SharedData,
    /// ZFS encryption key material (strictly unmapped in `ReducedUntrusted`).
    ZfsKey,
    /// `memfd_secret(2)` memory (strictly unmapped in both `ReducedUntrusted`
    /// and kernel `FullKernel` / direct-map views).
    MemfdSecret,
    /// Guest or tenant RAM owned by a specific [`TenantId`].
    TenantRam(TenantId),
}

/// Execution boundary transition kind driving ASI view selection and
/// speculative-execution barrier planning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionKind {
    /// Untrusted VM exit into the host kernel/hypervisor.
    VmExit,
    /// Generic I/O trap or interrupt/completion handling.
    GenericIo,
    /// Userspace-to-kernel syscall entry.
    SyscallEntry,
    /// Kernel-to-userspace syscall exit.
    SyscallExit,
    /// Fast-path transition for a trusted `RT-M8` / 400G RDMA / gaming domain.
    TrustedRtFastPath,
}

/// Errors returned by [`AsiAddressSpaceModel`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsiError {
    /// A frame with this identifier is already registered.
    DuplicateFrame(u64),
    /// No frame with this identifier exists in the model.
    UnknownFrame(u64),
    /// Requested mapping violates ASI view isolation policy.
    ForbiddenMapping {
        /// Physical frame identifier.
        frame_id: u64,
        /// Classification of the frame.
        class: FrameClass,
        /// Target view that forbids the mapping.
        view: KernelView,
    },
    /// An untrusted partition attempted to supply `skip_*` override flags.
    UntrustedFastPathOverride,
}

/// Per-frame mapping state inside [`AsiAddressSpaceModel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsiFrameEntry {
    /// Unique physical frame identifier (e.g. PFN).
    pub frame_id: u64,
    /// Security classification of this frame.
    pub class: FrameClass,
    /// Whether the frame is mapped in [`KernelView::FullKernel`].
    pub mapped_full: bool,
    /// Whether the frame is mapped in [`KernelView::ReducedUntrusted`].
    pub mapped_reduced: bool,
}

/// Returns `true` iff a frame of `class` may be mapped in
/// [`KernelView::ReducedUntrusted`] while `active_tenant` is executing.
#[must_use]
pub const fn class_allowed_in_reduced(class: FrameClass, active_tenant: Option<TenantId>) -> bool {
    match class {
        FrameClass::KernelText | FrameClass::SharedData => true,
        FrameClass::ZfsKey | FrameClass::MemfdSecret => false,
        FrameClass::TenantRam(owner) => match active_tenant {
            Some(active) => active.0 == owner.0,
            None => false,
        },
    }
}

/// Returns `true` iff a frame of `class` may be mapped in
/// [`KernelView::FullKernel`] (kernel KVA / direct map).
#[must_use]
pub const fn class_allowed_in_full(class: FrameClass) -> bool {
    !matches!(class, FrameClass::MemfdSecret)
}

/// Determines whether a transition requires switching to
/// [`KernelView::ReducedUntrusted`].
///
/// Fails closed if `override_cfg` sets `skip_asi_cr3_switch` without
/// `trusted_fast_path`.
#[must_use]
pub const fn requires_reduced_view(
    mode: AsiMode,
    transition: TransitionKind,
    override_cfg: PartitionSecurityOverride,
) -> bool {
    match mode {
        AsiMode::Off => false,
        AsiMode::Strict => match transition {
            TransitionKind::TrustedRtFastPath => !override_cfg.allows_asi_skip(),
            TransitionKind::VmExit
            | TransitionKind::GenericIo
            | TransitionKind::SyscallEntry
            | TransitionKind::SyscallExit => true,
        },
        AsiMode::VmmOnly => matches!(transition, TransitionKind::VmExit),
    }
}

/// Pure-safe model of `FullKernel` vs `ReducedUntrusted` kernel page tables.
#[derive(Clone, Debug)]
pub struct AsiAddressSpaceModel {
    mode: AsiMode,
    active_view: KernelView,
    active_tenant: Option<TenantId>,
    frames: Vec<AsiFrameEntry>,
}

impl AsiAddressSpaceModel {
    /// Creates an empty address-space model enforcing `mode`.
    #[must_use]
    pub const fn new(mode: AsiMode) -> Self {
        Self {
            mode,
            active_view: KernelView::FullKernel,
            active_tenant: None,
            frames: Vec::new(),
        }
    }

    /// Returns the configured [`AsiMode`].
    #[must_use]
    pub const fn mode(&self) -> AsiMode {
        self.mode
    }

    /// Returns the currently active [`KernelView`].
    #[must_use]
    pub const fn active_view(&self) -> KernelView {
        self.active_view
    }

    /// Returns the tenant currently bound to the reduced view, if any.
    #[must_use]
    pub const fn active_tenant(&self) -> Option<TenantId> {
        self.active_tenant
    }

    /// Returns the number of tracked frames.
    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Registers a frame and its initial view mappings.
    ///
    /// Rejects duplicate `frame_id`, any `FullKernel` mapping of
    /// [`FrameClass::MemfdSecret`], and any `ReducedUntrusted` mapping of
    /// [`FrameClass::ZfsKey`], [`FrameClass::MemfdSecret`], or non-active
    /// [`FrameClass::TenantRam`].
    pub fn register_frame(
        &mut self,
        frame_id: u64,
        class: FrameClass,
        map_in_full: bool,
        map_in_reduced: bool,
    ) -> Result<(), AsiError> {
        if self.frames.iter().any(|f| f.frame_id == frame_id) {
            return Err(AsiError::DuplicateFrame(frame_id));
        }
        if map_in_full && !class_allowed_in_full(class) {
            return Err(AsiError::ForbiddenMapping {
                frame_id,
                class,
                view: KernelView::FullKernel,
            });
        }
        if map_in_reduced && !class_allowed_in_reduced(class, self.active_tenant) {
            return Err(AsiError::ForbiddenMapping {
                frame_id,
                class,
                view: KernelView::ReducedUntrusted,
            });
        }
        self.frames.push(AsiFrameEntry {
            frame_id,
            class,
            mapped_full: map_in_full,
            mapped_reduced: map_in_reduced,
        });
        Ok(())
    }

    /// Maps an already-registered frame into `view`, enforcing ASI isolation.
    pub fn map_in_view(&mut self, frame_id: u64, view: KernelView) -> Result<(), AsiError> {
        let active_tenant = self.active_tenant;
        let entry = self
            .frames
            .iter_mut()
            .find(|f| f.frame_id == frame_id)
            .ok_or(AsiError::UnknownFrame(frame_id))?;

        match view {
            KernelView::FullKernel => {
                if !class_allowed_in_full(entry.class) {
                    return Err(AsiError::ForbiddenMapping {
                        frame_id,
                        class: entry.class,
                        view,
                    });
                }
                entry.mapped_full = true;
            }
            KernelView::ReducedUntrusted => {
                if !class_allowed_in_reduced(entry.class, active_tenant) {
                    return Err(AsiError::ForbiddenMapping {
                        frame_id,
                        class: entry.class,
                        view,
                    });
                }
                entry.mapped_reduced = true;
            }
        }
        Ok(())
    }

    /// Unmaps an already-registered frame from `view`.
    pub fn unmap_from_view(&mut self, frame_id: u64, view: KernelView) -> Result<(), AsiError> {
        let entry = self
            .frames
            .iter_mut()
            .find(|f| f.frame_id == frame_id)
            .ok_or(AsiError::UnknownFrame(frame_id))?;
        match view {
            KernelView::FullKernel => entry.mapped_full = false,
            KernelView::ReducedUntrusted => entry.mapped_reduced = false,
        }
        Ok(())
    }

    /// Queries whether `frame_id` is currently mapped in `view`.
    #[must_use]
    pub fn is_mapped_in(&self, frame_id: u64, view: KernelView) -> Option<bool> {
        let entry = self.frames.iter().find(|f| f.frame_id == frame_id)?;
        Some(match view {
            KernelView::FullKernel => entry.mapped_full,
            KernelView::ReducedUntrusted => entry.mapped_reduced,
        })
    }

    /// Executes a domain transition and switches to `ReducedUntrusted` when
    /// required by [`Self::mode`], `transition`, and `override_cfg`.
    ///
    /// When entering `ReducedUntrusted`, any `ZfsKey`, `MemfdSecret`, and
    /// sibling `TenantRam` mappings are unconditionally scrubbed from the
    /// reduced view. Rejects inconsistent overrides that set `skip_*` without
    /// `trusted_fast_path`.
    pub fn enter_transition(
        &mut self,
        transition: TransitionKind,
        tenant: Option<TenantId>,
        override_cfg: PartitionSecurityOverride,
    ) -> Result<KernelView, AsiError> {
        if !override_cfg.is_valid() {
            return Err(AsiError::UntrustedFastPathOverride);
        }

        if requires_reduced_view(self.mode, transition, override_cfg) {
            self.active_view = KernelView::ReducedUntrusted;
            self.active_tenant = tenant;
            for entry in &mut self.frames {
                if !class_allowed_in_reduced(entry.class, tenant) {
                    entry.mapped_reduced = false;
                }
            }
        } else {
            self.active_view = KernelView::FullKernel;
            self.active_tenant = None;
            for entry in &mut self.frames {
                if !class_allowed_in_reduced(entry.class, None) {
                    entry.mapped_reduced = false;
                }
            }
        }
        Ok(self.active_view)
    }

    /// Returns to [`KernelView::FullKernel`] and clears all tenant-scoped
    /// mappings from the reduced view.
    pub fn exit_to_full_kernel(&mut self) {
        self.active_view = KernelView::FullKernel;
        self.active_tenant = None;
        for entry in &mut self.frames {
            if !class_allowed_in_reduced(entry.class, None) {
                entry.mapped_reduced = false;
            }
        }
    }

    /// Verifies that no `ZfsKey`, `MemfdSecret`, or sibling `TenantRam` frame
    /// is mapped in `ReducedUntrusted`, and no `MemfdSecret` frame is mapped
    /// in `FullKernel`.
    #[must_use]
    pub fn is_isolation_clean(&self) -> bool {
        self.frames.iter().all(|entry| {
            let full_ok = !entry.mapped_full || class_allowed_in_full(entry.class);
            let reduced_ok =
                !entry.mapped_reduced || class_allowed_in_reduced(entry.class, self.active_tenant);
            full_ok && reduced_ok
        })
    }
}

/// Opaque generation-stamped handle to a `memfd_secret(2)` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecretFrameId {
    /// Backing slot index inside [`MemfdSecretStore`].
    pub slot: usize,
    /// Monotonic generation stamped at allocation time.
    pub generation: u64,
}

/// Errors produced by [`MemfdSecretStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemfdSecretError {
    /// No free secret frames remain in the store.
    OutOfMemory,
    /// Handle slot is out of bounds or its generation does not match.
    InvalidHandle,
    /// Frame was already freed and cannot be freed again.
    DoubleFree,
    /// Requested `(offset, len)` overflows or exceeds the frame size.
    OutOfRange {
        /// Requested byte offset.
        offset: usize,
        /// Requested byte length.
        len: usize,
        /// Store frame size in bytes.
        frame_size: usize,
    },
    /// Mapping a `memfd_secret(2)` frame into kernel KVA is forbidden.
    KvaExposureDenied,
    /// Mapping a `memfd_secret(2)` frame into the kernel direct map is forbidden.
    DirectMapExposureDenied,
    /// Marking a `memfd_secret(2)` frame swappable is forbidden.
    SwapExposureDenied,
    /// `frame_size` must be non-zero.
    InvalidFrameSize,
    /// `frame_count` must be non-zero.
    ZeroCapacity,
    /// `base_pfn + frame_count` overflowed `u64`.
    PfnOverflow,
    /// Post-wipe verification detected a non-zero byte (fail-closed).
    ZeroizeIncomplete,
}

fn check_frame_range(
    offset: usize,
    len: usize,
    frame_size: usize,
) -> Result<usize, MemfdSecretError> {
    let end = offset
        .checked_add(len)
        .ok_or(MemfdSecretError::OutOfRange {
            offset,
            len,
            frame_size,
        })?;
    if end > frame_size {
        return Err(MemfdSecretError::OutOfRange {
            offset,
            len,
            frame_size,
        });
    }
    Ok(end)
}

/// Pure-safe wipe helper that overwrites every byte in `buf` with `0` and
/// passes the buffer through [`core::hint::black_box`] to inhibit dead-store
/// elimination.
pub fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    // Keep the zero writes observable without leaving `forbid(unsafe_code)`.
    let _ = black_box(buf as *const [u8]);
    if let Some(first) = buf.first() {
        let _ = black_box(*first);
    }
    if let Some(last) = buf.last() {
        let _ = black_box(*last);
    }
}

/// RAII guard guaranteeing that a mutable secret buffer is wiped before the
/// guard is dropped, even on early return or unwinding.
pub struct ZeroizeGuard<'a> {
    buf: &'a mut [u8],
    zeroized: bool,
}

impl<'a> ZeroizeGuard<'a> {
    /// Wraps `buf` so it is unconditionally wiped when released.
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            zeroized: false,
        }
    }

    /// Wipes the guarded buffer immediately and verifies every byte is zero.
    pub fn zeroize_now(mut self) -> Result<(), MemfdSecretError> {
        wipe_bytes(self.buf);
        self.zeroized = true;
        if self.buf.iter().all(|&b| b == 0) {
            Ok(())
        } else {
            Err(MemfdSecretError::ZeroizeIncomplete)
        }
    }
}

impl Drop for ZeroizeGuard<'_> {
    fn drop(&mut self) {
        if !self.zeroized {
            wipe_bytes(self.buf);
            self.zeroized = true;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecretFrameState {
    Free,
    Allocated,
}

#[derive(Clone, Debug)]
struct SecretFrame {
    pfn: u64,
    generation: u64,
    state: SecretFrameState,
    // Always `false` by invariant; modeled explicitly for formal proofs and
    // runtime self-checks.
    mapped_in_kva: bool,
    direct_mapped: bool,
    swappable: bool,
    bytes: Box<[u8]>,
}

/// Pure-safe model of `memfd_secret(2)` (syscall `447`) secret-only frames.
///
/// Every frame managed by this store is kept strictly unmapped from kernel KVA
/// and direct-map tables, marked non-swappable, and unconditionally zeroized
/// (and verified all-zero) before re-entering the free pool for reuse.
#[derive(Clone, Debug)]
pub struct MemfdSecretStore {
    frame_size: usize,
    frames: Vec<SecretFrame>,
    free_list: Vec<usize>,
    zeroized_frees: u64,
}

impl MemfdSecretStore {
    /// Creates a store of `frame_count` `PAGE_SIZE`-byte secret frames
    /// starting at `base_pfn`.
    pub fn new(frame_count: usize, base_pfn: u64) -> Result<Self, MemfdSecretError> {
        Self::with_frame_size(frame_count, base_pfn, PAGE_SIZE)
    }

    /// Creates a store with an explicit non-zero `frame_size` (useful for
    /// bounded verification and unit testing).
    pub fn with_frame_size(
        frame_count: usize,
        base_pfn: u64,
        frame_size: usize,
    ) -> Result<Self, MemfdSecretError> {
        if frame_count == 0 {
            return Err(MemfdSecretError::ZeroCapacity);
        }
        if frame_size == 0 {
            return Err(MemfdSecretError::InvalidFrameSize);
        }
        let count_u64 = u64::try_from(frame_count).map_err(|_| MemfdSecretError::PfnOverflow)?;
        if base_pfn.checked_add(count_u64).is_none() {
            return Err(MemfdSecretError::PfnOverflow);
        }

        let mut frames = Vec::with_capacity(frame_count);
        let mut free_list = Vec::with_capacity(frame_count);
        for idx in 0..frame_count {
            frames.push(SecretFrame {
                pfn: base_pfn + idx as u64,
                generation: 0,
                state: SecretFrameState::Free,
                mapped_in_kva: false,
                direct_mapped: false,
                swappable: false,
                bytes: vec![0u8; frame_size].into_boxed_slice(),
            });
            free_list.push(frame_count - 1 - idx);
        }

        Ok(Self {
            frame_size,
            frames,
            free_list,
            zeroized_frees: 0,
        })
    }

    /// Returns the size in bytes of each secret frame.
    #[must_use]
    pub const fn frame_size(&self) -> usize {
        self.frame_size
    }

    /// Returns the number of currently free (zeroized) frames.
    #[must_use]
    pub fn free_count(&self) -> usize {
        self.free_list.len()
    }

    /// Returns the number of currently allocated frames.
    #[must_use]
    pub fn allocated_count(&self) -> usize {
        self.frames.len() - self.free_list.len()
    }

    /// Returns the number of completed zeroize-verified frees.
    #[must_use]
    pub const fn zeroized_free_count(&self) -> u64 {
        self.zeroized_frees
    }

    /// Allocates a zeroized, isolated, non-swappable secret frame.
    pub fn alloc_secret(&mut self) -> Result<SecretFrameId, MemfdSecretError> {
        let slot = self.free_list.pop().ok_or(MemfdSecretError::OutOfMemory)?;
        let frame = &mut self.frames[slot];
        if frame.bytes.iter().any(|&b| b != 0) {
            // Fail closed: scrub before returning if an external invariant broke.
            wipe_bytes(&mut frame.bytes);
            self.free_list.push(slot);
            return Err(MemfdSecretError::ZeroizeIncomplete);
        }
        frame.generation = frame.generation.wrapping_add(1).max(1);
        frame.state = SecretFrameState::Allocated;
        frame.mapped_in_kva = false;
        frame.direct_mapped = false;
        frame.swappable = false;
        Ok(SecretFrameId {
            slot,
            generation: frame.generation,
        })
    }

    fn validate_allocated(&self, id: SecretFrameId) -> Result<&SecretFrame, MemfdSecretError> {
        let frame = self
            .frames
            .get(id.slot)
            .ok_or(MemfdSecretError::InvalidHandle)?;
        if frame.state != SecretFrameState::Allocated || frame.generation != id.generation {
            return Err(MemfdSecretError::InvalidHandle);
        }
        Ok(frame)
    }

    fn validate_allocated_mut(
        &mut self,
        id: SecretFrameId,
    ) -> Result<&mut SecretFrame, MemfdSecretError> {
        let frame = self
            .frames
            .get_mut(id.slot)
            .ok_or(MemfdSecretError::InvalidHandle)?;
        if frame.state != SecretFrameState::Allocated || frame.generation != id.generation {
            return Err(MemfdSecretError::InvalidHandle);
        }
        Ok(frame)
    }

    fn check_range(&self, offset: usize, len: usize) -> Result<usize, MemfdSecretError> {
        check_frame_range(offset, len, self.frame_size)
    }

    /// Writes `data` into the secret frame at `offset`.
    pub fn write_secret(
        &mut self,
        id: SecretFrameId,
        offset: usize,
        data: &[u8],
    ) -> Result<(), MemfdSecretError> {
        let end = self.check_range(offset, data.len())?;
        let frame = self.validate_allocated_mut(id)?;
        frame.bytes[offset..end].copy_from_slice(data);
        Ok(())
    }

    /// Reads bytes from the secret frame at `offset` into `out`.
    pub fn read_secret(
        &self,
        id: SecretFrameId,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), MemfdSecretError> {
        let end = self.check_range(offset, out.len())?;
        let frame = self.validate_allocated(id)?;
        out.copy_from_slice(&frame.bytes[offset..end]);
        Ok(())
    }

    /// Unconditionally rejects mapping a secret frame into kernel KVA.
    pub fn try_map_into_kva(&mut self, id: SecretFrameId) -> Result<(), MemfdSecretError> {
        let _ = self.validate_allocated(id)?;
        Err(MemfdSecretError::KvaExposureDenied)
    }

    /// Unconditionally rejects mapping a secret frame into the direct map.
    pub fn try_map_into_direct_map(&mut self, id: SecretFrameId) -> Result<(), MemfdSecretError> {
        let _ = self.validate_allocated(id)?;
        Err(MemfdSecretError::DirectMapExposureDenied)
    }

    /// Unconditionally rejects marking a secret frame swappable.
    pub fn try_mark_swappable(&mut self, id: SecretFrameId) -> Result<(), MemfdSecretError> {
        let _ = self.validate_allocated(id)?;
        Err(MemfdSecretError::SwapExposureDenied)
    }

    /// Zeroizes a secret frame via [`ZeroizeGuard`], verifies every byte is
    /// zero, and only then returns it to the free pool for reuse.
    ///
    /// Rejects double-frees and stale/out-of-bounds handles.
    pub fn free_secret(&mut self, id: SecretFrameId) -> Result<(), MemfdSecretError> {
        let frame = self
            .frames
            .get_mut(id.slot)
            .ok_or(MemfdSecretError::InvalidHandle)?;
        match frame.state {
            SecretFrameState::Free => return Err(MemfdSecretError::DoubleFree),
            SecretFrameState::Allocated if frame.generation != id.generation => {
                return Err(MemfdSecretError::InvalidHandle);
            }
            SecretFrameState::Allocated => {}
        }

        ZeroizeGuard::new(&mut frame.bytes).zeroize_now()?;
        frame.mapped_in_kva = false;
        frame.direct_mapped = false;
        frame.swappable = false;
        frame.state = SecretFrameState::Free;
        self.free_list.push(id.slot);
        self.zeroized_frees = self.zeroized_frees.saturating_add(1);
        Ok(())
    }

    /// Returns `true` iff `id` refers to a currently live allocated frame.
    #[must_use]
    pub fn is_allocated(&self, id: SecretFrameId) -> bool {
        self.validate_allocated(id).is_ok()
    }

    /// Returns the backing PFN for a live secret frame.
    pub fn frame_pfn(&self, id: SecretFrameId) -> Result<u64, MemfdSecretError> {
        Ok(self.validate_allocated(id)?.pfn)
    }

    /// Queries whether `id` is mapped into kernel KVA (always `Ok(false)` for
    /// live handles).
    pub fn is_kva_mapped(&self, id: SecretFrameId) -> Result<bool, MemfdSecretError> {
        Ok(self.validate_allocated(id)?.mapped_in_kva)
    }

    /// Queries whether `id` is mapped into the direct map (always `Ok(false)`
    /// for live handles).
    pub fn is_direct_mapped(&self, id: SecretFrameId) -> Result<bool, MemfdSecretError> {
        Ok(self.validate_allocated(id)?.direct_mapped)
    }

    /// Queries whether `id` is swappable (always `Ok(false)` for live
    /// handles).
    pub fn is_swappable(&self, id: SecretFrameId) -> Result<bool, MemfdSecretError> {
        Ok(self.validate_allocated(id)?.swappable)
    }

    /// Verifies that every free frame contains only zero bytes.
    #[must_use]
    pub fn all_free_frames_zeroized(&self) -> bool {
        self.frames
            .iter()
            .filter(|f| f.state == SecretFrameState::Free)
            .all(|f| f.bytes.iter().all(|&b| b == 0))
    }

    /// Verifies that every frame is unmapped from KVA and direct map and is
    /// non-swappable.
    #[must_use]
    pub fn all_frames_isolated(&self) -> bool {
        self.frames
            .iter()
            .all(|f| !f.mapped_in_kva && !f.direct_mapped && !f.swappable)
    }
}

impl Drop for MemfdSecretStore {
    fn drop(&mut self) {
        for frame in &mut self.frames {
            if frame.state == SecretFrameState::Allocated {
                wipe_bytes(&mut frame.bytes);
                frame.state = SecretFrameState::Free;
            }
        }
    }
}

/// Hardware speculative-execution mitigation capabilities reported via `CPUID`
/// / MSR enumeration (targeting AMD Zen 5 and compatible x86_64 CPUs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuSpecCaps {
    /// Indirect Branch Prediction Barrier (`IA32_PRED_CMD.IBPB`).
    pub has_ibpb: bool,
    /// Single Thread Indirect Branch Predictors (`IA32_SPEC_CTRL.STIBP`).
    pub has_stibp: bool,
    /// CPU is architecturally immune to SRSO (`SRSO_NO`).
    pub has_srso_no: bool,
    /// `IBPB` clears return branch-type predictor entries (`IBPB_BRTYPE`).
    pub has_ibpb_brtype: bool,
    /// `VERW` clears microarchitectural staging buffers (`MD_CLEAR`).
    pub has_verw_clear: bool,
}

impl CpuSpecCaps {
    /// Convenience capability set representing a fully capable Zen 5 CPU.
    #[must_use]
    pub const fn zen5_full() -> Self {
        Self {
            has_ibpb: true,
            has_stibp: true,
            has_srso_no: true,
            has_ibpb_brtype: true,
            has_verw_clear: true,
        }
    }
}

/// Fallback warnings emitted when policy requires a mitigation that the CPU
/// does not advertise.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpecFallbackFlags {
    /// `IBPB` was required by policy but `has_ibpb` is `false`.
    pub missing_ibpb: bool,
    /// `STIBP` was required by policy but `has_stibp` is `false`.
    pub missing_stibp: bool,
    /// SRSO mitigation requires `IBPB` + `IBPB_BRTYPE` (or `SRSO_NO`), which
    /// is unavailable.
    pub missing_srso_mitigation: bool,
    /// `VERW` buffer clear was required by policy but `has_verw_clear` is `false`.
    pub missing_verw_clear: bool,
}

impl SpecFallbackFlags {
    /// Returns `true` if any required mitigation had to fall back due to
    /// missing hardware support.
    #[must_use]
    pub const fn any(self) -> bool {
        self.missing_ibpb
            || self.missing_stibp
            || self.missing_srso_mitigation
            || self.missing_verw_clear
    }
}

/// Exact transition barrier plan produced by [`Zen5SpecHygiene`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BarrierPlan {
    /// Emit `IBPB` (`IA32_PRED_CMD.IBPB = 1`).
    pub ibpb: bool,
    /// Keep `STIBP` enabled (`IA32_SPEC_CTRL.STIBP = 1`).
    pub stibp: bool,
    /// Emit `VERW` microarchitectural staging-buffer clear.
    pub verw: bool,
    /// Policy requires an `IBPB` (`IBPB_BRTYPE`) to mitigate SRSO on this
    /// transition because `has_srso_no` is `false`.
    pub srso_ibpb_required: bool,
    /// Perform an ASI `CR3` switch between `FullKernel` and
    /// `ReducedUntrusted`.
    pub asi_cr3_switch: bool,
    /// Safe fallback report for any policy-required barrier missing on hardware.
    pub fallbacks: SpecFallbackFlags,
}

/// Speculative-execution transition barrier planner for AMD Zen 5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zen5SpecHygiene {
    config: SecurityBootConfig,
    caps: CpuSpecCaps,
}

impl Zen5SpecHygiene {
    /// Constructs a planner from boot configuration and detected CPU caps.
    #[must_use]
    pub const fn new(config: SecurityBootConfig, caps: CpuSpecCaps) -> Self {
        Self { config, caps }
    }

    /// Returns the active [`SecurityBootConfig`].
    #[must_use]
    pub const fn config(self) -> SecurityBootConfig {
        self.config
    }

    /// Returns the detected [`CpuSpecCaps`].
    #[must_use]
    pub const fn caps(self) -> CpuSpecCaps {
        self.caps
    }

    /// Computes the exact [`BarrierPlan`] for `transition` under
    /// `override_cfg`.
    ///
    /// Untrusted transitions cannot opt out of barriers even if
    /// `override_cfg` sets `skip_*` flags without `trusted_fast_path`.
    #[must_use]
    pub const fn plan_transition(
        self,
        transition: TransitionKind,
        override_cfg: PartitionSecurityOverride,
    ) -> BarrierPlan {
        let asi_cr3_switch = requires_reduced_view(self.config.asi_mode, transition, override_cfg);
        let is_trusted_fast = matches!(transition, TransitionKind::TrustedRtFastPath)
            && override_cfg.trusted_fast_path;

        let (want_ibpb, want_stibp, want_verw, want_srso_ibpb) = match self.config.spec_mode {
            SpecMitigationMode::Off => (false, false, false, false),
            SpecMitigationMode::Strict => {
                if is_trusted_fast {
                    let ibpb = !override_cfg.skip_ibpb;
                    let verw = !override_cfg.skip_verw;
                    let srso = !self.caps.has_srso_no && ibpb;
                    (ibpb, true, verw, srso)
                } else {
                    (true, true, true, !self.caps.has_srso_no)
                }
            }
            SpecMitigationMode::Balanced => {
                if is_trusted_fast {
                    let ibpb = !override_cfg.skip_ibpb;
                    let verw = !override_cfg.skip_verw;
                    let srso = !self.caps.has_srso_no && ibpb;
                    (ibpb, true, verw, srso)
                } else {
                    match transition {
                        TransitionKind::VmExit | TransitionKind::TrustedRtFastPath => {
                            (true, true, true, !self.caps.has_srso_no)
                        }
                        TransitionKind::GenericIo => (false, true, true, false),
                        TransitionKind::SyscallEntry => {
                            (!self.caps.has_srso_no, true, false, !self.caps.has_srso_no)
                        }
                        TransitionKind::SyscallExit => (false, true, true, false),
                    }
                }
            }
        };

        let ibpb_requested = want_ibpb || want_srso_ibpb;
        let ibpb = ibpb_requested && self.caps.has_ibpb;
        let stibp = want_stibp && self.caps.has_stibp;
        let verw = want_verw && self.caps.has_verw_clear;
        let fallbacks = SpecFallbackFlags {
            missing_ibpb: ibpb_requested && !self.caps.has_ibpb,
            missing_stibp: want_stibp && !self.caps.has_stibp,
            missing_srso_mitigation: want_srso_ibpb
                && !(self.caps.has_ibpb && self.caps.has_ibpb_brtype),
            missing_verw_clear: want_verw && !self.caps.has_verw_clear,
        };

        BarrierPlan {
            ibpb,
            stibp,
            verw,
            srso_ibpb_required: want_srso_ibpb,
            asi_cr3_switch,
            fallbacks,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmdline_parser_accepts_valid_and_ignores_unrelated() {
        let cfg = SecurityBootConfig::parse_cmdline(
            "console=ttyS0 moss.asi=vmm-only root=/dev/nvme0n1p1 moss.spec_mitigations=balanced",
        )
        .unwrap();
        assert_eq!(cfg.asi_mode, AsiMode::VmmOnly);
        assert_eq!(cfg.spec_mode, SpecMitigationMode::Balanced);

        let defaults = SecurityBootConfig::parse_cmdline("console=ttyS0 quiet").unwrap();
        assert_eq!(defaults.asi_mode, AsiMode::Strict);
        assert_eq!(defaults.spec_mode, SpecMitigationMode::Strict);

        let off =
            SecurityBootConfig::parse_cmdline("moss.asi=off moss.spec_mitigations=off").unwrap();
        assert_eq!(off.asi_mode, AsiMode::Off);
        assert_eq!(off.spec_mode, SpecMitigationMode::Off);
    }

    #[test]
    fn cmdline_parser_rejects_invalid_malformed_and_duplicate() {
        assert_eq!(
            SecurityBootConfig::parse_cmdline("moss.asi=bogus"),
            Err(AsiConfigError::InvalidAsiValue)
        );
        assert_eq!(
            SecurityBootConfig::parse_cmdline("moss.asi="),
            Err(AsiConfigError::InvalidAsiValue)
        );
        assert_eq!(
            SecurityBootConfig::parse_cmdline("moss.asi=STRICT"),
            Err(AsiConfigError::InvalidAsiValue)
        );
        assert_eq!(
            SecurityBootConfig::parse_cmdline("moss.spec_mitigations=fast"),
            Err(AsiConfigError::InvalidSpecMitigationValue)
        );
        assert_eq!(
            SecurityBootConfig::parse_cmdline("moss.asi"),
            Err(AsiConfigError::MalformedToken)
        );
        assert_eq!(
            SecurityBootConfig::parse_cmdline("moss.spec_mitigations"),
            Err(AsiConfigError::MalformedToken)
        );
        assert_eq!(
            SecurityBootConfig::parse_cmdline("moss.asi=strict moss.asi=off"),
            Err(AsiConfigError::DuplicateAsiOption)
        );
        assert_eq!(
            SecurityBootConfig::parse_cmdline(
                "moss.spec_mitigations=strict moss.spec_mitigations=off"
            ),
            Err(AsiConfigError::DuplicateSpecMitigationOption)
        );
    }

    #[test]
    fn asi_model_unmaps_secrets_and_sibling_tenant_ram() {
        let mut model = AsiAddressSpaceModel::new(AsiMode::Strict);
        model
            .register_frame(1, FrameClass::KernelText, true, true)
            .unwrap();
        model
            .register_frame(2, FrameClass::SharedData, true, true)
            .unwrap();
        model
            .register_frame(3, FrameClass::ZfsKey, true, false)
            .unwrap();
        model
            .register_frame(4, FrameClass::MemfdSecret, false, false)
            .unwrap();
        model
            .register_frame(5, FrameClass::TenantRam(TenantId(10)), true, false)
            .unwrap();
        model
            .register_frame(6, FrameClass::TenantRam(TenantId(20)), true, false)
            .unwrap();

        // Direct attempts to map secrets must fail.
        assert!(matches!(
            model.map_in_view(3, KernelView::ReducedUntrusted),
            Err(AsiError::ForbiddenMapping { .. })
        ));
        assert!(matches!(
            model.map_in_view(4, KernelView::FullKernel),
            Err(AsiError::ForbiddenMapping { .. })
        ));
        assert!(matches!(
            model.map_in_view(4, KernelView::ReducedUntrusted),
            Err(AsiError::ForbiddenMapping { .. })
        ));
        assert!(matches!(
            model.register_frame(7, FrameClass::MemfdSecret, true, false),
            Err(AsiError::ForbiddenMapping { .. })
        ));
        assert!(matches!(
            model.register_frame(8, FrameClass::ZfsKey, true, true),
            Err(AsiError::ForbiddenMapping { .. })
        ));
        assert_eq!(
            model.register_frame(1, FrameClass::KernelText, true, true),
            Err(AsiError::DuplicateFrame(1))
        );

        let view = model
            .enter_transition(
                TransitionKind::VmExit,
                Some(TenantId(10)),
                PartitionSecurityOverride::strict_untrusted(),
            )
            .unwrap();
        assert_eq!(view, KernelView::ReducedUntrusted);
        model.map_in_view(5, KernelView::ReducedUntrusted).unwrap();
        assert!(matches!(
            model.map_in_view(6, KernelView::ReducedUntrusted),
            Err(AsiError::ForbiddenMapping { .. })
        ));
        assert!(model.is_isolation_clean());

        // Switching to tenant 20 must scrub tenant 10's RAM from ReducedUntrusted.
        let view = model
            .enter_transition(
                TransitionKind::GenericIo,
                Some(TenantId(20)),
                PartitionSecurityOverride::strict_untrusted(),
            )
            .unwrap();
        assert_eq!(view, KernelView::ReducedUntrusted);
        assert_eq!(
            model.is_mapped_in(5, KernelView::ReducedUntrusted),
            Some(false)
        );
        assert_eq!(
            model.is_mapped_in(3, KernelView::ReducedUntrusted),
            Some(false)
        );
        assert_eq!(
            model.is_mapped_in(4, KernelView::ReducedUntrusted),
            Some(false)
        );
        assert_eq!(
            model.is_mapped_in(1, KernelView::ReducedUntrusted),
            Some(true)
        );
        assert!(model.is_isolation_clean());

        model.exit_to_full_kernel();
        assert_eq!(model.active_view(), KernelView::FullKernel);
        assert!(model.is_isolation_clean());
    }

    #[test]
    fn asi_vmm_only_and_trusted_fast_path_scoping() {
        let mut vmm = AsiAddressSpaceModel::new(AsiMode::VmmOnly);
        assert_eq!(
            vmm.enter_transition(
                TransitionKind::SyscallEntry,
                Some(TenantId(1)),
                PartitionSecurityOverride::strict_untrusted(),
            )
            .unwrap(),
            KernelView::FullKernel
        );
        assert_eq!(
            vmm.enter_transition(
                TransitionKind::VmExit,
                Some(TenantId(1)),
                PartitionSecurityOverride::strict_untrusted(),
            )
            .unwrap(),
            KernelView::ReducedUntrusted
        );

        let mut strict = AsiAddressSpaceModel::new(AsiMode::Strict);
        let spoofed = PartitionSecurityOverride {
            trusted_fast_path: false,
            skip_asi_cr3_switch: true,
            skip_ibpb: true,
            skip_verw: true,
        };
        assert_eq!(
            strict.enter_transition(TransitionKind::TrustedRtFastPath, None, spoofed),
            Err(AsiError::UntrustedFastPathOverride)
        );
        assert_eq!(
            strict
                .enter_transition(
                    TransitionKind::TrustedRtFastPath,
                    None,
                    PartitionSecurityOverride::trusted_rt_fast_path(),
                )
                .unwrap(),
            KernelView::FullKernel
        );
    }

    #[test]
    fn memfd_secret_zeroizes_before_reuse_and_rejects_misuse() {
        assert_eq!(SYS_MEMFD_SECRET, 447);
        let mut store = MemfdSecretStore::with_frame_size(2, 0x1000, 64).unwrap();
        let h1 = store.alloc_secret().unwrap();
        assert_eq!(store.frame_pfn(h1).unwrap(), 0x1000);
        assert_eq!(store.is_kva_mapped(h1), Ok(false));
        assert_eq!(store.is_direct_mapped(h1), Ok(false));
        assert_eq!(store.is_swappable(h1), Ok(false));

        assert_eq!(
            store.try_map_into_kva(h1),
            Err(MemfdSecretError::KvaExposureDenied)
        );
        assert_eq!(
            store.try_map_into_direct_map(h1),
            Err(MemfdSecretError::DirectMapExposureDenied)
        );
        assert_eq!(
            store.try_mark_swappable(h1),
            Err(MemfdSecretError::SwapExposureDenied)
        );

        let secret = [0xA5u8; 32];
        store.write_secret(h1, 8, &secret).unwrap();
        assert!(matches!(
            store.write_secret(h1, 48, &secret),
            Err(MemfdSecretError::OutOfRange { .. })
        ));
        assert!(matches!(
            store.read_secret(h1, usize::MAX, &mut [0u8; 1]),
            Err(MemfdSecretError::OutOfRange { .. })
        ));

        let mut buf = [0u8; 32];
        store.read_secret(h1, 8, &mut buf).unwrap();
        assert_eq!(buf, secret);

        // Allocate second frame and exhaust pool.
        let h2 = store.alloc_secret().unwrap();
        assert_eq!(store.alloc_secret(), Err(MemfdSecretError::OutOfMemory));

        // Free h1 -> must zeroize before reuse; double-free rejected.
        store.free_secret(h1).unwrap();
        assert_eq!(store.free_secret(h1), Err(MemfdSecretError::DoubleFree));
        assert!(!store.is_allocated(h1));
        assert!(store.all_free_frames_zeroized());
        assert!(store.all_frames_isolated());
        assert_eq!(store.zeroized_free_count(), 1);

        // Reallocate same slot -> generation advances and contents are all zero.
        let h1_reused = store.alloc_secret().unwrap();
        assert_eq!(h1_reused.slot, h1.slot);
        assert_ne!(h1_reused.generation, h1.generation);
        let mut check = [0xFFu8; 64];
        store.read_secret(h1_reused, 0, &mut check).unwrap();
        assert!(check.iter().all(|&b| b == 0));

        // Stale handle cannot read/write/free the reused frame.
        assert_eq!(
            store.read_secret(h1, 0, &mut buf),
            Err(MemfdSecretError::InvalidHandle)
        );
        assert_eq!(store.free_secret(h1), Err(MemfdSecretError::InvalidHandle));

        store.free_secret(h2).unwrap();
        store.free_secret(h1_reused).unwrap();
        assert!(store.all_free_frames_zeroized());
        assert_eq!(store.free_count(), 2);
        assert_eq!(store.allocated_count(), 0);
    }

    #[test]
    fn zen5_spec_hygiene_plans_barriers_and_fallbacks() {
        let strict_cfg = SecurityBootConfig::default();
        let full_caps = CpuSpecCaps::zen5_full();
        let planner = Zen5SpecHygiene::new(strict_cfg, full_caps);

        let vm_exit = planner.plan_transition(
            TransitionKind::VmExit,
            PartitionSecurityOverride::strict_untrusted(),
        );
        assert!(vm_exit.ibpb);
        assert!(vm_exit.stibp);
        assert!(vm_exit.verw);
        assert!(!vm_exit.srso_ibpb_required);
        assert!(vm_exit.asi_cr3_switch);
        assert!(!vm_exit.fallbacks.any());

        // Trusted fast path can opt out of CR3 switch, IBPB, and VERW.
        let fast = planner.plan_transition(
            TransitionKind::TrustedRtFastPath,
            PartitionSecurityOverride::trusted_rt_fast_path(),
        );
        assert!(!fast.ibpb);
        assert!(fast.stibp);
        assert!(!fast.verw);
        assert!(!fast.asi_cr3_switch);
        assert!(!fast.fallbacks.any());

        // Missing SRSO_NO requires IBPB_BRTYPE; missing hardware reports fallbacks.
        let srso_caps = CpuSpecCaps {
            has_ibpb: true,
            has_stibp: true,
            has_srso_no: false,
            has_ibpb_brtype: false,
            has_verw_clear: false,
        };
        let srso_plan = Zen5SpecHygiene::new(strict_cfg, srso_caps).plan_transition(
            TransitionKind::SyscallEntry,
            PartitionSecurityOverride::strict_untrusted(),
        );
        assert!(srso_plan.ibpb);
        assert!(srso_plan.srso_ibpb_required);
        assert!(!srso_plan.verw);
        assert!(srso_plan.fallbacks.missing_srso_mitigation);
        assert!(srso_plan.fallbacks.missing_verw_clear);
        assert!(!srso_plan.fallbacks.missing_ibpb);

        // Balanced mode skips IBPB on GenericIo when not a VM exit.
        let balanced = SecurityBootConfig {
            asi_mode: AsiMode::VmmOnly,
            spec_mode: SpecMitigationMode::Balanced,
        };
        let io_plan = Zen5SpecHygiene::new(balanced, full_caps).plan_transition(
            TransitionKind::GenericIo,
            PartitionSecurityOverride::strict_untrusted(),
        );
        assert!(!io_plan.ibpb);
        assert!(io_plan.stibp);
        assert!(io_plan.verw);
        assert!(!io_plan.asi_cr3_switch);
    }

    #[test]
    fn zeroize_guard_wipes_on_drop() {
        let mut data = [0x5Au8; 32];
        {
            let _guard = ZeroizeGuard::new(&mut data);
        }
        assert!(data.iter().all(|&b| b == 0));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_asi_mode() -> AsiMode {
        match kani::any::<u8>() % 3 {
            0 => AsiMode::Strict,
            1 => AsiMode::VmmOnly,
            _ => AsiMode::Off,
        }
    }

    fn any_spec_mode() -> SpecMitigationMode {
        match kani::any::<u8>() % 3 {
            0 => SpecMitigationMode::Strict,
            1 => SpecMitigationMode::Balanced,
            _ => SpecMitigationMode::Off,
        }
    }

    fn any_transition() -> TransitionKind {
        match kani::any::<u8>() % 5 {
            0 => TransitionKind::VmExit,
            1 => TransitionKind::GenericIo,
            2 => TransitionKind::SyscallEntry,
            3 => TransitionKind::SyscallExit,
            _ => TransitionKind::TrustedRtFastPath,
        }
    }

    fn any_frame_class() -> FrameClass {
        match kani::any::<u8>() % 5 {
            0 => FrameClass::KernelText,
            1 => FrameClass::SharedData,
            2 => FrameClass::ZfsKey,
            3 => FrameClass::MemfdSecret,
            _ => FrameClass::TenantRam(TenantId(kani::any::<u8>() as u64)),
        }
    }

    #[kani::proof]
    fn verify_asi_reduced_view_excludes_secrets_and_siblings() {
        let class = any_frame_class();
        let active = if kani::any::<bool>() {
            Some(TenantId(kani::any::<u8>() as u64))
        } else {
            None
        };
        let allowed = class_allowed_in_reduced(class, active);
        match class {
            FrameClass::ZfsKey | FrameClass::MemfdSecret => {
                assert!(!allowed);
            }
            FrameClass::TenantRam(owner) => match active {
                Some(t) => assert_eq!(allowed, t.0 == owner.0),
                None => {
                    assert!(!allowed);
                }
            },
            FrameClass::KernelText | FrameClass::SharedData => {
                assert!(allowed);
            }
        }
        if matches!(class, FrameClass::MemfdSecret) {
            assert!(!class_allowed_in_full(class));
        }
    }

    #[kani::proof]
    fn verify_asi_untrusted_cannot_skip_reduced_view() {
        let mode = any_asi_mode();
        let transition = any_transition();
        let override_cfg = PartitionSecurityOverride {
            trusted_fast_path: kani::any(),
            skip_asi_cr3_switch: kani::any(),
            skip_ibpb: kani::any(),
            skip_verw: kani::any(),
        };
        let reduced = requires_reduced_view(mode, transition, override_cfg);
        if mode == AsiMode::Strict && !override_cfg.trusted_fast_path {
            assert!(reduced);
        }
        if mode == AsiMode::VmmOnly && matches!(transition, TransitionKind::VmExit) {
            assert!(reduced);
        }
        if mode == AsiMode::Off {
            assert!(!reduced);
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn verify_memfd_secret_zeroize_before_reuse_and_isolation() {
        let mut bytes: [u8; 4] = kani::any();
        let res = ZeroizeGuard::new(&mut bytes).zeroize_now();
        assert!(res.is_ok());
        assert_eq!(bytes, [0u8; 4]);

        // Also verify drop-path zeroization for arbitrary secret contents.
        let mut dropped: [u8; 4] = kani::any();
        {
            let _guard = ZeroizeGuard::new(&mut dropped);
        }
        assert_eq!(dropped, [0u8; 4]);
    }

    #[kani::proof]
    fn verify_memfd_secret_range_check_overflow_free() {
        let frame_size: usize = kani::any();
        let offset: usize = kani::any();
        let len: usize = kani::any();
        match check_frame_range(offset, len, frame_size) {
            Ok(end) => {
                assert!(offset.checked_add(len) == Some(end));
                assert!(end <= frame_size);
            }
            Err(MemfdSecretError::OutOfRange { .. }) => {
                assert!(offset.checked_add(len).is_none_or(|end| end > frame_size));
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn verify_zen5_spec_hygiene_strict_barriers_complete() {
        let cfg = SecurityBootConfig {
            asi_mode: any_asi_mode(),
            spec_mode: any_spec_mode(),
        };
        let caps = CpuSpecCaps {
            has_ibpb: kani::any(),
            has_stibp: kani::any(),
            has_srso_no: kani::any(),
            has_ibpb_brtype: kani::any(),
            has_verw_clear: kani::any(),
        };
        let override_cfg = PartitionSecurityOverride {
            trusted_fast_path: kani::any(),
            skip_asi_cr3_switch: kani::any(),
            skip_ibpb: kani::any(),
            skip_verw: kani::any(),
        };
        let transition = any_transition();
        let plan = Zen5SpecHygiene::new(cfg, caps).plan_transition(transition, override_cfg);

        // Hardware capability soundness: never emit an unsupported barrier.
        if !caps.has_ibpb {
            assert!(!plan.ibpb);
        }
        if !caps.has_stibp {
            assert!(!plan.stibp);
        }
        if !caps.has_verw_clear {
            assert!(!plan.verw);
        }

        // Completeness under Strict mode for any untrusted transition.
        let untrusted = !matches!(transition, TransitionKind::TrustedRtFastPath)
            || !override_cfg.trusted_fast_path;
        if cfg.spec_mode == SpecMitigationMode::Strict && untrusted {
            assert_eq!(plan.ibpb, caps.has_ibpb);
            assert_eq!(plan.fallbacks.missing_ibpb, !caps.has_ibpb);
            assert_eq!(plan.stibp, caps.has_stibp);
            assert_eq!(plan.fallbacks.missing_stibp, !caps.has_stibp);
            assert_eq!(plan.verw, caps.has_verw_clear);
            assert_eq!(plan.fallbacks.missing_verw_clear, !caps.has_verw_clear);
            assert_eq!(plan.srso_ibpb_required, !caps.has_srso_no);
            if !caps.has_srso_no {
                assert_eq!(
                    plan.fallbacks.missing_srso_mitigation,
                    !(caps.has_ibpb && caps.has_ibpb_brtype)
                );
            } else {
                assert!(!plan.fallbacks.missing_srso_mitigation);
            }
            if cfg.asi_mode == AsiMode::Strict {
                assert!(plan.asi_cr3_switch);
            }
        }
    }
}
