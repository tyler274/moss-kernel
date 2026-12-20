//! Pure-safe Kernel DMA Protection (`Sprout` + `AMD-Vi`), SBAT-style Vulnerable Driver
//! Blocklist integration, Kernel CET / shadow-stack protection, and `AMD SKINIT` DRTM
//! PCR 17–19 model (`M8.6d`).
//!
//! All components are hardware-neutral `#![no_std]` policy state machines ready to bind to:
//! - [`IommuDmaGuard`]: `Sprout` UEFI pre-boot IOMMU lockdown transitioning monotonically to
//!   runtime `AMD-Vi` enforcement, blocking DMA from `Pcie`, `Thunderbolt`, `Usb4`, and
//!   quarantined `ProprietaryGpu` (`M7.11d`) devices into `L0Hypervisor`, `Vtl1Private`,
//!   kernel `.text`, and kernel shadow-stack frames, with a bounded [`DmaFaultEvent`] audit ring.
//! - [`SbatDriverBlocklist`]: thin SBAT-style revocation wrapper reusing
//!   [`crate::hvci::DriverBlocklist`] for SHA-256 digests alongside signer serial, version
//!   epoch, and build-id checks. (Note: `hvci.rs` exports `DriverBlocklist` rather than
//!   `VulnerableDriverBlocklist` / `ModuleMetadata`; this module wraps it without duplicating
//!   SHA-256 storage or altering `hvci.rs`.)
//! - [`KernelCetGuard`]: L0 pinning of `CR4.CET` and `MSR_S_CET` (`0x6A2`) plus `VTL1` NPT
//!   write-protection (and `NX`) for kernel shadow-stack frames.
//! - [`AmdSkinitDrtm`]: deterministic TPM 2.0 PCR 17–19 extension model for `AMD SKINIT`
//!   Secure Launch measuring L0 + `VTL1` images independently of UEFI/SMM using pure-safe
//!   FIPS 180-4 SHA-256 ([`Sha256DrtmHash`]).

#![forbid(unsafe_code)]

use core::fmt;

use crate::backend::{TrapReason, VtlId};
use crate::hvci::{DEFAULT_MAX_BLOCKLIST_ENTRIES, DriverBlocklist, HvciError};
use crate::npt::{AccessKind, VsmMemoryMap, is_page_aligned, ranges_overlap};
use crate::pinned::{CR4_CET, PinnedCr, PinnedRegGuard};
use crate::zfs_vault::PcrBinding;

/// Architectural x86_64 supervisor CET control MSR (`IA32_S_CET`).
pub const MSR_S_CET: u32 = 0x6A2;

/// `IA32_S_CET.SH_STK_EN` (bit 0): enables supervisor shadow stacks.
pub const S_CET_SH_STK_EN: u64 = 1 << 0;

/// `IA32_S_CET.WR_SHSTK_EN` (bit 1): enables `WRSS` writes to supervisor shadow stacks.
pub const S_CET_WR_SHSTK_EN: u64 = 1 << 1;

/// `IA32_S_CET.ENDBR_EN` (bit 2): enables supervisor Indirect Branch Tracking (`ENDBR64`).
pub const S_CET_ENDBR_EN: u64 = 1 << 2;

/// Mandatory supervisor CET enable bits pinned by [`KernelCetGuard`].
pub const REQUIRED_S_CET_BITS: u64 = S_CET_SH_STK_EN | S_CET_ENDBR_EN;

/// Default maximum protected physical ranges tracked by [`IommuDmaGuard`].
pub const DEFAULT_MAX_DMA_PROTECTED: usize = 32;

/// Default ring-buffer capacity for [`DmaFaultEvent`] audit entries.
pub const DEFAULT_DMA_AUDIT_CAPACITY: usize = 16;

/// Default maximum revoked signer serials tracked by [`SbatDriverBlocklist`].
pub const DEFAULT_MAX_REVOKED_SERIALS: usize = 16;

/// Default maximum revoked build-ids tracked by [`SbatDriverBlocklist`].
pub const DEFAULT_MAX_REVOKED_BUILDS: usize = 16;

/// Default maximum kernel shadow-stack ranges tracked by [`KernelCetGuard`].
pub const DEFAULT_MAX_SHADOW_STACKS: usize = 16;

// ---------------------------------------------------------------------------
// 1. IommuDmaGuard (Sprout pre-boot IOMMU lock -> runtime AMD-Vi)
// ---------------------------------------------------------------------------

/// External or quarantined DMA-capable device class subject to IOMMU enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaDeviceClass {
    /// Generic PCIe endpoint.
    Pcie,
    /// External Thunderbolt tunnelled endpoint.
    Thunderbolt,
    /// External USB4 tunnelled endpoint.
    Usb4,
    /// Proprietary GPU quarantined under `M7.11d` isolation policy.
    ProprietaryGpu,
}

impl DmaDeviceClass {
    /// Returns `true` if this device class is subject to strict IOMMU DMA isolation.
    #[inline]
    pub const fn is_restricted(self) -> bool {
        true
    }

    /// Returns `true` for quarantined proprietary GPU devices (`M7.11d`).
    #[inline]
    pub const fn is_quarantined_gpu(self) -> bool {
        matches!(self, Self::ProprietaryGpu)
    }
}

/// Classification of a host physical range protected against DMA access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectedFrameKind {
    /// L0 thin-hypervisor code, VMCB, NPT roots, and secrets.
    L0Hypervisor,
    /// `VTL1` secure-kernel private memory.
    Vtl1Private,
    /// Immutable kernel `.text` / `.rodata` frames.
    KernelText,
    /// Kernel CET shadow-stack frames.
    KernelShadowStack,
}

/// Monotonic lockdown lifecycle of [`IommuDmaGuard`].
///
/// Valid forward transitions are strictly:
/// `Unlocked` -> `SproutPreBootLocked` -> `RuntimeAmdViLocked`.
/// No reverse transition (unlock or downgrade) is ever permitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IommuLockState {
    /// Initial state before `Sprout` pre-boot lockdown; DMA fails closed.
    Unlocked,
    /// Locked pre-boot by `Sprout` UEFI prior to `ExitBootServices`.
    SproutPreBootLocked,
    /// Monotonically handed off to runtime `AMD-Vi` IOMMU enforcement.
    RuntimeAmdViLocked,
}

impl IommuLockState {
    /// Returns `true` once locked by `Sprout` or running under `AMD-Vi`.
    #[inline]
    pub const fn is_locked(self) -> bool {
        !matches!(self, Self::Unlocked)
    }
}

/// Reason a DMA transaction was blocked by [`IommuDmaGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaFaultReason {
    /// Target overlapped a protected range registered in [`IommuDmaGuard`].
    ProtectedRegion(ProtectedFrameKind),
    /// Target overlapped a private frame (`L0Private`, `Vtl1Private`, or `Wiping`) in [`VsmMemoryMap`].
    VsmPrivateFrame,
    /// DMA attempted before `Sprout` pre-boot IOMMU lock was established.
    NotLockedFailClosed,
    /// Checked byte range `target_hpa + len` overflowed `u64`.
    AddressOverflow,
}

/// Structured audit record emitted whenever [`IommuDmaGuard`] blocks a DMA transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaFaultEvent {
    /// Monotonic sequence number assigned to this fault event.
    pub seq: u64,
    /// Device identifier (for example packed PCI BDF).
    pub device_id: u32,
    /// Device class initiating the DMA transaction.
    pub device_class: DmaDeviceClass,
    /// Target host physical base address of the blocked DMA transaction.
    pub target_hpa: u64,
    /// Length in bytes of the blocked DMA transaction.
    pub len: u64,
    /// `true` for DMA writes, `false` for DMA reads.
    pub is_write: bool,
    /// Specific isolation reason for the denial.
    pub reason: DmaFaultReason,
    /// IOMMU lockdown state at the time of the fault.
    pub lock_state: IommuLockState,
}

/// Errors returned by [`IommuDmaGuard`] management operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaGuardError {
    /// Attempted to unlock or downgrade a locked IOMMU guard.
    UnlockForbidden,
    /// Requested lockdown transition is invalid from the current state.
    InvalidTransition,
    /// Address or length is zero or not 4 KiB page-aligned.
    UnalignedOrEmpty,
    /// Checked address range calculation overflowed `u64`.
    AddressOverflow,
    /// Range overlaps an already registered protected range.
    RangeConflict,
    /// Fixed-capacity protected-range table is full.
    CapacityExceeded,
}

impl fmt::Display for DmaGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::UnlockForbidden => "IOMMU DMA guard cannot be unlocked or downgraded",
            Self::InvalidTransition => "invalid IOMMU DMA guard state transition",
            Self::UnalignedOrEmpty => "protected DMA range must be non-empty and page-aligned",
            Self::AddressOverflow => "DMA range calculation overflowed u64",
            Self::RangeConflict => "protected DMA range overlaps an existing entry",
            Self::CapacityExceeded => "protected DMA range table capacity exceeded",
        };
        f.write_str(msg)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProtectedDmaRange {
    hpa: u64,
    len: u64,
    kind: ProtectedFrameKind,
}

/// Fixed-capacity IOMMU DMA isolation guard modeling `Sprout` pre-boot lockdown
/// transitioning monotonically to runtime `AMD-Vi` enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IommuDmaGuard<
    const MAX_PROTECTED: usize = DEFAULT_MAX_DMA_PROTECTED,
    const AUDIT_CAP: usize = DEFAULT_DMA_AUDIT_CAPACITY,
> {
    lock_state: IommuLockState,
    protected: [Option<ProtectedDmaRange>; MAX_PROTECTED],
    protected_count: usize,
    audit_ring: [Option<DmaFaultEvent>; AUDIT_CAP],
    audit_head: usize,
    audit_len: usize,
    overflow_count: u64,
    next_seq: u64,
}

impl<const MAX_PROTECTED: usize, const AUDIT_CAP: usize> Default
    for IommuDmaGuard<MAX_PROTECTED, AUDIT_CAP>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PROTECTED: usize, const AUDIT_CAP: usize> IommuDmaGuard<MAX_PROTECTED, AUDIT_CAP> {
    /// Creates an unlocked `IommuDmaGuard` with empty tables and audit ring.
    pub const fn new() -> Self {
        Self {
            lock_state: IommuLockState::Unlocked,
            protected: [None; MAX_PROTECTED],
            protected_count: 0,
            audit_ring: [None; AUDIT_CAP],
            audit_head: 0,
            audit_len: 0,
            overflow_count: 0,
            next_seq: 0,
        }
    }

    /// Returns the current [`IommuLockState`].
    #[inline]
    pub const fn lock_state(&self) -> IommuLockState {
        self.lock_state
    }

    /// Returns `true` once locked by `Sprout` or transitioned to runtime `AMD-Vi`.
    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.lock_state.is_locked()
    }

    /// Returns the number of registered protected DMA ranges.
    #[inline]
    pub const fn protected_count(&self) -> usize {
        self.protected_count
    }

    /// Returns the number of [`DmaFaultEvent`] entries currently retained in the ring buffer.
    #[inline]
    pub const fn audit_len(&self) -> usize {
        self.audit_len
    }

    /// Returns the number of older [`DmaFaultEvent`] entries dropped due to ring overflow.
    #[inline]
    pub const fn overflow_count(&self) -> u64 {
        self.overflow_count
    }

    /// Returns total DMA fault events recorded since creation.
    #[inline]
    pub const fn total_faults(&self) -> u64 {
        self.next_seq
    }

    /// Establishes the `Sprout` UEFI pre-boot IOMMU lock.
    ///
    /// Succeeds only from [`IommuLockState::Unlocked`]. Attempting to invoke this after
    /// runtime `AMD-Vi` handoff returns [`DmaGuardError::UnlockForbidden`].
    pub fn lock_sprout_preboot(&mut self) -> Result<(), DmaGuardError> {
        match self.lock_state {
            IommuLockState::Unlocked => {
                self.lock_state = IommuLockState::SproutPreBootLocked;
                Ok(())
            }
            IommuLockState::SproutPreBootLocked => Err(DmaGuardError::InvalidTransition),
            IommuLockState::RuntimeAmdViLocked => Err(DmaGuardError::UnlockForbidden),
        }
    }

    /// Transitions monotonically from [`IommuLockState::SproutPreBootLocked`] to
    /// [`IommuLockState::RuntimeAmdViLocked`].
    pub fn transition_to_amd_vi(&mut self) -> Result<(), DmaGuardError> {
        match self.lock_state {
            IommuLockState::SproutPreBootLocked => {
                self.lock_state = IommuLockState::RuntimeAmdViLocked;
                Ok(())
            }
            IommuLockState::Unlocked | IommuLockState::RuntimeAmdViLocked => {
                Err(DmaGuardError::InvalidTransition)
            }
        }
    }

    /// Explicitly rejects any attempt to unlock or weaken the IOMMU lock once engaged.
    pub fn unlock(&mut self) -> Result<(), DmaGuardError> {
        if self.lock_state.is_locked() {
            Err(DmaGuardError::UnlockForbidden)
        } else {
            Ok(())
        }
    }

    /// Registers a 4 KiB page-aligned protected physical range forbidden to DMA.
    pub fn protect_range(
        &mut self,
        hpa: u64,
        len: u64,
        kind: ProtectedFrameKind,
    ) -> Result<(), DmaGuardError> {
        if len == 0 || !is_page_aligned(hpa) || !is_page_aligned(len) {
            return Err(DmaGuardError::UnalignedOrEmpty);
        }
        hpa.checked_add(len).ok_or(DmaGuardError::AddressOverflow)?;

        let mut i = 0;
        while i < MAX_PROTECTED {
            if let Some(existing) = self.protected[i] {
                let overlaps = ranges_overlap(hpa, len, existing.hpa, existing.len)
                    .map_err(|_| DmaGuardError::AddressOverflow)?;
                if overlaps {
                    return Err(DmaGuardError::RangeConflict);
                }
            }
            i += 1;
        }

        let mut j = 0;
        while j < MAX_PROTECTED {
            if self.protected[j].is_none() {
                self.protected[j] = Some(ProtectedDmaRange { hpa, len, kind });
                self.protected_count += 1;
                return Ok(());
            }
            j += 1;
        }
        Err(DmaGuardError::CapacityExceeded)
    }

    fn record_fault(
        &mut self,
        device_id: u32,
        device_class: DmaDeviceClass,
        target_hpa: u64,
        len: u64,
        is_write: bool,
        reason: DmaFaultReason,
    ) -> DmaFaultEvent {
        let event = DmaFaultEvent {
            seq: self.next_seq,
            device_id,
            device_class,
            target_hpa,
            len,
            is_write,
            reason,
            lock_state: self.lock_state,
        };
        self.next_seq = self.next_seq.saturating_add(1);

        if AUDIT_CAP == 0 {
            self.overflow_count = self.overflow_count.saturating_add(1);
            return event;
        }

        if self.audit_len == AUDIT_CAP {
            self.overflow_count = self.overflow_count.saturating_add(1);
        } else {
            self.audit_len += 1;
        }
        self.audit_ring[self.audit_head] = Some(event);
        self.audit_head = (self.audit_head + 1) % AUDIT_CAP;
        event
    }

    /// Evaluates a DMA read or write from `device_class` targeting `[target_hpa, target_hpa + len)`.
    ///
    /// Fails closed and records a [`DmaFaultEvent`] if:
    /// - `target_hpa + len` overflows `u64`;
    /// - the guard is still [`IommuLockState::Unlocked`];
    /// - the target overlaps any protected range (`L0Hypervisor`, `Vtl1Private`,
    ///   `KernelText`, `KernelShadowStack`); or
    /// - the target overlaps any private frame in `map` (`L0Private`, `Vtl1Private`, `Wiping`).
    pub fn check_dma<const MAX_FRAMES: usize>(
        &mut self,
        device_id: u32,
        device_class: DmaDeviceClass,
        target_hpa: u64,
        len: u64,
        is_write: bool,
        map: &VsmMemoryMap<MAX_FRAMES>,
    ) -> Result<(), DmaFaultEvent> {
        // Keep `is_restricted` referenced explicitly: all four classes are enforced identically.
        let _ = device_class.is_restricted();

        if target_hpa.checked_add(len).is_none() {
            return Err(self.record_fault(
                device_id,
                device_class,
                target_hpa,
                len,
                is_write,
                DmaFaultReason::AddressOverflow,
            ));
        }
        if len == 0 {
            return Ok(());
        }
        if !self.lock_state.is_locked() {
            return Err(self.record_fault(
                device_id,
                device_class,
                target_hpa,
                len,
                is_write,
                DmaFaultReason::NotLockedFailClosed,
            ));
        }

        let mut i = 0;
        while i < MAX_PROTECTED {
            if let Some(region) = self.protected[i] {
                match ranges_overlap(target_hpa, len, region.hpa, region.len) {
                    Ok(true) => {
                        return Err(self.record_fault(
                            device_id,
                            device_class,
                            target_hpa,
                            len,
                            is_write,
                            DmaFaultReason::ProtectedRegion(region.kind),
                        ));
                    }
                    Ok(false) => {}
                    Err(_) => {
                        return Err(self.record_fault(
                            device_id,
                            device_class,
                            target_hpa,
                            len,
                            is_write,
                            DmaFaultReason::AddressOverflow,
                        ));
                    }
                }
            }
            i += 1;
        }

        match map.range_overlaps_private(target_hpa, len) {
            Ok(true) => Err(self.record_fault(
                device_id,
                device_class,
                target_hpa,
                len,
                is_write,
                DmaFaultReason::VsmPrivateFrame,
            )),
            Ok(false) => Ok(()),
            Err(_) => Err(self.record_fault(
                device_id,
                device_class,
                target_hpa,
                len,
                is_write,
                DmaFaultReason::AddressOverflow,
            )),
        }
    }

    /// Returns the `index`-th oldest retained [`DmaFaultEvent`] (`0` is oldest).
    pub fn fault_at(&self, index: usize) -> Option<DmaFaultEvent> {
        if index >= self.audit_len || AUDIT_CAP == 0 {
            return None;
        }
        let oldest = (self.audit_head + AUDIT_CAP - self.audit_len) % AUDIT_CAP;
        let slot = (oldest + index) % AUDIT_CAP;
        self.audit_ring[slot]
    }

    /// Returns the most recently recorded [`DmaFaultEvent`], if any.
    pub fn latest_fault(&self) -> Option<DmaFaultEvent> {
        if self.audit_len == 0 {
            return None;
        }
        self.fault_at(self.audit_len - 1)
    }
}

// ---------------------------------------------------------------------------
// 2. SBAT-style Vulnerable Driver Blocklist integration (reuses hvci::DriverBlocklist)
// ---------------------------------------------------------------------------

/// Metadata checked against [`SbatDriverBlocklist`] before admitting a driver image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbatDriverMetadata {
    /// SHA-256 digest of the driver image, checked via [`DriverBlocklist`].
    pub sha256: [u8; 32],
    /// Certificate serial number of the image signer.
    pub signer_serial: u64,
    /// Monotonic SBAT-style security generation / version epoch.
    pub version_epoch: u32,
    /// Unique build identifier (for example GNU build-id / PE CodeView GUID prefix).
    pub build_id: [u8; 16],
}

/// Reason a driver image was rejected by [`SbatDriverBlocklist`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SbatRevocationReason {
    /// Image SHA-256 digest matched the reused [`DriverBlocklist`].
    Sha256Blocklisted,
    /// Image signer certificate serial number is revoked.
    SignerSerialRevoked,
    /// Image SBAT version epoch is below the active minimum floor.
    EpochTooOld {
        /// Version epoch carried by the driver image.
        driver_epoch: u32,
        /// Minimum epoch currently permitted by policy.
        min_epoch: u32,
    },
    /// Image build-id matched the revocation list.
    BuildIdRevoked,
}

impl fmt::Display for SbatRevocationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha256Blocklisted => f.write_str("driver SHA-256 is blocklisted"),
            Self::SignerSerialRevoked => f.write_str("driver signer serial is revoked"),
            Self::EpochTooOld {
                driver_epoch,
                min_epoch,
            } => write!(
                f,
                "driver version epoch {driver_epoch} is below minimum {min_epoch}"
            ),
            Self::BuildIdRevoked => f.write_str("driver build-id is revoked"),
        }
    }
}

/// Constant-time-style equality check for 16-byte build identifiers.
#[inline]
fn build_ids_equal(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 16 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// SBAT-style driver revocation checker delegating SHA-256 checks directly to
/// [`DriverBlocklist`] while also enforcing signer serial, version epoch, and build-id
/// revocations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbatDriverBlocklist<
    const MAX_HASHES: usize = DEFAULT_MAX_BLOCKLIST_ENTRIES,
    const MAX_SERIALS: usize = DEFAULT_MAX_REVOKED_SERIALS,
    const MAX_BUILDS: usize = DEFAULT_MAX_REVOKED_BUILDS,
> {
    sha256_blocklist: DriverBlocklist<MAX_HASHES>,
    revoked_serials: [Option<u64>; MAX_SERIALS],
    serial_count: usize,
    revoked_builds: [Option<[u8; 16]>; MAX_BUILDS],
    build_count: usize,
    min_version_epoch: u32,
}

impl<const MAX_HASHES: usize, const MAX_SERIALS: usize, const MAX_BUILDS: usize> Default
    for SbatDriverBlocklist<MAX_HASHES, MAX_SERIALS, MAX_BUILDS>
{
    fn default() -> Self {
        Self::new(0)
    }
}

impl<const MAX_HASHES: usize, const MAX_SERIALS: usize, const MAX_BUILDS: usize>
    SbatDriverBlocklist<MAX_HASHES, MAX_SERIALS, MAX_BUILDS>
{
    /// Creates an empty SBAT driver blocklist with the given minimum version epoch.
    pub const fn new(min_version_epoch: u32) -> Self {
        Self {
            sha256_blocklist: DriverBlocklist::new(),
            revoked_serials: [None; MAX_SERIALS],
            serial_count: 0,
            revoked_builds: [None; MAX_BUILDS],
            build_count: 0,
            min_version_epoch,
        }
    }

    /// Wraps an existing [`DriverBlocklist`] without copying or duplicating its rules.
    pub const fn from_hvci_blocklist(
        sha256_blocklist: DriverBlocklist<MAX_HASHES>,
        min_version_epoch: u32,
    ) -> Self {
        Self {
            sha256_blocklist,
            revoked_serials: [None; MAX_SERIALS],
            serial_count: 0,
            revoked_builds: [None; MAX_BUILDS],
            build_count: 0,
            min_version_epoch,
        }
    }

    /// Returns a shared reference to the underlying [`DriverBlocklist`].
    #[inline]
    pub const fn sha256_blocklist(&self) -> &DriverBlocklist<MAX_HASHES> {
        &self.sha256_blocklist
    }

    /// Returns the active minimum SBAT version epoch.
    #[inline]
    pub const fn min_version_epoch(&self) -> u32 {
        self.min_version_epoch
    }

    /// Monotonically raises the minimum SBAT version epoch floor.
    ///
    /// Returns [`Err(HvciError::InvalidStateTransition)`] if `new_min < self.min_version_epoch`.
    pub fn raise_min_epoch(&mut self, new_min: u32) -> Result<(), HvciError> {
        if new_min < self.min_version_epoch {
            return Err(HvciError::InvalidStateTransition);
        }
        self.min_version_epoch = new_min;
        Ok(())
    }

    /// Inserts a SHA-256 digest into the reused [`DriverBlocklist`].
    pub fn revoke_sha256(&mut self, sha256: [u8; 32]) -> Result<(), HvciError> {
        self.sha256_blocklist.insert(sha256)
    }

    /// Inserts a revoked signer certificate serial number (idempotent).
    pub fn revoke_serial(&mut self, serial: u64) -> Result<(), HvciError> {
        if self.is_serial_revoked(serial) {
            return Ok(());
        }
        let mut i = 0;
        while i < MAX_SERIALS {
            if self.revoked_serials[i].is_none() {
                self.revoked_serials[i] = Some(serial);
                self.serial_count += 1;
                return Ok(());
            }
            i += 1;
        }
        Err(HvciError::CapacityExceeded)
    }

    /// Inserts a revoked 16-byte build-id (idempotent).
    pub fn revoke_build_id(&mut self, build_id: [u8; 16]) -> Result<(), HvciError> {
        if self.is_build_revoked(&build_id) {
            return Ok(());
        }
        let mut i = 0;
        while i < MAX_BUILDS {
            if self.revoked_builds[i].is_none() {
                self.revoked_builds[i] = Some(build_id);
                self.build_count += 1;
                return Ok(());
            }
            i += 1;
        }
        Err(HvciError::CapacityExceeded)
    }

    /// Returns `true` if `serial` matches any revoked signer serial.
    pub fn is_serial_revoked(&self, serial: u64) -> bool {
        let mut matched = false;
        let mut i = 0;
        while i < MAX_SERIALS {
            if let Some(s) = self.revoked_serials[i] {
                matched |= s == serial;
            }
            i += 1;
        }
        matched
    }

    /// Returns `true` if `build_id` matches any revoked build-id.
    pub fn is_build_revoked(&self, build_id: &[u8; 16]) -> bool {
        let mut matched = false;
        let mut i = 0;
        while i < MAX_BUILDS {
            if let Some(ref b) = self.revoked_builds[i] {
                matched |= build_ids_equal(b, build_id);
            }
            i += 1;
        }
        matched
    }

    /// Evaluates `meta` against SHA-256, signer serial, SBAT version epoch, and build-id rules.
    pub fn check_driver(&self, meta: &SbatDriverMetadata) -> Result<(), SbatRevocationReason> {
        if self.sha256_blocklist.is_blocked(&meta.sha256) {
            return Err(SbatRevocationReason::Sha256Blocklisted);
        }
        if self.is_serial_revoked(meta.signer_serial) {
            return Err(SbatRevocationReason::SignerSerialRevoked);
        }
        if meta.version_epoch < self.min_version_epoch {
            return Err(SbatRevocationReason::EpochTooOld {
                driver_epoch: meta.version_epoch,
                min_epoch: self.min_version_epoch,
            });
        }
        if self.is_build_revoked(&meta.build_id) {
            return Err(SbatRevocationReason::BuildIdRevoked);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 3. KernelCetGuard (CR4.CET / MSR_S_CET pin + VTL1 shadow-stack write-protect)
// ---------------------------------------------------------------------------

/// Errors returned by [`KernelCetGuard`] configuration and registration APIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CetGuardError {
    /// Guard is already locked from L0.
    AlreadyLocked,
    /// Attempted to lock without required `CR4.CET` or `MSR_S_CET` enable bits.
    MissingRequiredCetBits,
    /// Shadow-stack registration requires `VTL1` authority.
    UnauthorizedVtl,
    /// Address or length is zero or not 4 KiB page-aligned.
    UnalignedOrEmpty,
    /// Checked address range calculation overflowed `u64`.
    AddressOverflow,
    /// Range overlaps an existing shadow-stack entry.
    RangeConflict,
    /// Fixed-capacity shadow-stack table is full.
    CapacityExceeded,
}

impl fmt::Display for CetGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::AlreadyLocked => "kernel CET guard is already locked",
            Self::MissingRequiredCetBits => "required CR4.CET or MSR_S_CET bits are unset",
            Self::UnauthorizedVtl => "shadow-stack protection requires VTL1 authority",
            Self::UnalignedOrEmpty => "shadow-stack range must be non-empty and page-aligned",
            Self::AddressOverflow => "shadow-stack range overflowed u64",
            Self::RangeConflict => "shadow-stack range overlaps an existing entry",
            Self::CapacityExceeded => "shadow-stack table capacity exceeded",
        };
        f.write_str(msg)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ShadowStackRange {
    gpa: u64,
    hpa: u64,
    len: u64,
}

/// L0/VTL1 Kernel CET enforcement guard:
/// - Pins `CR4.CET` and `MSR_S_CET` monotonically (rejecting any disable or relaxation).
/// - Write-protects (and marks `NX`) `VTL1`-registered kernel shadow-stack frames against
///   guest writes or tampering via NPT faults ([`TrapReason::Npf`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelCetGuard<const MAX_SHSTK: usize = DEFAULT_MAX_SHADOW_STACKS> {
    locked: bool,
    cr4_effective: u64,
    s_cet_effective: u64,
    shadow_stacks: [Option<ShadowStackRange>; MAX_SHSTK],
    shstk_count: usize,
}

impl<const MAX_SHSTK: usize> Default for KernelCetGuard<MAX_SHSTK> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_SHSTK: usize> KernelCetGuard<MAX_SHSTK> {
    /// Creates an unlocked `KernelCetGuard`. Guest writes fail closed until locked.
    pub const fn new() -> Self {
        Self {
            locked: false,
            cr4_effective: 0,
            s_cet_effective: 0,
            shadow_stacks: [None; MAX_SHSTK],
            shstk_count: 0,
        }
    }

    /// Returns `true` once L0 has pinned `CR4.CET` and `MSR_S_CET`.
    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Returns the effective `CR4` value.
    #[inline]
    pub const fn cr4(&self) -> u64 {
        self.cr4_effective
    }

    /// Returns the effective `MSR_S_CET` value.
    #[inline]
    pub const fn s_cet(&self) -> u64 {
        self.s_cet_effective
    }

    /// Returns the number of registered `VTL1`-protected shadow-stack ranges.
    #[inline]
    pub const fn shadow_stack_count(&self) -> usize {
        self.shstk_count
    }

    /// Returns `true` if `CR4.CET` and required `MSR_S_CET` bits remain active.
    #[inline]
    pub const fn cet_bits_intact(&self) -> bool {
        self.locked
            && (self.cr4_effective & CR4_CET) == CR4_CET
            && (self.s_cet_effective & REQUIRED_S_CET_BITS) == REQUIRED_S_CET_BITS
    }

    /// Checks consistency with an existing L0 [`PinnedRegGuard`].
    #[inline]
    pub const fn consistent_with_pinned_guard(&self, guard: &PinnedRegGuard) -> bool {
        guard.is_locked() && (guard.read_cr(PinnedCr::Cr4) & CR4_CET) == CR4_CET
    }

    /// Monotonically locks `CR4.CET` and `MSR_S_CET` from L0.
    ///
    /// Requires `CR4.CET`, `S_CET_SH_STK_EN`, and `S_CET_ENDBR_EN` to be set.
    /// Also rejects locking with `S_CET_WR_SHSTK_EN` enabled so shadow stacks cannot be
    /// overwritten via `WRSS`.
    pub fn lock_from_l0(&mut self, cr4: u64, s_cet: u64) -> Result<(), CetGuardError> {
        if self.locked {
            return Err(CetGuardError::AlreadyLocked);
        }
        if (cr4 & CR4_CET) != CR4_CET
            || (s_cet & REQUIRED_S_CET_BITS) != REQUIRED_S_CET_BITS
            || (s_cet & S_CET_WR_SHSTK_EN) != 0
        {
            return Err(CetGuardError::MissingRequiredCetBits);
        }
        self.cr4_effective = cr4;
        self.s_cet_effective = s_cet;
        self.locked = true;
        Ok(())
    }

    /// Intercepts a guest write to `CR4`. Rejects unlocked writes or any attempt to clear
    /// `CR4.CET` with [`TrapReason::PinnedCrWrite`], leaving `CR4` unchanged.
    pub fn write_cr4(&mut self, _vtl: VtlId, new_cr4: u64) -> Result<u64, TrapReason> {
        if !self.locked || (new_cr4 & CR4_CET) != CR4_CET {
            return Err(TrapReason::PinnedCrWrite);
        }
        self.cr4_effective = new_cr4;
        Ok(new_cr4)
    }

    /// Intercepts a guest write to `MSR_S_CET` (`0x6A2`).
    ///
    /// Once locked, any attempt to modify `MSR_S_CET` (disable shadow stacks, disable
    /// `ENDBR64`, enable `WRSS`, or otherwise relax CET state) traps with
    /// [`TrapReason::PinnedMsrWrite`] and leaves the effective value unchanged.
    pub fn write_s_cet(&mut self, _vtl: VtlId, new_s_cet: u64) -> Result<u64, TrapReason> {
        if !self.locked || new_s_cet != self.s_cet_effective {
            return Err(TrapReason::PinnedMsrWrite);
        }
        Ok(self.s_cet_effective)
    }

    /// Registers a kernel shadow-stack range as `VTL1` NPT write-protected and `NX`.
    pub fn register_shadow_stack(
        &mut self,
        caller_vtl: VtlId,
        gpa: u64,
        hpa: u64,
        len: u64,
    ) -> Result<(), CetGuardError> {
        if caller_vtl != VtlId::Vtl1 {
            return Err(CetGuardError::UnauthorizedVtl);
        }
        if len == 0 || !is_page_aligned(gpa) || !is_page_aligned(hpa) || !is_page_aligned(len) {
            return Err(CetGuardError::UnalignedOrEmpty);
        }
        gpa.checked_add(len).ok_or(CetGuardError::AddressOverflow)?;
        hpa.checked_add(len).ok_or(CetGuardError::AddressOverflow)?;

        let mut i = 0;
        while i < MAX_SHSTK {
            if let Some(existing) = self.shadow_stacks[i] {
                let gpa_ov = ranges_overlap(gpa, len, existing.gpa, existing.len)
                    .map_err(|_| CetGuardError::AddressOverflow)?;
                let hpa_ov = ranges_overlap(hpa, len, existing.hpa, existing.len)
                    .map_err(|_| CetGuardError::AddressOverflow)?;
                if gpa_ov || hpa_ov {
                    return Err(CetGuardError::RangeConflict);
                }
            }
            i += 1;
        }

        let mut j = 0;
        while j < MAX_SHSTK {
            if self.shadow_stacks[j].is_none() {
                self.shadow_stacks[j] = Some(ShadowStackRange { gpa, hpa, len });
                self.shstk_count += 1;
                return Ok(());
            }
            j += 1;
        }
        Err(CetGuardError::CapacityExceeded)
    }

    /// Validates an NPT access against `VTL1` write-protected kernel shadow-stack frames.
    ///
    /// - Any `Execute` access against a shadow-stack frame traps with [`TrapReason::Npf`].
    /// - Any `VTL0` `Write` access against a shadow-stack frame traps with [`TrapReason::Npf`].
    pub fn check_shadow_stack_access(
        &self,
        vtl: VtlId,
        gpa: u64,
        len: u64,
        access: AccessKind,
    ) -> Result<(), TrapReason> {
        if gpa.checked_add(len).is_none() {
            return Err(TrapReason::Npf);
        }
        if len == 0 {
            return Ok(());
        }
        let mut i = 0;
        while i < MAX_SHSTK {
            if let Some(ss) = self.shadow_stacks[i] {
                let overlaps =
                    ranges_overlap(gpa, len, ss.gpa, ss.len).map_err(|_| TrapReason::Npf)?;
                if overlaps {
                    if access == AccessKind::Execute {
                        return Err(TrapReason::Npf);
                    }
                    if access == AccessKind::Write && vtl == VtlId::Vtl0 {
                        return Err(TrapReason::Npf);
                    }
                }
            }
            i += 1;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 4. AmdSkinitDrtm (TPM 2.0 PCR 17-19 extend-only model)
// ---------------------------------------------------------------------------

/// TPM 2.0 DRTM Platform Configuration Registers owned by `AMD SKINIT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrtmPcr {
    /// PCR 17: Secure Loader Block (SLB) and L0 hypervisor image measurement.
    Pcr17,
    /// PCR 18: `VTL1` secure-kernel image measurement.
    Pcr18,
    /// PCR 19: Post-launch runtime policy/config measurement (IOMMU/CET/blocklist).
    Pcr19,
}

impl DrtmPcr {
    /// Returns the architectural TPM 2.0 PCR index (17, 18, or 19).
    #[inline]
    pub const fn index(self) -> u8 {
        match self {
            Self::Pcr17 => 17,
            Self::Pcr18 => 18,
            Self::Pcr19 => 19,
        }
    }

    #[inline]
    const fn bank_offset(self) -> usize {
        match self {
            Self::Pcr17 => 0,
            Self::Pcr18 => 1,
            Self::Pcr19 => 2,
        }
    }
}

/// Errors returned by [`AmdSkinitDrtm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrtmError {
    /// `SKINIT` launch has not occurred yet; PCRs 17–19 are unavailable.
    NotLaunched,
}

impl fmt::Display for DrtmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLaunched => f.write_str("AMD SKINIT DRTM has not been launched"),
        }
    }
}

/// Pluggable 32-byte digest and TPM2 extend primitive for [`AmdSkinitDrtm`].
///
/// Production code uses [`Sha256DrtmHash`] (pure-safe FIPS 180-4 SHA-256). Bounded CBMC
/// verification substitutes a lightweight algebraic implementation to avoid bit-blasting
/// 64 SHA-256 compression rounds per extend.
pub trait DrtmHash {
    /// Computes the 32-byte digest of `input`.
    fn hash_bytes(input: &[u8]) -> [u8; 32];

    /// Computes TPM 2.0 extend: `H(current || measurement)`.
    fn extend(current: &[u8; 32], measurement: &[u8; 32]) -> [u8; 32];
}

/// Pure-safe `#![no_std]` FIPS 180-4 SHA-256 implementation for [`AmdSkinitDrtm`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sha256DrtmHash;

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    let mut i = 0;
    while i < 16 {
        let base = i * 4;
        w[i] = u32::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
        i += 1;
    }
    while i < 64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
        i += 1;
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    let mut r = 0;
    while r < 64 {
        let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[r])
            .wrapping_add(w[r]);
        let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = big_s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
        r += 1;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

impl Sha256DrtmHash {
    /// Computes standard FIPS 180-4 SHA-256 over `input`.
    pub fn digest(input: &[u8]) -> [u8; 32] {
        let mut state = SHA256_IV;
        let bit_len = (input.len() as u64).wrapping_mul(8);

        let mut offset = 0;
        let mut block = [0u8; 64];
        while input.len() - offset >= 64 {
            block.copy_from_slice(&input[offset..offset + 64]);
            sha256_compress(&mut state, &block);
            offset += 64;
        }

        let rem = input.len() - offset;
        block = [0u8; 64];
        block[..rem].copy_from_slice(&input[offset..]);
        block[rem] = 0x80;
        if rem >= 56 {
            sha256_compress(&mut state, &block);
            block = [0u8; 64];
        }
        block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &block);

        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 8 {
            let bytes = state[i].to_be_bytes();
            out[i * 4..i * 4 + 4].copy_from_slice(&bytes);
            i += 1;
        }
        out
    }
}

impl DrtmHash for Sha256DrtmHash {
    fn hash_bytes(input: &[u8]) -> [u8; 32] {
        Self::digest(input)
    }

    fn extend(current: &[u8; 32], measurement: &[u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(current);
        buf[32..].copy_from_slice(measurement);
        Self::digest(&buf)
    }
}

/// Snapshot of `AMD SKINIT` DRTM PCRs 17, 18, and 19.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkinitPcrBank {
    /// TPM2 PCR 17 (`L0` hypervisor / SLB measurement).
    pub pcr17: [u8; 32],
    /// TPM2 PCR 18 (`VTL1` secure-kernel measurement).
    pub pcr18: [u8; 32],
    /// TPM2 PCR 19 (runtime policy extensions).
    pub pcr19: [u8; 32],
}

impl SkinitPcrBank {
    /// Computes a deterministic digest over PCRs 17, 18, and 19 suitable for binding into
    /// [`PcrBinding::skinit_pcr17_19_digest`].
    pub fn combined_digest<H: DrtmHash>(&self) -> [u8; 32] {
        let d17 = H::extend(&[0u8; 32], &self.pcr17);
        let d18 = H::extend(&d17, &self.pcr18);
        H::extend(&d18, &self.pcr19)
    }

    /// Constructs a [`PcrBinding`] combining `sprout_tpm2_digest` with this bank's PCR 17–19 digest.
    pub fn to_pcr_binding<H: DrtmHash>(&self, sprout_tpm2_digest: [u8; 32]) -> PcrBinding {
        PcrBinding {
            sprout_tpm2_digest,
            skinit_pcr17_19_digest: Some(self.combined_digest::<H>()),
        }
    }
}

/// Deterministic TPM 2.0 PCR 17–19 extension model for `AMD SKINIT` Secure Launch.
///
/// Models a Dynamic Root of Trust for Measurement (DRTM) that measures the L0 hypervisor
/// image (PCR 17) and `VTL1` secure-kernel image (PCR 18) independently of prior UEFI/SMM
/// boot state. Outside [`Self::skinit_launch`], PCRs are strictly extend-only — no reset,
/// clear, or overwrite operation exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdSkinitDrtm<H: DrtmHash = Sha256DrtmHash> {
    launched: bool,
    launch_epoch: u64,
    pcrs: SkinitPcrBank,
    ext_counts: [u64; 3],
    _hash: core::marker::PhantomData<H>,
}

impl<H: DrtmHash> Default for AmdSkinitDrtm<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: DrtmHash> AmdSkinitDrtm<H> {
    /// Creates an unlaunched `AmdSkinitDrtm` instance.
    pub const fn new() -> Self {
        Self {
            launched: false,
            launch_epoch: 0,
            pcrs: SkinitPcrBank {
                pcr17: [0u8; 32],
                pcr18: [0u8; 32],
                pcr19: [0u8; 32],
            },
            ext_counts: [0u64; 3],
            _hash: core::marker::PhantomData,
        }
    }

    /// Returns `true` after [`Self::skinit_launch`] has executed at least once.
    #[inline]
    pub const fn is_launched(&self) -> bool {
        self.launched
    }

    /// Returns the number of `AMD SKINIT` launches / re-launches performed.
    #[inline]
    pub const fn launch_epoch(&self) -> u64 {
        self.launch_epoch
    }

    /// Returns the number of extend operations performed on `pcr` in the current launch epoch.
    #[inline]
    pub const fn extension_count(&self, pcr: DrtmPcr) -> u64 {
        self.ext_counts[pcr.bank_offset()]
    }

    /// Executes an `AMD SKINIT` Secure Launch (or re-launch).
    ///
    /// Hardware-resets PCRs 17–19 to zero, measures `l0_image` into PCR 17 and `vtl1_image`
    /// into PCR 18 independently of UEFI/SMM state, and advances `launch_epoch`.
    pub fn skinit_launch(&mut self, l0_image: &[u8], vtl1_image: &[u8]) -> SkinitPcrBank {
        let l0_digest = H::hash_bytes(l0_image);
        let vtl1_digest = H::hash_bytes(vtl1_image);

        self.pcrs = SkinitPcrBank {
            pcr17: H::extend(&[0u8; 32], &l0_digest),
            pcr18: H::extend(&[0u8; 32], &vtl1_digest),
            pcr19: [0u8; 32],
        };
        self.ext_counts = [1, 1, 0];
        self.launched = true;
        self.launch_epoch = self.launch_epoch.saturating_add(1);
        self.pcrs
    }

    /// Extends `pcr` monotonically with a 32-byte `measurement` digest (`H(old || measurement)`).
    pub fn extend_pcr(
        &mut self,
        pcr: DrtmPcr,
        measurement: &[u8; 32],
    ) -> Result<[u8; 32], DrtmError> {
        if !self.launched {
            return Err(DrtmError::NotLaunched);
        }
        let target = match pcr {
            DrtmPcr::Pcr17 => &mut self.pcrs.pcr17,
            DrtmPcr::Pcr18 => &mut self.pcrs.pcr18,
            DrtmPcr::Pcr19 => &mut self.pcrs.pcr19,
        };
        *target = H::extend(target, measurement);
        let idx = pcr.bank_offset();
        self.ext_counts[idx] = self.ext_counts[idx].saturating_add(1);
        Ok(*target)
    }

    /// Hashes `data` and monotonically extends `pcr` with the resulting digest.
    pub fn extend_pcr_bytes(&mut self, pcr: DrtmPcr, data: &[u8]) -> Result<[u8; 32], DrtmError> {
        let digest = H::hash_bytes(data);
        self.extend_pcr(pcr, &digest)
    }

    /// Reads the current value of `pcr`.
    pub const fn pcr_value(&self, pcr: DrtmPcr) -> Result<[u8; 32], DrtmError> {
        if !self.launched {
            return Err(DrtmError::NotLaunched);
        }
        Ok(match pcr {
            DrtmPcr::Pcr17 => self.pcrs.pcr17,
            DrtmPcr::Pcr18 => self.pcrs.pcr18,
            DrtmPcr::Pcr19 => self.pcrs.pcr19,
        })
    }

    /// Returns a snapshot of PCRs 17–19 once launched.
    pub const fn bank(&self) -> Result<SkinitPcrBank, DrtmError> {
        if !self.launched {
            return Err(DrtmError::NotLaunched);
        }
        Ok(self.pcrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::npt::{PAGE_SIZE, PageOwner, VsmMemoryMap};
    use crate::pinned::{CR0_WP, CR4_SMAP, CR4_SMEP, EFER_NXE};

    #[test]
    fn iommu_lock_is_monotonic_and_blocks_all_restricted_devices() {
        let mut map = VsmMemoryMap::<8>::new();
        let l0_hpa = 0x1000_0000;
        let vtl1_hpa = 0x1000_1000;
        let text_hpa = 0x1000_2000;
        let shstk_hpa = 0x1000_3000;
        let dma_ram = 0x1000_4000;

        map.register_frame(l0_hpa, PageOwner::L0Private).unwrap();
        map.register_frame(vtl1_hpa, PageOwner::Vtl1Private)
            .unwrap();
        map.register_frame(text_hpa, PageOwner::Vtl0Ram).unwrap();
        map.register_frame(shstk_hpa, PageOwner::Vtl0Ram).unwrap();
        map.register_frame(dma_ram, PageOwner::Vtl0Ram).unwrap();

        let mut guard = IommuDmaGuard::<8, 4>::new();
        guard
            .protect_range(l0_hpa, PAGE_SIZE, ProtectedFrameKind::L0Hypervisor)
            .unwrap();
        guard
            .protect_range(vtl1_hpa, PAGE_SIZE, ProtectedFrameKind::Vtl1Private)
            .unwrap();
        guard
            .protect_range(text_hpa, PAGE_SIZE, ProtectedFrameKind::KernelText)
            .unwrap();
        guard
            .protect_range(shstk_hpa, PAGE_SIZE, ProtectedFrameKind::KernelShadowStack)
            .unwrap();

        // Runtime AMD-Vi transition cannot skip Sprout pre-boot lock.
        assert_eq!(
            guard.transition_to_amd_vi(),
            Err(DmaGuardError::InvalidTransition)
        );
        // Unlocked DMA fails closed.
        let unlocked_fault = guard
            .check_dma(0x0100, DmaDeviceClass::Pcie, dma_ram, 64, true, &map)
            .unwrap_err();
        assert_eq!(unlocked_fault.reason, DmaFaultReason::NotLockedFailClosed);

        // Engage Sprout pre-boot lock, then hand off monotonically to AMD-Vi.
        guard.lock_sprout_preboot().unwrap();
        assert_eq!(guard.lock_state(), IommuLockState::SproutPreBootLocked);
        assert_eq!(guard.unlock(), Err(DmaGuardError::UnlockForbidden));
        guard.transition_to_amd_vi().unwrap();
        assert_eq!(guard.lock_state(), IommuLockState::RuntimeAmdViLocked);
        assert_eq!(guard.unlock(), Err(DmaGuardError::UnlockForbidden));
        assert_eq!(
            guard.lock_sprout_preboot(),
            Err(DmaGuardError::UnlockForbidden)
        );

        // Ordinary VTL0 RAM DMA succeeds.
        assert!(
            guard
                .check_dma(0x0200, DmaDeviceClass::Pcie, dma_ram, 256, true, &map)
                .is_ok()
        );

        // All four device classes are blocked on all four protected frame kinds.
        let devices = [
            DmaDeviceClass::Pcie,
            DmaDeviceClass::Thunderbolt,
            DmaDeviceClass::Usb4,
            DmaDeviceClass::ProprietaryGpu,
        ];
        let targets = [
            (l0_hpa, ProtectedFrameKind::L0Hypervisor),
            (vtl1_hpa, ProtectedFrameKind::Vtl1Private),
            (text_hpa, ProtectedFrameKind::KernelText),
            (shstk_hpa, ProtectedFrameKind::KernelShadowStack),
        ];

        for (i, dev) in devices.iter().copied().enumerate() {
            for (hpa, kind) in targets {
                let ev = guard
                    .check_dma(0x1000 + i as u32, dev, hpa, 64, true, &map)
                    .unwrap_err();
                assert_eq!(ev.device_class, dev);
                assert_eq!(ev.reason, DmaFaultReason::ProtectedRegion(kind));
                assert_eq!(ev.lock_state, IommuLockState::RuntimeAmdViLocked);
            }
        }

        // Total faults = 1 (unlocked) + 16 (4 devices * 4 targets) = 17; ring cap = 4 -> 13 dropped.
        assert_eq!(guard.total_faults(), 17);
        assert_eq!(guard.audit_len(), 4);
        assert_eq!(guard.overflow_count(), 13);
        let latest = guard.latest_fault().unwrap();
        assert_eq!(latest.seq, 16);
        assert_eq!(latest.device_class, DmaDeviceClass::ProprietaryGpu);
        assert_eq!(
            latest.reason,
            DmaFaultReason::ProtectedRegion(ProtectedFrameKind::KernelShadowStack)
        );
    }

    #[test]
    fn iommu_blocks_vsm_private_frames_even_if_unregistered_in_guard() {
        let mut map = VsmMemoryMap::<4>::new();
        let priv_hpa = 0x2000_0000;
        map.register_frame(priv_hpa, PageOwner::Vtl1Private)
            .unwrap();

        let mut guard = IommuDmaGuard::<4, 4>::new();
        guard.lock_sprout_preboot().unwrap();
        guard.transition_to_amd_vi().unwrap();

        let ev = guard
            .check_dma(
                0x0300,
                DmaDeviceClass::ProprietaryGpu,
                priv_hpa,
                128,
                false,
                &map,
            )
            .unwrap_err();
        assert_eq!(ev.reason, DmaFaultReason::VsmPrivateFrame);
        assert!(ev.device_class.is_quarantined_gpu());
    }

    #[test]
    fn sbat_driver_blocklist_reuses_hvci_blocklist_and_checks_all_fields() {
        let bad_hash = [0xDE; 32];
        let good_hash = [0x11; 32];
        let bad_serial = 0xBAD0_0001_u64;
        let good_serial = 0x0000_4242_u64;
        let bad_build = [0xFE; 16];
        let good_build = [0x22; 16];

        let mut hvci_bl = DriverBlocklist::<4>::new();
        hvci_bl.insert(bad_hash).unwrap();

        let mut sbat = SbatDriverBlocklist::<4, 4, 4>::from_hvci_blocklist(hvci_bl, 3);
        sbat.revoke_serial(bad_serial).unwrap();
        sbat.revoke_build_id(bad_build).unwrap();

        // Epoch cannot be lowered.
        assert_eq!(
            sbat.raise_min_epoch(2),
            Err(HvciError::InvalidStateTransition)
        );
        assert!(sbat.raise_min_epoch(3).is_ok());

        let base = SbatDriverMetadata {
            sha256: good_hash,
            signer_serial: good_serial,
            version_epoch: 3,
            build_id: good_build,
        };
        assert_eq!(sbat.check_driver(&base), Ok(()));

        // 1. SHA-256 revocation via reused hvci::DriverBlocklist.
        assert_eq!(
            sbat.check_driver(&SbatDriverMetadata {
                sha256: bad_hash,
                ..base
            }),
            Err(SbatRevocationReason::Sha256Blocklisted)
        );
        // 2. Signer serial revocation.
        assert_eq!(
            sbat.check_driver(&SbatDriverMetadata {
                signer_serial: bad_serial,
                ..base
            }),
            Err(SbatRevocationReason::SignerSerialRevoked)
        );
        // 3. SBAT version epoch rollback rejection.
        assert_eq!(
            sbat.check_driver(&SbatDriverMetadata {
                version_epoch: 2,
                ..base
            }),
            Err(SbatRevocationReason::EpochTooOld {
                driver_epoch: 2,
                min_epoch: 3,
            })
        );
        // 4. Build-id revocation.
        assert_eq!(
            sbat.check_driver(&SbatDriverMetadata {
                build_id: bad_build,
                ..base
            }),
            Err(SbatRevocationReason::BuildIdRevoked)
        );

        // Raising minimum epoch immediately revokes previously accepted epoch-3 driver.
        sbat.raise_min_epoch(4).unwrap();
        assert_eq!(
            sbat.check_driver(&base),
            Err(SbatRevocationReason::EpochTooOld {
                driver_epoch: 3,
                min_epoch: 4,
            })
        );
        assert!(sbat.sha256_blocklist().is_blocked(&bad_hash));
    }

    #[test]
    fn kernel_cet_guard_pins_registers_and_write_protects_shadow_stacks() {
        let mut cet = KernelCetGuard::<4>::new();
        let cr4 = CR4_SMEP | CR4_SMAP | CR4_CET;
        let s_cet = S_CET_SH_STK_EN | S_CET_ENDBR_EN;

        // Unlocked writes fail closed.
        assert_eq!(
            cet.write_cr4(VtlId::Vtl0, cr4),
            Err(TrapReason::PinnedCrWrite)
        );
        assert_eq!(
            cet.write_s_cet(VtlId::Vtl0, s_cet),
            Err(TrapReason::PinnedMsrWrite)
        );

        // Cannot lock without CR4.CET, without SH_STK_EN/ENDBR_EN, or with WR_SHSTK_EN enabled.
        assert_eq!(
            cet.lock_from_l0(cr4 & !CR4_CET, s_cet),
            Err(CetGuardError::MissingRequiredCetBits)
        );
        assert_eq!(
            cet.lock_from_l0(cr4, S_CET_SH_STK_EN),
            Err(CetGuardError::MissingRequiredCetBits)
        );
        assert_eq!(
            cet.lock_from_l0(cr4, s_cet | S_CET_WR_SHSTK_EN),
            Err(CetGuardError::MissingRequiredCetBits)
        );

        cet.lock_from_l0(cr4, s_cet).unwrap();
        assert!(cet.cet_bits_intact());
        assert_eq!(
            cet.lock_from_l0(cr4, s_cet),
            Err(CetGuardError::AlreadyLocked)
        );

        // Consistency check against PinnedRegGuard.
        let mut pinned = PinnedRegGuard::new();
        pinned
            .lock_from_l0(CR0_WP, cr4, EFER_NXE, 0xFFFF_8000, 0xFFFF_9000)
            .unwrap();
        assert!(cet.consistent_with_pinned_guard(&pinned));

        // Clearing CR4.CET or relaxing MSR_S_CET traps and leaves effective values unchanged.
        assert_eq!(
            cet.write_cr4(VtlId::Vtl0, cr4 & !CR4_CET),
            Err(TrapReason::PinnedCrWrite)
        );
        assert_eq!(cet.cr4(), cr4);
        assert_eq!(
            cet.write_s_cet(VtlId::Vtl0, s_cet & !S_CET_SH_STK_EN),
            Err(TrapReason::PinnedMsrWrite)
        );
        assert_eq!(
            cet.write_s_cet(VtlId::Vtl0, s_cet | S_CET_WR_SHSTK_EN),
            Err(TrapReason::PinnedMsrWrite)
        );
        assert_eq!(cet.s_cet(), s_cet);

        // Shadow-stack registration requires VTL1 authority.
        let ss_gpa = 0x5000_0000;
        let ss_hpa = 0x6000_0000;
        assert_eq!(
            cet.register_shadow_stack(VtlId::Vtl0, ss_gpa, ss_hpa, PAGE_SIZE),
            Err(CetGuardError::UnauthorizedVtl)
        );
        cet.register_shadow_stack(VtlId::Vtl1, ss_gpa, ss_hpa, PAGE_SIZE)
            .unwrap();

        // Guest writes and any execute fail closed with NPF.
        assert_eq!(
            cet.check_shadow_stack_access(VtlId::Vtl0, ss_gpa + 8, 8, AccessKind::Write),
            Err(TrapReason::Npf)
        );
        assert_eq!(
            cet.check_shadow_stack_access(VtlId::Vtl0, ss_gpa, 4, AccessKind::Execute),
            Err(TrapReason::Npf)
        );
        assert_eq!(
            cet.check_shadow_stack_access(VtlId::Vtl1, ss_gpa, 4, AccessKind::Execute),
            Err(TrapReason::Npf)
        );
        // Reads are permitted.
        assert_eq!(
            cet.check_shadow_stack_access(VtlId::Vtl0, ss_gpa, 8, AccessKind::Read),
            Ok(())
        );
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        // FIPS 180-4 empty message vector.
        let empty = Sha256DrtmHash::digest(b"");
        assert_eq!(
            empty,
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55,
            ]
        );
        // FIPS 180-4 "abc" vector.
        let abc = Sha256DrtmHash::digest(b"abc");
        assert_eq!(
            abc,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    #[test]
    fn skinit_drtm_is_deterministic_sensitive_and_extend_only() {
        let mut a = AmdSkinitDrtm::<Sha256DrtmHash>::new();
        let mut b = AmdSkinitDrtm::<Sha256DrtmHash>::new();
        assert_eq!(a.bank(), Err(DrtmError::NotLaunched));
        assert_eq!(
            a.extend_pcr(DrtmPcr::Pcr19, &[0x11; 32]),
            Err(DrtmError::NotLaunched)
        );

        let l0 = b"moss-l0-hypervisor-image-v1";
        let vtl1 = b"moss-vtl1-secure-kernel-v1";

        let bank_a = a.skinit_launch(l0, vtl1);
        let bank_b = b.skinit_launch(l0, vtl1);
        // Identical inputs yield identical PCR 17-19 measurements.
        assert_eq!(bank_a, bank_b);
        assert_eq!(a.launch_epoch(), 1);
        assert_eq!(a.extension_count(DrtmPcr::Pcr17), 1);
        assert_eq!(a.extension_count(DrtmPcr::Pcr18), 1);
        assert_eq!(a.extension_count(DrtmPcr::Pcr19), 0);

        // Single-byte mutation in L0 alters PCR 17 while leaving PCR 18 unchanged.
        let mut l0_tampered = *l0;
        l0_tampered[l0_tampered.len() - 1] ^= 0x01;
        let bank_l0_tampered = b.skinit_launch(&l0_tampered, vtl1);
        assert_ne!(bank_l0_tampered.pcr17, bank_a.pcr17);
        assert_eq!(bank_l0_tampered.pcr18, bank_a.pcr18);
        assert_eq!(b.launch_epoch(), 2);

        // Single-byte mutation in VTL1 alters PCR 18 while leaving PCR 17 unchanged.
        let mut vtl1_tampered = *vtl1;
        vtl1_tampered[0] ^= 0x01;
        let bank_vtl1_tampered = b.skinit_launch(l0, &vtl1_tampered);
        assert_eq!(bank_vtl1_tampered.pcr17, bank_a.pcr17);
        assert_ne!(bank_vtl1_tampered.pcr18, bank_a.pcr18);

        // Extending PCR 19 is monotonic and binds cleanly into zfs_vault::PcrBinding.
        let p19_first = a.extend_pcr_bytes(DrtmPcr::Pcr19, b"iommu+cet").unwrap();
        let p19_second = a.extend_pcr_bytes(DrtmPcr::Pcr19, b"sbat-v3").unwrap();
        assert_ne!(p19_first, [0u8; 32]);
        assert_ne!(p19_second, p19_first);
        assert_eq!(a.extension_count(DrtmPcr::Pcr19), 2);
        assert_eq!(a.pcr_value(DrtmPcr::Pcr17).unwrap(), bank_a.pcr17);

        let binding = a
            .bank()
            .unwrap()
            .to_pcr_binding::<Sha256DrtmHash>([0xAA; 32]);
        assert!(binding.skinit_pcr17_19_digest.is_some());

        // Re-launching with original clean images restores deterministic PCR 17-19 values
        // while advancing launch_epoch.
        let bank_relaunch = a.skinit_launch(l0, vtl1);
        assert_eq!(bank_relaunch, bank_a);
        assert_eq!(a.launch_epoch(), 2);
        assert_eq!(a.extension_count(DrtmPcr::Pcr19), 0);
    }
}
