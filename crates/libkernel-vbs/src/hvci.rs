//! Pure-safe HVCI / KMCI policy engine, NPT `W^X`, AMD `GMET` model, hugepage preservation,
//! and Vulnerable Driver Blocklist (`M8.6b`).
//!
//! Models hardware Stage-2 execute-permission controls across:
//! - AMD Zen 5 **GMET** (Guest Mode Execute-Trap) with independent supervisor/user execute bits.
//! - Intel **MBEC** (Mode-Based Execute Control).
//! - ARM64 Stage-2 **PXN/UXN** (Privileged/Unprivileged Execute-Never).
//! - Conservative software-split fallback (`SoftwareSplit`) when hardware mode-based execute
//!   controls are absent.
//!
//! Dynamic kernel code pages (`.ko`, `.o_binary` `M7.11`, eBPF JIT) always begin in
//! [`CodePageState::DynamicStagingRwNx`] and transition atomically to
//! [`CodePageState::DynamicSealedRx`] only when invoked by `VTL1` after passing both the
//! [`DriverBlocklist`] SHA-256 check and a cryptographic signature check bound to the
//! configured `Sprout` / local `sbctl` PKI digest.

#![forbid(unsafe_code)]

use core::fmt;

use crate::backend::{TrapReason, VsmArch, VtlId};
use crate::npt::{AccessKind, AccessPerm, PAGE_SIZE, ranges_overlap};

/// Default maximum number of tracked HVCI memory regions.
pub const DEFAULT_MAX_HVCI_REGIONS: usize = 32;

/// Default maximum number of SHA-256 digests in [`DriverBlocklist`].
pub const DEFAULT_MAX_BLOCKLIST_ENTRIES: usize = 32;

/// Size of a 2 MiB hugepage in bytes.
pub const PAGE_SIZE_2M: u64 = 2 * 1024 * 1024;

/// Size of a 1 GiB hugepage in bytes.
pub const PAGE_SIZE_1G: u64 = 1024 * 1024 * 1024;

/// Constant-time-style equality comparison for 32-byte digests.
#[inline]
pub fn digests_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Hardware virtualization capabilities for mode-based Stage-2 execute enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecModeCaps {
    /// AMD-V Guest Mode Execute-Trap (`GMET`, e.g. Zen 5) is present and enabled.
    pub amd_gmet: bool,
    /// Intel VT-x Mode-Based Execute Control (`MBEC`) is present and enabled.
    pub intel_mbec: bool,
    /// ARM64 EL2 Stage-2 independent privileged/unprivileged execute-never (`PXN`/`UXN`).
    pub arm64_stage2_xn: bool,
}

impl ExecModeCaps {
    /// Returns capabilities for an AMD Zen 5 host with hardware `GMET`.
    #[inline]
    pub const fn amd_zen5_gmet() -> Self {
        Self {
            amd_gmet: true,
            intel_mbec: false,
            arm64_stage2_xn: false,
        }
    }

    /// Returns capabilities for a host without hardware mode-based execute controls.
    #[inline]
    pub const fn software_fallback() -> Self {
        Self {
            amd_gmet: false,
            intel_mbec: false,
            arm64_stage2_xn: false,
        }
    }

    /// Returns capabilities for an Intel host with hardware `MBEC`.
    #[inline]
    pub const fn intel_mbec() -> Self {
        Self {
            amd_gmet: false,
            intel_mbec: true,
            arm64_stage2_xn: false,
        }
    }

    /// Returns capabilities for an ARM64 EL2 host with Stage-2 `PXN`/`UXN`.
    #[inline]
    pub const fn arm64_stage2_xn() -> Self {
        Self {
            amd_gmet: false,
            intel_mbec: false,
            arm64_stage2_xn: true,
        }
    }

    /// Selects the active [`Stage2ExecModel`] for `arch`, falling back to
    /// [`Stage2ExecModel::SoftwareSplit`] when the matching hardware feature is absent.
    #[inline]
    pub const fn select_model(self, arch: VsmArch) -> Stage2ExecModel {
        match arch {
            VsmArch::AmdSvm if self.amd_gmet => Stage2ExecModel::AmdGmet,
            VsmArch::IntelEpt if self.intel_mbec => Stage2ExecModel::IntelMbec,
            VsmArch::Arm64El2 if self.arm64_stage2_xn => Stage2ExecModel::Arm64Stage2Xn,
            _ => Stage2ExecModel::SoftwareSplit,
        }
    }
}

/// Active Stage-2 execute-permission enforcement model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage2ExecModel {
    /// AMD `GMET` (independent `supervisor_exec` and `user_exec` bits in NPT entries).
    AmdGmet,
    /// Intel `MBEC` (independent supervisor and user execute bits in EPT entries).
    IntelMbec,
    /// ARM64 Stage-2 `PXN`/`UXN` (independent privileged and unprivileged execute bits).
    Arm64Stage2Xn,
    /// Software-split fallback when hardware mode-based execute controls are absent.
    ///
    /// Mixed execute permissions require L0 to split affected pages and maintain pinned
    /// `CR4.SMEP` / trap-based enforcement; policy checks remain strictly fail-closed.
    SoftwareSplit,
}

impl Stage2ExecModel {
    /// Returns `true` if hardware enforces independent supervisor and user execute bits.
    #[inline]
    pub const fn has_hardware_mode_exec(self) -> bool {
        !matches!(self, Self::SoftwareSplit)
    }

    /// Returns `true` if `perm` requires software page-splitting under this model.
    #[inline]
    pub const fn requires_software_split(self, perm: Stage2ExecPerm) -> bool {
        matches!(self, Self::SoftwareSplit) && (perm.supervisor_exec != perm.user_exec)
    }

    /// Evaluates whether an instruction fetch in `mode` is permitted under `perm`.
    ///
    /// Both hardware models and [`Self::SoftwareSplit`] enforce `supervisor_exec` and
    /// `user_exec` strictly fail-closed, returning [`TrapReason::Npf`] on denial.
    #[inline]
    pub const fn check_exec(self, perm: Stage2ExecPerm, mode: ExecPriv) -> Result<(), TrapReason> {
        if perm.allows(mode) {
            Ok(())
        } else {
            Err(TrapReason::Npf)
        }
    }
}

/// Guest execution privilege level at the time of an instruction fetch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecPriv {
    /// Kernel / supervisor mode (CPL 0 on x86_64, EL1 on ARM64).
    Supervisor,
    /// User mode (CPL 3 on x86_64, EL0 on ARM64).
    User,
}

/// Independent supervisor-mode and user-mode Stage-2 execute permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stage2ExecPerm {
    /// Allow instruction fetch when guest executes in supervisor mode.
    pub supervisor_exec: bool,
    /// Allow instruction fetch when guest executes in user mode.
    pub user_exec: bool,
}

impl Stage2ExecPerm {
    /// Non-executable in both supervisor and user modes.
    pub const NONE: Self = Self {
        supervisor_exec: false,
        user_exec: false,
    };
    /// Executable only in supervisor mode (kernel `.text`, sealed modules/BPF JIT).
    pub const SUPERVISOR_ONLY: Self = Self {
        supervisor_exec: true,
        user_exec: false,
    };
    /// Executable only in user mode (user `.text`, blocked from kernel execution).
    pub const USER_ONLY: Self = Self {
        supervisor_exec: false,
        user_exec: true,
    };
    /// Executable in both supervisor and user modes (discouraged for kernel text).
    pub const BOTH: Self = Self {
        supervisor_exec: true,
        user_exec: true,
    };

    /// Returns `true` if `mode` is allowed to fetch instructions.
    #[inline]
    pub const fn allows(self, mode: ExecPriv) -> bool {
        match mode {
            ExecPriv::Supervisor => self.supervisor_exec,
            ExecPriv::User => self.user_exec,
        }
    }
}

/// Architectural NPT / Stage-2 page granularity tracked for hugepage preservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSize {
    /// Standard 4 KiB page.
    KiB4,
    /// 2 MiB hugepage.
    MiB2,
    /// 1 GiB hugepage.
    GiB1,
}

impl PageSize {
    /// Returns the page size in bytes.
    #[inline]
    pub const fn bytes(self) -> u64 {
        match self {
            Self::KiB4 => PAGE_SIZE,
            Self::MiB2 => PAGE_SIZE_2M,
            Self::GiB1 => PAGE_SIZE_1G,
        }
    }

    /// Returns the log2 shift for this page size.
    #[inline]
    pub const fn shift(self) -> u32 {
        match self {
            Self::KiB4 => 12,
            Self::MiB2 => 21,
            Self::GiB1 => 30,
        }
    }

    /// Returns `true` if `addr` is aligned to this page granularity.
    #[inline]
    pub const fn is_aligned(self, addr: u64) -> bool {
        (addr & (self.bytes() - 1)) == 0
    }

    /// Returns `true` for 2 MiB and 1 GiB hugepages.
    #[inline]
    pub const fn is_huge(self) -> bool {
        !matches!(self, Self::KiB4)
    }
}

/// Logical classification of a region managed by [`HvciPolicyEngine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionKind {
    /// Static `VTL0` kernel `.text` / `.rodata` (mapped immutable `R+X`).
    KernelText,
    /// `VTL0` kernel heap, stack, page cache, or DMA RAM (strictly `NX`).
    KernelData,
    /// GPU VRAM BAR MMIO region (strictly `NX`, must retain hugepages).
    VramBar,
    /// Dynamic code staging page (`.ko`, `.o_binary`, eBPF JIT).
    DynamicCode,
}

/// Lifecycle and permission state of a code or data page under HVCI policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodePageState {
    /// Immutable kernel `.text` / `.rodata`: `R+X`, never writable.
    KernelTextRxImmutable,
    /// Kernel data / heap / stack / page-cache / DMA / VRAM BAR: `RW+NX`, never executable.
    DataNx,
    /// Dynamic code staging page before `VTL1` signature and blocklist verification: `RW+NX`.
    DynamicStagingRwNx,
    /// Dynamic code verified by `VTL1` and atomically sealed: `R+X`, never writable.
    DynamicSealedRx,
    /// Rejected or tampered image quarantined by `VTL1`: no read, write, or execute access.
    Quarantined,
}

impl CodePageState {
    /// Returns the authoritative `R`/`W`/`X` permission triple for this state.
    ///
    /// Every state satisfies `W^X` (`!(write && exec)`).
    #[inline]
    pub const fn perm(self) -> AccessPerm {
        match self {
            Self::KernelTextRxImmutable | Self::DynamicSealedRx => AccessPerm::RX,
            Self::DataNx | Self::DynamicStagingRwNx => AccessPerm::RW,
            Self::Quarantined => AccessPerm::NONE,
        }
    }
}

/// Result status returned by the `VTL1` cryptographic signature verification hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigStatus {
    /// Signature cryptographically verified against the supplied PKI digest.
    Valid,
    /// No signature envelope was attached to the image.
    Missing,
    /// Signature verification failed or image bytes were tampered with.
    Invalid,
    /// Signature came from an untrusted or mismatched keyring.
    WrongKeyring,
}

/// Trusted keyring origin for dynamic code signing keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyringOrigin {
    /// Key anchored in the `Sprout` / local `sbctl` Secure Boot PKI digest.
    SproutSbctl,
    /// Unrecognized or untrusted keyring source.
    Unknown,
}

/// Outcome returned by [`SignatureVerifier::verify_image`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigVerification {
    /// Cryptographic verification outcome.
    pub status: SigStatus,
    /// Keyring origin of the verifying signer certificate/key.
    pub keyring: KeyringOrigin,
    /// Digest of the trusted PKI root/keyring anchor used for verification.
    pub signer_digest: [u8; 32],
    /// SHA-256 digest of the image bytes covered by the signature.
    pub image_sha256: [u8; 32],
}

/// Hook decoupling HVCI policy enforcement from concrete signature cryptography.
///
/// The L0/`VTL1` runtime wires an Ed25519 / RSA / ML-DSA verifier bound to the
/// `Sprout` / local `sbctl` PKI anchor through this trait.
pub trait SignatureVerifier {
    /// Verifies `signature` over `image_sha256` against `trusted_pki_digest`.
    fn verify_image(
        &self,
        image_sha256: &[u8; 32],
        signature: &[u8],
        trusted_pki_digest: &[u8; 32],
    ) -> SigVerification;
}

/// Errors returned by [`HvciPolicyEngine`] and [`DriverBlocklist`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HvciError {
    /// Image signature is missing, invalid, tampered, or not bound to the trusted PKI digest.
    SignatureInvalid,
    /// Image SHA-256 digest matches the Vulnerable Driver Blocklist.
    DriverBlocklisted,
    /// Caller VTL is not authorized to perform this policy transition (requires `VTL1`).
    UnauthorizedVtl,
    /// Requested lifecycle transition is invalid for the page's current state.
    InvalidStateTransition,
    /// Address is not aligned to the requested [`PageSize`].
    UnalignedRange,
    /// Checked range calculation overflowed `u64`.
    AddressOverflow,
    /// Requested region overlaps an existing tracked region.
    RangeConflict,
    /// Fixed-capacity region or blocklist table is full.
    CapacityExceeded,
    /// No tracked region covers the requested guest physical address.
    PageNotFound,
    /// Attempted to mutate an immutable [`CodePageState::KernelTextRxImmutable`] region.
    ImmutableKernelText,
    /// GPU VRAM BAR hugepages cannot be split for dynamic code staging.
    VramSplitForbidden,
}

impl fmt::Display for HvciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::SignatureInvalid => "HVCI image signature invalid or untrusted",
            Self::DriverBlocklisted => "HVCI image denied by Vulnerable Driver Blocklist",
            Self::UnauthorizedVtl => "HVCI state transition requires VTL1 authority",
            Self::InvalidStateTransition => "invalid HVCI code page state transition",
            Self::UnalignedRange => "HVCI region address is not aligned to page size",
            Self::AddressOverflow => "HVCI region range overflowed u64",
            Self::RangeConflict => "HVCI region overlaps an existing mapping",
            Self::CapacityExceeded => "HVCI table capacity exceeded",
            Self::PageNotFound => "HVCI region not found",
            Self::ImmutableKernelText => "kernel text/rodata region is immutable",
            Self::VramSplitForbidden => "GPU VRAM BAR hugepage cannot be split for dynamic code",
        };
        f.write_str(msg)
    }
}

/// Fixed-capacity SHA-256 Vulnerable Driver Blocklist checked before sealing dynamic code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverBlocklist<const MAX_ENTRIES: usize = DEFAULT_MAX_BLOCKLIST_ENTRIES> {
    entries: [Option<[u8; 32]>; MAX_ENTRIES],
    count: usize,
}

impl<const MAX_ENTRIES: usize> Default for DriverBlocklist<MAX_ENTRIES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_ENTRIES: usize> DriverBlocklist<MAX_ENTRIES> {
    /// Creates an empty blocklist.
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_ENTRIES],
            count: 0,
        }
    }

    /// Returns the number of blocked SHA-256 digests.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no digests are blocklisted.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns `true` if `sha256` matches any blocklisted driver digest.
    pub fn is_blocked(&self, sha256: &[u8; 32]) -> bool {
        let mut matched = false;
        let mut i = 0;
        while i < MAX_ENTRIES {
            if let Some(ref blocked) = self.entries[i] {
                matched |= digests_equal(blocked, sha256);
            }
            i += 1;
        }
        matched
    }

    /// Inserts a vulnerable driver SHA-256 digest into the blocklist.
    ///
    /// Re-inserting an existing digest is an idempotent no-op.
    pub fn insert(&mut self, sha256: [u8; 32]) -> Result<(), HvciError> {
        if self.is_blocked(&sha256) {
            return Ok(());
        }
        let mut i = 0;
        while i < MAX_ENTRIES {
            if self.entries[i].is_none() {
                self.entries[i] = Some(sha256);
                self.count += 1;
                return Ok(());
            }
            i += 1;
        }
        Err(HvciError::CapacityExceeded)
    }
}

/// Snapshot metadata for a single region tracked by [`HvciPolicyEngine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvciRegion {
    /// Guest physical base address aligned to [`Self::original_page_size`].
    pub gpa: u64,
    /// Originally requested NPT / Stage-2 page granularity.
    pub original_page_size: PageSize,
    /// Current effective NPT / Stage-2 page granularity (drops to `KiB4` if split).
    pub effective_page_size: PageSize,
    /// Logical classification of this region.
    pub kind: RegionKind,
    /// Current HVCI code/data state.
    pub state: CodePageState,
    /// Independent supervisor/user execute permission flags.
    pub exec_perm: Stage2ExecPerm,
    /// `true` if a `MiB2` / `GiB1` hugepage was split for dynamic code staging.
    pub split_for_dynamic: bool,
    /// `true` if a `SoftwareSplit` fallback requires L0 to split mixed execute permissions.
    pub split_for_software_exec: bool,
    /// Verified SHA-256 digest once sealed into [`CodePageState::DynamicSealedRx`].
    pub sealed_sha256: Option<[u8; 32]>,
}

impl HvciRegion {
    /// Returns the effective `R`/`W`/`X` permission triple for this region.
    #[inline]
    pub const fn perm(&self) -> AccessPerm {
        self.state.perm()
    }

    /// Returns `true` if the region started as a hugepage and still retains it unsplit.
    #[inline]
    pub const fn hugepage_preserved(&self) -> bool {
        self.original_page_size.is_huge()
            && matches!(
                (self.original_page_size, self.effective_page_size),
                (PageSize::MiB2, PageSize::MiB2) | (PageSize::GiB1, PageSize::GiB1)
            )
            && !self.split_for_dynamic
            && !self.split_for_software_exec
    }

    fn covers(&self, gpa: u64) -> bool {
        match self.gpa.checked_add(self.original_page_size.bytes()) {
            Some(end) => gpa >= self.gpa && gpa < end,
            None => false,
        }
    }
}

/// Pure-safe HVCI / KMCI policy engine enforcing NPT `W^X`, mode-based execute checks,
/// hugepage preservation, and `VTL1`-gated dynamic code sealing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvciPolicyEngine<
    const MAX_REGIONS: usize = DEFAULT_MAX_HVCI_REGIONS,
    const MAX_BLOCKLIST: usize = DEFAULT_MAX_BLOCKLIST_ENTRIES,
> {
    exec_model: Stage2ExecModel,
    trusted_pki_digest: [u8; 32],
    blocklist: DriverBlocklist<MAX_BLOCKLIST>,
    regions: [Option<HvciRegion>; MAX_REGIONS],
    region_count: usize,
}

impl<const MAX_REGIONS: usize, const MAX_BLOCKLIST: usize>
    HvciPolicyEngine<MAX_REGIONS, MAX_BLOCKLIST>
{
    /// Constructs a new HVCI policy engine for `arch` using `caps` and the `Sprout`/local
    /// `sbctl` trusted PKI digest.
    pub const fn new(
        arch: VsmArch,
        caps: ExecModeCaps,
        trusted_pki_digest: [u8; 32],
        blocklist: DriverBlocklist<MAX_BLOCKLIST>,
    ) -> Self {
        Self {
            exec_model: caps.select_model(arch),
            trusted_pki_digest,
            blocklist,
            regions: [None; MAX_REGIONS],
            region_count: 0,
        }
    }

    /// Returns the active Stage-2 execute enforcement model.
    #[inline]
    pub const fn exec_model(&self) -> Stage2ExecModel {
        self.exec_model
    }

    /// Returns the configured `Sprout` / local `sbctl` PKI digest.
    #[inline]
    pub const fn trusted_pki_digest(&self) -> &[u8; 32] {
        &self.trusted_pki_digest
    }

    /// Returns a shared reference to the Vulnerable Driver Blocklist.
    #[inline]
    pub const fn blocklist(&self) -> &DriverBlocklist<MAX_BLOCKLIST> {
        &self.blocklist
    }

    /// Returns a mutable reference to the Vulnerable Driver Blocklist.
    #[inline]
    pub const fn blocklist_mut(&mut self) -> &mut DriverBlocklist<MAX_BLOCKLIST> {
        &mut self.blocklist
    }

    /// Returns the number of tracked regions.
    #[inline]
    pub const fn region_count(&self) -> usize {
        self.region_count
    }

    fn insert_region_raw(&mut self, region: HvciRegion) -> Result<(), HvciError> {
        let mut i = 0;
        while i < MAX_REGIONS {
            if self.regions[i].is_none() {
                self.regions[i] = Some(region);
                self.region_count += 1;
                return Ok(());
            }
            i += 1;
        }
        Err(HvciError::CapacityExceeded)
    }

    fn check_non_overlapping(&self, gpa: u64, size: u64) -> Result<(), HvciError> {
        gpa.checked_add(size).ok_or(HvciError::AddressOverflow)?;
        let mut i = 0;
        while i < MAX_REGIONS {
            if let Some(ref existing) = self.regions[i] {
                let overlaps =
                    ranges_overlap(gpa, size, existing.gpa, existing.original_page_size.bytes())
                        .map_err(|_| HvciError::AddressOverflow)?;
                if overlaps {
                    return Err(HvciError::RangeConflict);
                }
            }
            i += 1;
        }
        Ok(())
    }

    fn find_effective_idx(&self, gpa: u64) -> Option<usize> {
        // Dynamic 4 KiB entries carved out of a hugepage DataNx region take precedence
        // over their enclosing parent region.
        let mut parent_idx = None;
        let mut i = 0;
        while i < MAX_REGIONS {
            if let Some(ref region) = self.regions[i]
                && region.covers(gpa)
            {
                if region.kind == RegionKind::DynamicCode {
                    return Some(i);
                }
                parent_idx = Some(i);
            }
            i += 1;
        }
        parent_idx
    }

    fn find_exact_idx(&self, gpa: u64, only_dynamic: bool) -> Option<usize> {
        let mut i = 0;
        while i < MAX_REGIONS {
            if let Some(ref region) = self.regions[i]
                && region.gpa == gpa
                && (!only_dynamic || region.kind == RegionKind::DynamicCode)
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Returns a copy of the region governing `gpa` (preferring carved dynamic pages).
    pub fn region_for_gpa(&self, gpa: u64) -> Option<HvciRegion> {
        let idx = self.find_effective_idx(gpa)?;
        self.regions[idx]
    }

    /// Registers an immutable `VTL0` kernel `.text` / `.rodata` region (`R+X`, supervisor-only).
    pub fn register_kernel_text(&mut self, gpa: u64, page_size: PageSize) -> Result<(), HvciError> {
        self.register_text_region(gpa, page_size, Stage2ExecPerm::SUPERVISOR_ONLY)
    }

    /// Registers an immutable `R+X` code region with explicit supervisor/user execute flags.
    pub fn register_text_region(
        &mut self,
        gpa: u64,
        page_size: PageSize,
        exec_perm: Stage2ExecPerm,
    ) -> Result<(), HvciError> {
        if !page_size.is_aligned(gpa) {
            return Err(HvciError::UnalignedRange);
        }
        self.check_non_overlapping(gpa, page_size.bytes())?;
        let split_for_software_exec = self.exec_model.requires_software_split(exec_perm);
        let effective_page_size = if split_for_software_exec && page_size.is_huge() {
            PageSize::KiB4
        } else {
            page_size
        };
        self.insert_region_raw(HvciRegion {
            gpa,
            original_page_size: page_size,
            effective_page_size,
            kind: RegionKind::KernelText,
            state: CodePageState::KernelTextRxImmutable,
            exec_perm,
            split_for_dynamic: false,
            split_for_software_exec,
            sealed_sha256: None,
        })
    }

    /// Registers a `VTL0` data RAM region (heap, stack, page cache, DMA) mapped strictly `NX`.
    pub fn register_data_nx(&mut self, gpa: u64, page_size: PageSize) -> Result<(), HvciError> {
        self.register_nx_region(gpa, page_size, RegionKind::KernelData)
    }

    /// Registers a GPU VRAM BAR MMIO region mapped strictly `NX` with hugepage retention.
    pub fn register_vram_bar_nx(&mut self, gpa: u64, page_size: PageSize) -> Result<(), HvciError> {
        self.register_nx_region(gpa, page_size, RegionKind::VramBar)
    }

    fn register_nx_region(
        &mut self,
        gpa: u64,
        page_size: PageSize,
        kind: RegionKind,
    ) -> Result<(), HvciError> {
        if !page_size.is_aligned(gpa) {
            return Err(HvciError::UnalignedRange);
        }
        self.check_non_overlapping(gpa, page_size.bytes())?;
        self.insert_region_raw(HvciRegion {
            gpa,
            original_page_size: page_size,
            effective_page_size: page_size,
            kind,
            state: CodePageState::DataNx,
            exec_perm: Stage2ExecPerm::NONE,
            split_for_dynamic: false,
            split_for_software_exec: false,
            sealed_sha256: None,
        })
    }

    /// Registers a standalone 4 KiB dynamic code staging page in
    /// [`CodePageState::DynamicStagingRwNx`] (`RW+NX`).
    pub fn register_dynamic_staging(&mut self, gpa: u64) -> Result<(), HvciError> {
        if !PageSize::KiB4.is_aligned(gpa) {
            return Err(HvciError::UnalignedRange);
        }
        self.check_non_overlapping(gpa, PAGE_SIZE)?;
        self.insert_region_raw(HvciRegion {
            gpa,
            original_page_size: PageSize::KiB4,
            effective_page_size: PageSize::KiB4,
            kind: RegionKind::DynamicCode,
            state: CodePageState::DynamicStagingRwNx,
            exec_perm: Stage2ExecPerm::NONE,
            split_for_dynamic: false,
            split_for_software_exec: false,
            sealed_sha256: None,
        })
    }

    /// Explicitly splits a `MiB2` or `GiB1` [`RegionKind::KernelData`] region to carve out a
    /// single 4 KiB [`CodePageState::DynamicStagingRwNx`] page at `dynamic_gpa`.
    ///
    /// GPU VRAM BAR regions ([`RegionKind::VramBar`]) refuse splitting with
    /// [`HvciError::VramSplitForbidden`] so their hugepage NPT mappings are preserved.
    pub fn split_hugepage_for_dynamic(&mut self, dynamic_gpa: u64) -> Result<(), HvciError> {
        if !PageSize::KiB4.is_aligned(dynamic_gpa) {
            return Err(HvciError::UnalignedRange);
        }
        dynamic_gpa
            .checked_add(PAGE_SIZE)
            .ok_or(HvciError::AddressOverflow)?;

        // Reject if a dynamic entry already overlaps dynamic_gpa.
        let mut i = 0;
        while i < MAX_REGIONS {
            if let Some(ref existing) = self.regions[i]
                && existing.kind == RegionKind::DynamicCode
            {
                let overlaps = ranges_overlap(
                    dynamic_gpa,
                    PAGE_SIZE,
                    existing.gpa,
                    existing.original_page_size.bytes(),
                )
                .map_err(|_| HvciError::AddressOverflow)?;
                if overlaps {
                    return Err(HvciError::RangeConflict);
                }
            }
            i += 1;
        }

        let parent_idx = self
            .find_effective_idx(dynamic_gpa)
            .ok_or(HvciError::PageNotFound)?;
        let (parent_kind, parent_state) = match self.regions[parent_idx] {
            Some(ref parent) => (parent.kind, parent.state),
            None => return Err(HvciError::PageNotFound),
        };

        match parent_kind {
            RegionKind::VramBar => return Err(HvciError::VramSplitForbidden),
            RegionKind::KernelText => return Err(HvciError::ImmutableKernelText),
            RegionKind::DynamicCode => return Err(HvciError::RangeConflict),
            RegionKind::KernelData => {
                if parent_state != CodePageState::DataNx {
                    return Err(HvciError::InvalidStateTransition);
                }
            }
        }

        // Insert first so table-full failures never mutate the parent hugepage record.
        self.insert_region_raw(HvciRegion {
            gpa: dynamic_gpa,
            original_page_size: PageSize::KiB4,
            effective_page_size: PageSize::KiB4,
            kind: RegionKind::DynamicCode,
            state: CodePageState::DynamicStagingRwNx,
            exec_perm: Stage2ExecPerm::NONE,
            split_for_dynamic: false,
            split_for_software_exec: false,
            sealed_sha256: None,
        })?;

        if let Some(parent_mut) = self.regions[parent_idx].as_mut()
            && parent_mut.original_page_size.is_huge()
        {
            parent_mut.effective_page_size = PageSize::KiB4;
            parent_mut.split_for_dynamic = true;
        }
        Ok(())
    }

    /// Evaluates a `VTL0` memory access against the authoritative HVCI NPT policy.
    ///
    /// `guest_cr3` is accepted solely to make explicit that `VTL0` altering its own guest
    /// page tables (`CR3`) never weakens Stage-2 `R`/`W`/`X` or mode-based execute checks.
    pub fn check_access(
        &self,
        gpa: u64,
        access: AccessKind,
        exec_priv: ExecPriv,
        _guest_cr3: u64,
    ) -> Result<CodePageState, TrapReason> {
        let idx = self.find_effective_idx(gpa).ok_or(TrapReason::Npf)?;
        let (state, exec_perm) = match self.regions[idx] {
            Some(ref region) => (region.state, region.exec_perm),
            None => return Err(TrapReason::Npf),
        };
        let perm = state.perm();
        if !perm.allows(access) {
            return Err(TrapReason::Npf);
        }
        if access == AccessKind::Execute {
            self.exec_model.check_exec(exec_perm, exec_priv)?;
        }
        Ok(state)
    }

    /// Atomically verifies and seals a [`CodePageState::DynamicStagingRwNx`] page into
    /// [`CodePageState::DynamicSealedRx`] (`R+X`, supervisor-only).
    ///
    /// Enforce order:
    /// 1. Caller must be `VTL1` (otherwise [`HvciError::UnauthorizedVtl`], page unchanged).
    /// 2. Target page must exist and be in `DynamicStagingRwNx` (immutable `.text` returns
    ///    [`HvciError::ImmutableKernelText`]; other states return
    ///    [`HvciError::InvalidStateTransition`]).
    /// 3. SHA-256 digest checked against [`DriverBlocklist`]; blocklisted images are
    ///    quarantined immediately with [`HvciError::DriverBlocklisted`].
    /// 4. Cryptographic signature verified via `verifier` against the configured `Sprout` /
    ///    local `sbctl` PKI digest; missing, invalid, tampered, wrong-keyring, or mismatched
    ///    digest results quarantine the page with [`HvciError::SignatureInvalid`].
    /// 5. Only when every check passes does the page transition atomically to
    ///    [`CodePageState::DynamicSealedRx`].
    pub fn seal_dynamic_code(
        &mut self,
        caller_vtl: VtlId,
        gpa: u64,
        image_sha256: [u8; 32],
        signature: &[u8],
        verifier: &impl SignatureVerifier,
    ) -> Result<(), HvciError> {
        if caller_vtl != VtlId::Vtl1 {
            return Err(HvciError::UnauthorizedVtl);
        }

        let idx = self
            .find_exact_idx(gpa, true)
            .or_else(|| self.find_exact_idx(gpa, false))
            .ok_or(HvciError::PageNotFound)?;
        let current_state = match self.regions[idx] {
            Some(ref current) => current.state,
            None => return Err(HvciError::PageNotFound),
        };

        if current_state == CodePageState::KernelTextRxImmutable {
            return Err(HvciError::ImmutableKernelText);
        }
        if current_state != CodePageState::DynamicStagingRwNx {
            return Err(HvciError::InvalidStateTransition);
        }

        if self.blocklist.is_blocked(&image_sha256) {
            if let Some(region) = self.regions[idx].as_mut() {
                region.state = CodePageState::Quarantined;
                region.exec_perm = Stage2ExecPerm::NONE;
                region.sealed_sha256 = None;
            }
            return Err(HvciError::DriverBlocklisted);
        }

        let verdict = verifier.verify_image(&image_sha256, signature, &self.trusted_pki_digest);
        let sig_ok = verdict.status == SigStatus::Valid
            && verdict.keyring == KeyringOrigin::SproutSbctl
            && digests_equal(&verdict.signer_digest, &self.trusted_pki_digest)
            && digests_equal(&verdict.image_sha256, &image_sha256);

        if !sig_ok {
            if let Some(region) = self.regions[idx].as_mut() {
                region.state = CodePageState::Quarantined;
                region.exec_perm = Stage2ExecPerm::NONE;
                region.sealed_sha256 = None;
            }
            return Err(HvciError::SignatureInvalid);
        }

        if let Some(region) = self.regions[idx].as_mut() {
            region.state = CodePageState::DynamicSealedRx;
            region.exec_perm = Stage2ExecPerm::SUPERVISOR_ONLY;
            region.split_for_software_exec = self
                .exec_model
                .requires_software_split(Stage2ExecPerm::SUPERVISOR_ONLY);
            region.sealed_sha256 = Some(image_sha256);
        }
        Ok(())
    }

    /// Quarantines a dynamic or data region from `VTL1`. Immutable kernel text cannot be
    /// mutated through this path.
    pub fn quarantine_region(&mut self, caller_vtl: VtlId, gpa: u64) -> Result<(), HvciError> {
        if caller_vtl != VtlId::Vtl1 {
            return Err(HvciError::UnauthorizedVtl);
        }
        let idx = self
            .find_exact_idx(gpa, true)
            .or_else(|| self.find_exact_idx(gpa, false))
            .ok_or(HvciError::PageNotFound)?;
        let current_state = match self.regions[idx] {
            Some(ref current) => current.state,
            None => return Err(HvciError::PageNotFound),
        };
        if current_state == CodePageState::KernelTextRxImmutable {
            return Err(HvciError::ImmutableKernelText);
        }
        if let Some(region) = self.regions[idx].as_mut() {
            region.state = CodePageState::Quarantined;
            region.exec_perm = Stage2ExecPerm::NONE;
            region.sealed_sha256 = None;
        }
        Ok(())
    }

    /// Verifies the global HVCI invariants across every tracked region:
    /// - every region satisfies `W^X` (`!(write && exec)`);
    /// - every `KernelText` region is `KernelTextRxImmutable` and non-writable;
    /// - every `KernelData` and `VramBar` region is `DataNx` or `Quarantined` and non-executable;
    /// - every `VramBar` region retains its original hugepage size unsplit;
    /// - every `Quarantined` region has `NONE` permissions.
    pub fn invariants_hold(&self) -> bool {
        let mut i = 0;
        while i < MAX_REGIONS {
            if let Some(ref region) = self.regions[i] {
                let perm = region.state.perm();
                if !perm.is_wx_safe() {
                    return false;
                }
                match region.kind {
                    RegionKind::KernelText => {
                        if region.state != CodePageState::KernelTextRxImmutable || perm.write {
                            return false;
                        }
                    }
                    RegionKind::KernelData => {
                        if !matches!(
                            region.state,
                            CodePageState::DataNx | CodePageState::Quarantined
                        ) || perm.exec
                        {
                            return false;
                        }
                    }
                    RegionKind::VramBar => {
                        if !matches!(
                            region.state,
                            CodePageState::DataNx | CodePageState::Quarantined
                        ) || perm.exec
                            || region.split_for_dynamic
                            || region.effective_page_size != region.original_page_size
                        {
                            return false;
                        }
                    }
                    RegionKind::DynamicCode => {
                        if region.state == CodePageState::KernelTextRxImmutable {
                            return false;
                        }
                    }
                }
                if region.state == CodePageState::Quarantined
                    && (perm != AccessPerm::NONE || region.exec_perm != Stage2ExecPerm::NONE)
                {
                    return false;
                }
            }
            i += 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubVerifier {
        verdict: SigVerification,
    }

    impl SignatureVerifier for StubVerifier {
        fn verify_image(
            &self,
            _image_sha256: &[u8; 32],
            _signature: &[u8],
            _trusted_pki_digest: &[u8; 32],
        ) -> SigVerification {
            self.verdict
        }
    }

    fn valid_verifier(pki: [u8; 32], hash: [u8; 32]) -> StubVerifier {
        StubVerifier {
            verdict: SigVerification {
                status: SigStatus::Valid,
                keyring: KeyringOrigin::SproutSbctl,
                signer_digest: pki,
                image_sha256: hash,
            },
        }
    }

    #[test]
    fn kernel_text_immutable_rejects_writes_and_mutation() {
        let pki = [0x11; 32];
        let mut engine = HvciPolicyEngine::<8, 4>::new(
            VsmArch::AmdSvm,
            ExecModeCaps::amd_zen5_gmet(),
            pki,
            DriverBlocklist::new(),
        );
        let text_gpa = 0x0020_0000;
        engine
            .register_kernel_text(text_gpa, PageSize::MiB2)
            .unwrap();

        assert_eq!(
            engine.check_access(
                text_gpa + 0x10,
                AccessKind::Read,
                ExecPriv::Supervisor,
                0x1000
            ),
            Ok(CodePageState::KernelTextRxImmutable)
        );
        assert_eq!(
            engine.check_access(
                text_gpa + 0x10,
                AccessKind::Execute,
                ExecPriv::Supervisor,
                0x1000
            ),
            Ok(CodePageState::KernelTextRxImmutable)
        );
        // Any write traps NPF even with an altered guest CR3.
        assert_eq!(
            engine.check_access(
                text_gpa + 0x10,
                AccessKind::Write,
                ExecPriv::Supervisor,
                0xDEAD_0000
            ),
            Err(TrapReason::Npf)
        );
        // User-mode execute on supervisor-only kernel text traps NPF under AMD GMET.
        assert_eq!(
            engine.check_access(text_gpa + 0x10, AccessKind::Execute, ExecPriv::User, 0x1000),
            Err(TrapReason::Npf)
        );
        // Cannot seal, quarantine, or split immutable kernel text.
        let v = valid_verifier(pki, [0x22; 32]);
        assert_eq!(
            engine.seal_dynamic_code(VtlId::Vtl1, text_gpa, [0x22; 32], b"sig", &v),
            Err(HvciError::ImmutableKernelText)
        );
        assert_eq!(
            engine.quarantine_region(VtlId::Vtl1, text_gpa),
            Err(HvciError::ImmutableKernelText)
        );
        assert_eq!(
            engine.split_hugepage_for_dynamic(text_gpa + PAGE_SIZE),
            Err(HvciError::ImmutableKernelText)
        );
        assert!(engine.invariants_hold());
    }

    #[test]
    fn data_nx_rejects_execute_even_with_altered_cr3() {
        let pki = [0x33; 32];
        let mut engine = HvciPolicyEngine::<8, 4>::new(
            VsmArch::AmdSvm,
            ExecModeCaps::amd_zen5_gmet(),
            pki,
            DriverBlocklist::new(),
        );
        let data_gpa = 0x4000_0000;
        engine.register_data_nx(data_gpa, PageSize::GiB1).unwrap();

        for fake_cr3 in [0x0u64, 0x1000, 0xFFFF_F000, 0xDEAD_BEEF_0000] {
            assert_eq!(
                engine.check_access(
                    data_gpa + 0x80,
                    AccessKind::Read,
                    ExecPriv::Supervisor,
                    fake_cr3
                ),
                Ok(CodePageState::DataNx)
            );
            assert_eq!(
                engine.check_access(
                    data_gpa + 0x80,
                    AccessKind::Write,
                    ExecPriv::Supervisor,
                    fake_cr3
                ),
                Ok(CodePageState::DataNx)
            );
            assert_eq!(
                engine.check_access(
                    data_gpa + 0x80,
                    AccessKind::Execute,
                    ExecPriv::Supervisor,
                    fake_cr3
                ),
                Err(TrapReason::Npf)
            );
            assert_eq!(
                engine.check_access(
                    data_gpa + 0x80,
                    AccessKind::Execute,
                    ExecPriv::User,
                    fake_cr3
                ),
                Err(TrapReason::Npf)
            );
        }
        assert!(
            engine
                .region_for_gpa(data_gpa)
                .unwrap()
                .hugepage_preserved()
        );
        assert!(engine.invariants_hold());
    }

    #[test]
    fn signed_dynamic_code_transitions_rw_nx_to_rx_atomically() {
        let pki = [0xAA; 32];
        let img_hash = [0xBB; 32];
        let mut engine = HvciPolicyEngine::<8, 4>::new(
            VsmArch::AmdSvm,
            ExecModeCaps::amd_zen5_gmet(),
            pki,
            DriverBlocklist::new(),
        );
        let dyn_gpa = 0x1000_0000;
        engine.register_dynamic_staging(dyn_gpa).unwrap();

        // While staging: RW+NX.
        assert_eq!(
            engine.check_access(dyn_gpa, AccessKind::Write, ExecPriv::Supervisor, 0x2000),
            Ok(CodePageState::DynamicStagingRwNx)
        );
        assert_eq!(
            engine.check_access(dyn_gpa, AccessKind::Execute, ExecPriv::Supervisor, 0x2000),
            Err(TrapReason::Npf)
        );

        let verifier = valid_verifier(pki, img_hash);
        // VTL0 cannot self-seal dynamic code.
        assert_eq!(
            engine.seal_dynamic_code(VtlId::Vtl0, dyn_gpa, img_hash, b"sig", &verifier),
            Err(HvciError::UnauthorizedVtl)
        );
        assert_eq!(
            engine.region_for_gpa(dyn_gpa).unwrap().state,
            CodePageState::DynamicStagingRwNx
        );

        // VTL1 verifies signature and seals atomically to R+X.
        engine
            .seal_dynamic_code(VtlId::Vtl1, dyn_gpa, img_hash, b"sig", &verifier)
            .unwrap();
        let region = engine.region_for_gpa(dyn_gpa).unwrap();
        assert_eq!(region.state, CodePageState::DynamicSealedRx);
        assert_eq!(region.sealed_sha256, Some(img_hash));
        assert_eq!(
            engine.check_access(dyn_gpa, AccessKind::Write, ExecPriv::Supervisor, 0x2000),
            Err(TrapReason::Npf)
        );
        assert_eq!(
            engine.check_access(dyn_gpa, AccessKind::Execute, ExecPriv::Supervisor, 0x2000),
            Ok(CodePageState::DynamicSealedRx)
        );
        assert_eq!(
            engine.check_access(dyn_gpa, AccessKind::Execute, ExecPriv::User, 0x2000),
            Err(TrapReason::Npf)
        );
        // Re-sealing an already sealed page fails closed.
        assert_eq!(
            engine.seal_dynamic_code(VtlId::Vtl1, dyn_gpa, img_hash, b"sig", &verifier),
            Err(HvciError::InvalidStateTransition)
        );
        assert!(engine.invariants_hold());
    }

    #[test]
    fn unsigned_tampered_wrong_pki_and_blocklisted_are_quarantined() {
        let pki = [0x42; 32];
        let bad_driver = [0xDE; 32];
        let mut blocklist = DriverBlocklist::<4>::new();
        blocklist.insert(bad_driver).unwrap();
        // Idempotent duplicate insert.
        blocklist.insert(bad_driver).unwrap();
        assert_eq!(blocklist.len(), 1);
        assert!(blocklist.is_blocked(&bad_driver));

        let mut engine = HvciPolicyEngine::<8, 4>::new(
            VsmArch::AmdSvm,
            ExecModeCaps::amd_zen5_gmet(),
            pki,
            blocklist,
        );

        let g_unsigned = 0x1000_0000;
        let g_tampered = 0x1000_1000;
        let g_wrong_pki = 0x1000_2000;
        let g_blocklisted = 0x1000_3000;
        let g_hash_mismatch = 0x1000_4000;

        for g in [
            g_unsigned,
            g_tampered,
            g_wrong_pki,
            g_blocklisted,
            g_hash_mismatch,
        ] {
            engine.register_dynamic_staging(g).unwrap();
        }

        let unsigned_v = StubVerifier {
            verdict: SigVerification {
                status: SigStatus::Missing,
                keyring: KeyringOrigin::SproutSbctl,
                signer_digest: pki,
                image_sha256: [0x01; 32],
            },
        };
        assert_eq!(
            engine.seal_dynamic_code(VtlId::Vtl1, g_unsigned, [0x01; 32], b"", &unsigned_v),
            Err(HvciError::SignatureInvalid)
        );

        let tampered_v = StubVerifier {
            verdict: SigVerification {
                status: SigStatus::Invalid,
                keyring: KeyringOrigin::SproutSbctl,
                signer_digest: pki,
                image_sha256: [0x02; 32],
            },
        };
        assert_eq!(
            engine.seal_dynamic_code(VtlId::Vtl1, g_tampered, [0x02; 32], b"bad", &tampered_v),
            Err(HvciError::SignatureInvalid)
        );

        let wrong_pki_v = valid_verifier([0x99; 32], [0x03; 32]);
        assert_eq!(
            engine.seal_dynamic_code(VtlId::Vtl1, g_wrong_pki, [0x03; 32], b"sig", &wrong_pki_v),
            Err(HvciError::SignatureInvalid)
        );

        let mismatch_v = valid_verifier(pki, [0x05; 32]);
        assert_eq!(
            engine.seal_dynamic_code(
                VtlId::Vtl1,
                g_hash_mismatch,
                [0x04; 32],
                b"sig",
                &mismatch_v
            ),
            Err(HvciError::SignatureInvalid)
        );

        // Even with a VALID signature from Sprout/sbctl, a blocklisted driver is refused.
        let valid_bad_v = valid_verifier(pki, bad_driver);
        assert_eq!(
            engine.seal_dynamic_code(
                VtlId::Vtl1,
                g_blocklisted,
                bad_driver,
                b"valid-sig",
                &valid_bad_v
            ),
            Err(HvciError::DriverBlocklisted)
        );

        // Every rejected page is quarantined with zero R/W/X permissions and cannot recover.
        for g in [
            g_unsigned,
            g_tampered,
            g_wrong_pki,
            g_blocklisted,
            g_hash_mismatch,
        ] {
            let reg = engine.region_for_gpa(g).unwrap();
            assert_eq!(reg.state, CodePageState::Quarantined);
            assert_eq!(reg.sealed_sha256, None);
            assert_eq!(
                engine.check_access(g, AccessKind::Read, ExecPriv::Supervisor, 0),
                Err(TrapReason::Npf)
            );
            assert_eq!(
                engine.check_access(g, AccessKind::Write, ExecPriv::Supervisor, 0),
                Err(TrapReason::Npf)
            );
            assert_eq!(
                engine.check_access(g, AccessKind::Execute, ExecPriv::Supervisor, 0),
                Err(TrapReason::Npf)
            );
            let good_v = valid_verifier(pki, [0x77; 32]);
            assert_eq!(
                engine.seal_dynamic_code(VtlId::Vtl1, g, [0x77; 32], b"sig", &good_v),
                Err(HvciError::InvalidStateTransition)
            );
        }
        assert!(engine.invariants_hold());
    }

    #[test]
    fn exec_mode_models_enforce_independent_supervisor_and_user_exec() {
        let cases = [
            (
                VsmArch::AmdSvm,
                ExecModeCaps::amd_zen5_gmet(),
                Stage2ExecModel::AmdGmet,
                true,
            ),
            (
                VsmArch::AmdSvm,
                ExecModeCaps::software_fallback(),
                Stage2ExecModel::SoftwareSplit,
                false,
            ),
            (
                VsmArch::IntelEpt,
                ExecModeCaps::intel_mbec(),
                Stage2ExecModel::IntelMbec,
                true,
            ),
            (
                VsmArch::Arm64El2,
                ExecModeCaps::arm64_stage2_xn(),
                Stage2ExecModel::Arm64Stage2Xn,
                true,
            ),
            (
                VsmArch::IntelEpt,
                ExecModeCaps::amd_zen5_gmet(),
                Stage2ExecModel::SoftwareSplit,
                false,
            ),
        ];

        for (arch, caps, expected_model, hw_mode) in cases {
            let mut engine =
                HvciPolicyEngine::<8, 4>::new(arch, caps, [0x55; 32], DriverBlocklist::new());
            assert_eq!(engine.exec_model(), expected_model);
            assert_eq!(engine.exec_model().has_hardware_mode_exec(), hw_mode);

            let sup_gpa = 0x0040_0000;
            let usr_gpa = 0x0060_0000;
            engine
                .register_text_region(sup_gpa, PageSize::MiB2, Stage2ExecPerm::SUPERVISOR_ONLY)
                .unwrap();
            engine
                .register_text_region(usr_gpa, PageSize::MiB2, Stage2ExecPerm::USER_ONLY)
                .unwrap();

            assert_eq!(
                engine.check_access(sup_gpa, AccessKind::Execute, ExecPriv::Supervisor, 0),
                Ok(CodePageState::KernelTextRxImmutable)
            );
            assert_eq!(
                engine.check_access(sup_gpa, AccessKind::Execute, ExecPriv::User, 0),
                Err(TrapReason::Npf)
            );
            assert_eq!(
                engine.check_access(usr_gpa, AccessKind::Execute, ExecPriv::User, 0),
                Ok(CodePageState::KernelTextRxImmutable)
            );
            assert_eq!(
                engine.check_access(usr_gpa, AccessKind::Execute, ExecPriv::Supervisor, 0),
                Err(TrapReason::Npf)
            );

            // Hardware mode-based exec preserves 2 MiB hugepages; software fallback marks split.
            assert_eq!(
                engine.region_for_gpa(sup_gpa).unwrap().hugepage_preserved(),
                hw_mode
            );
            assert_eq!(
                engine
                    .region_for_gpa(sup_gpa)
                    .unwrap()
                    .split_for_software_exec,
                !hw_mode
            );
            assert!(engine.invariants_hold());
        }
    }

    #[test]
    fn hugepage_preservation_and_vram_bar_split_guard() {
        let pki = [0x66; 32];
        let mut engine = HvciPolicyEngine::<8, 4>::new(
            VsmArch::AmdSvm,
            ExecModeCaps::amd_zen5_gmet(),
            pki,
            DriverBlocklist::new(),
        );
        let data_2m = 0x0080_0000;
        let vram_1g = 0x4000_0000;

        engine.register_data_nx(data_2m, PageSize::MiB2).unwrap();
        engine
            .register_vram_bar_nx(vram_1g, PageSize::GiB1)
            .unwrap();

        assert!(engine.region_for_gpa(data_2m).unwrap().hugepage_preserved());
        assert!(engine.region_for_gpa(vram_1g).unwrap().hugepage_preserved());

        // Splitting GPU VRAM BAR is forbidden.
        assert_eq!(
            engine.split_hugepage_for_dynamic(vram_1g + PAGE_SIZE),
            Err(HvciError::VramSplitForbidden)
        );
        assert!(engine.region_for_gpa(vram_1g).unwrap().hugepage_preserved());

        // Unaligned split fails closed.
        assert_eq!(
            engine.split_hugepage_for_dynamic(data_2m + 1),
            Err(HvciError::UnalignedRange)
        );

        // Explicit dynamic code carve splits only the target KernelData hugepage.
        let dyn_page = data_2m + 2 * PAGE_SIZE;
        engine.split_hugepage_for_dynamic(dyn_page).unwrap();

        // Carved sub-page is DynamicStagingRwNx while neighboring bytes remain DataNx.
        assert_eq!(
            engine.region_for_gpa(dyn_page).unwrap().state,
            CodePageState::DynamicStagingRwNx
        );
        assert_eq!(
            engine.region_for_gpa(data_2m).unwrap().state,
            CodePageState::DataNx
        );
        assert!(engine.region_for_gpa(data_2m).unwrap().split_for_dynamic);
        assert!(!engine.region_for_gpa(data_2m).unwrap().hugepage_preserved());
        assert_eq!(
            engine.region_for_gpa(data_2m).unwrap().effective_page_size,
            PageSize::KiB4
        );
        // VRAM BAR remains 1 GiB unsplit.
        assert!(engine.region_for_gpa(vram_1g).unwrap().hugepage_preserved());
        assert!(engine.invariants_hold());
    }

    #[test]
    fn quarantine_data_and_vram_preserves_invariants_and_blocks_all_access() {
        let mut engine = HvciPolicyEngine::<8, 4>::new(
            VsmArch::AmdSvm,
            ExecModeCaps::amd_zen5_gmet(),
            [0x88; 32],
            DriverBlocklist::new(),
        );
        let data_gpa = 0x0080_0000;
        let vram_gpa = 0x4000_0000;
        engine.register_data_nx(data_gpa, PageSize::MiB2).unwrap();
        engine
            .register_vram_bar_nx(vram_gpa, PageSize::GiB1)
            .unwrap();

        // VTL0 may never quarantine regions.
        assert_eq!(
            engine.quarantine_region(VtlId::Vtl0, data_gpa),
            Err(HvciError::UnauthorizedVtl)
        );
        assert_eq!(
            engine.quarantine_region(VtlId::Vtl0, vram_gpa),
            Err(HvciError::UnauthorizedVtl)
        );
        assert_eq!(
            engine.region_for_gpa(data_gpa).unwrap().state,
            CodePageState::DataNx
        );
        assert_eq!(
            engine.region_for_gpa(vram_gpa).unwrap().state,
            CodePageState::DataNx
        );

        // VTL1 quarantining DataNx and VramBar denies R/W/X while keeping invariants intact.
        engine.quarantine_region(VtlId::Vtl1, data_gpa).unwrap();
        engine.quarantine_region(VtlId::Vtl1, vram_gpa).unwrap();
        for gpa in [data_gpa, vram_gpa] {
            let region = engine.region_for_gpa(gpa).unwrap();
            assert_eq!(region.state, CodePageState::Quarantined);
            assert_eq!(region.perm(), AccessPerm::NONE);
            assert_eq!(region.exec_perm, Stage2ExecPerm::NONE);
            for access in [AccessKind::Read, AccessKind::Write, AccessKind::Execute] {
                for priv_mode in [ExecPriv::Supervisor, ExecPriv::User] {
                    assert_eq!(
                        engine.check_access(gpa, access, priv_mode, 0xDEAD_0000),
                        Err(TrapReason::Npf)
                    );
                }
            }
        }
        assert!(
            engine
                .region_for_gpa(vram_gpa)
                .unwrap()
                .hugepage_preserved()
        );
        assert!(engine.invariants_hold());
    }

    #[test]
    fn gmet_wx_violation_matrix_across_split_hugepage_and_software_fallback() {
        let pki = [0x99; 32];
        let img = [0x3C; 32];
        let valid_v = valid_verifier(pki, img);
        let wrong_keyring_v = StubVerifier {
            verdict: SigVerification {
                status: SigStatus::Valid,
                keyring: KeyringOrigin::Unknown,
                signer_digest: pki,
                image_sha256: img,
            },
        };

        for (caps, expected_model, expect_sw_split) in [
            (
                ExecModeCaps::amd_zen5_gmet(),
                Stage2ExecModel::AmdGmet,
                false,
            ),
            (
                ExecModeCaps::software_fallback(),
                Stage2ExecModel::SoftwareSplit,
                true,
            ),
        ] {
            let mut engine =
                HvciPolicyEngine::<8, 4>::new(VsmArch::AmdSvm, caps, pki, DriverBlocklist::new());
            assert_eq!(engine.exec_model(), expected_model);
            let data_2m = 0x0080_0000;
            let dyn_ok = data_2m + PAGE_SIZE;
            let dyn_bad_ring = data_2m + 2 * PAGE_SIZE;

            engine.register_data_nx(data_2m, PageSize::MiB2).unwrap();
            engine.split_hugepage_for_dynamic(dyn_ok).unwrap();
            engine.split_hugepage_for_dynamic(dyn_bad_ring).unwrap();

            // Re-carving an already-carved dynamic page fails closed.
            assert_eq!(
                engine.split_hugepage_for_dynamic(dyn_ok),
                Err(HvciError::RangeConflict)
            );

            // Wrong keyring is quarantined even with SigStatus::Valid.
            assert_eq!(
                engine.seal_dynamic_code(VtlId::Vtl1, dyn_bad_ring, img, b"sig", &wrong_keyring_v),
                Err(HvciError::SignatureInvalid)
            );
            assert_eq!(
                engine.region_for_gpa(dyn_bad_ring).unwrap().state,
                CodePageState::Quarantined
            );

            // Staging denies Execute regardless of CR3 or privilege mode.
            for priv_mode in [ExecPriv::Supervisor, ExecPriv::User] {
                assert_eq!(
                    engine.check_access(dyn_ok, AccessKind::Execute, priv_mode, 0xCAFE_0000),
                    Err(TrapReason::Npf)
                );
            }

            // VTL1 sealing transitions atomically to DynamicSealedRx (no W, no User X).
            engine
                .seal_dynamic_code(VtlId::Vtl1, dyn_ok, img, b"sig", &valid_v)
                .unwrap();
            let sealed = engine.region_for_gpa(dyn_ok).unwrap();
            assert_eq!(sealed.state, CodePageState::DynamicSealedRx);
            assert_eq!(sealed.split_for_software_exec, expect_sw_split);
            assert!(sealed.perm().is_wx_safe());
            assert_eq!(
                engine.check_access(dyn_ok, AccessKind::Write, ExecPriv::Supervisor, 0xCAFE_0000),
                Err(TrapReason::Npf)
            );
            assert_eq!(
                engine.check_access(dyn_ok, AccessKind::Execute, ExecPriv::User, 0xCAFE_0000),
                Err(TrapReason::Npf)
            );
            assert_eq!(
                engine.check_access(
                    dyn_ok,
                    AccessKind::Execute,
                    ExecPriv::Supervisor,
                    0xCAFE_0000
                ),
                Ok(CodePageState::DynamicSealedRx)
            );
            // Neighboring carved-parent bytes remain DataNx.
            assert_eq!(
                engine.check_access(data_2m, AccessKind::Execute, ExecPriv::Supervisor, 0),
                Err(TrapReason::Npf)
            );
            // VTL0 cannot quarantine sealed code; VTL1 can.
            assert_eq!(
                engine.quarantine_region(VtlId::Vtl0, dyn_ok),
                Err(HvciError::UnauthorizedVtl)
            );
            engine.quarantine_region(VtlId::Vtl1, dyn_ok).unwrap();
            assert_eq!(
                engine.check_access(dyn_ok, AccessKind::Execute, ExecPriv::Supervisor, 0),
                Err(TrapReason::Npf)
            );
            assert!(engine.invariants_hold());
        }
    }
}
