//! LSA-style protected authentication/key daemon policy guard (`M8.6c`).
//!
//! Pure-safe `#![no_std]` policy model enforcing hardening controls for sensitive `VTL0`
//! authentication daemons (e.g. credential brokers, SSH/FIDO2 agents, TPM2 helpers):
//! - Signed-only executable, shared library, and dynamic `dlopen` loading bound to a
//!   trusted `Sprout` / local `sbctl` PKI digest, plus unconditional denial of
//!   `LD_PRELOAD`-class injection loads.
//! - Hard denial of cross-process memory introspection and injection (`ptrace`,
//!   `process_vm_readv`, `process_vm_writev`, `/proc/<pid>/mem`) targeting a protected PID.
//! - Monotonic `mseal(2)` immutability tracking ([`MsealRegion`]): once a virtual range is
//!   sealed, unmap/remap/protection-relaxation/exec-enable/write-protect-clear attempts
//!   are permanently denied until daemon termination.
//!
//! # Enforcement note
//!
//! This module provides the pure-safe policy decision state machine. Live kernel syscall
//! hooks (`ptrace`, `process_vm_readv`/`writev`, `/proc/<pid>/mem`, `execve`/`mmap`/`mseal`)
//! are wired in the kernel follow-up.

#![forbid(unsafe_code)]

use core::fmt;

use crate::hvci::{KeyringOrigin, SigStatus, SignatureVerifier, digests_equal};
use crate::npt::{is_page_aligned, ranges_overlap};

/// Default maximum number of concurrently protected auth/key daemons.
pub const DEFAULT_MAX_PROTECTED_DAEMONS: usize = 8;

/// Default maximum number of `mseal(2)`-locked regions tracked per daemon.
pub const DEFAULT_MAX_MSEAL_REGIONS: usize = 16;

/// Classification of a binary or shared object load into a daemon address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadKind {
    /// Main daemon executable image (`execve`).
    Executable,
    /// Dynamic linker-loaded shared library (`DT_NEEDED`).
    SharedLibrary,
    /// Runtime dynamic library load (`dlopen`).
    DynamicDlopen,
    /// Environment-injected preload library (`LD_PRELOAD`-class).
    LdPreload,
}

/// Memory introspection or injection primitive targeting a daemon PID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntrospectionOp {
    /// `ptrace(2)` attach/peek/poke/regs.
    Ptrace,
    /// `process_vm_readv(2)`.
    ProcessVmReadv,
    /// `process_vm_writev(2)`.
    ProcessVmWritev,
    /// Opening `/proc/<pid>/mem`.
    ProcMemOpen,
    /// Reading `/proc/<pid>/mem`.
    ProcMemRead,
    /// Writing `/proc/<pid>/mem`.
    ProcMemWrite,
}

/// Virtual-memory mutation operation checked against `mseal(2)` regions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemMutationOp {
    /// `munmap(2)`.
    Unmap,
    /// `mremap(2)`.
    Remap,
    /// `mprotect(2)` relaxing permissions (e.g. adding write or exec).
    ProtectRelax,
    /// Clearing write-protect / RO sealing on an immutable mapping.
    WriteProtectClear,
    /// Enabling execute permission on a non-executable mapping.
    ExecEnable,
    /// Destructive `madvise(MADV_DONTNEED)` discarding sealed pages.
    MadviseDontNeed,
}

/// Requested page protection bits checked for `W^X` and `mseal` policy compliance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtFlags {
    /// Readable (`PROT_READ`).
    pub read: bool,
    /// Writable (`PROT_WRITE`).
    pub write: bool,
    /// Executable (`PROT_EXEC`).
    pub exec: bool,
}

impl ProtFlags {
    /// Returns `true` when the protection combination does not grant both write and execute.
    #[inline]
    pub const fn is_wx_safe(self) -> bool {
        !(self.write && self.exec)
    }
}

/// Monotonic `mseal(2)` region descriptor.
///
/// Once `sealed` is set to `true`, it never transitions back to `false` for the lifetime
/// of the owning process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsealRegion {
    /// Page-aligned virtual start address.
    pub start: u64,
    /// Non-zero page-aligned region length in bytes.
    pub len: u64,
    /// Monotonic immutability latch.
    pub sealed: bool,
}

impl MsealRegion {
    /// Constructs a validated, unsealed region descriptor.
    pub fn new(start: u64, len: u64) -> Result<Self, LsaGuardError> {
        if len == 0 || !is_page_aligned(start) || !is_page_aligned(len) {
            return Err(LsaGuardError::UnalignedOrEmptyRange);
        }
        start
            .checked_add(len)
            .ok_or(LsaGuardError::AddressOverflow)?;
        Ok(Self {
            start,
            len,
            sealed: false,
        })
    }

    /// Monotonically latches this region as permanently sealed (idempotent).
    #[inline]
    pub fn seal(&mut self) {
        self.sealed = true;
    }

    /// Returns `true` if `[addr, addr + len)` shares any byte with this region.
    pub fn overlaps(&self, addr: u64, len: u64) -> Result<bool, LsaGuardError> {
        ranges_overlap(self.start, self.len, addr, len).map_err(|_| LsaGuardError::AddressOverflow)
    }

    /// Denies any mutating operation overlapping a sealed region.
    pub fn check_mutation(
        &self,
        addr: u64,
        len: u64,
        _op: MemMutationOp,
    ) -> Result<(), LsaGuardError> {
        if self.sealed && self.overlaps(addr, len)? {
            return Err(LsaGuardError::MemorySealed);
        }
        Ok(())
    }
}

/// Explicit errors returned by [`LsaDaemonGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LsaGuardError {
    /// PID 0 is invalid for daemon protection registration.
    InvalidPid,
    /// No protected daemon record exists for the requested PID.
    DaemonNotFound,
    /// PID is already registered under protection.
    AlreadyProtected,
    /// Fixed-capacity daemon or `mseal` region table is full.
    CapacityExceeded,
    /// Executable or shared library signature is missing, invalid, or tampered.
    UnsignedOrTamperedBinary,
    /// Signer keyring or root digest is not trusted for this daemon.
    UntrustedSigner,
    /// `LD_PRELOAD`-class injection into a protected daemon is unconditionally denied.
    LdPreloadDenied,
    /// Dynamic `dlopen` image failed signature verification.
    UnsignedDlopenDenied,
    /// Cross-process memory introspection or injection targeting a protected PID was denied.
    IntrospectionDenied,
    /// Target memory range overlaps a monotonically sealed `mseal(2)` region.
    MemorySealed,
    /// Requested `mprotect` transition violates `W^X`.
    WxTransitionDenied,
    /// Address or length is zero or not page-aligned.
    UnalignedOrEmptyRange,
    /// Checked range calculation overflowed `u64`.
    AddressOverflow,
    /// New `mseal` region conflicts with a distinct overlapping sealed region.
    RegionConflict,
}

impl fmt::Display for LsaGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPid => f.write_str("invalid daemon PID"),
            Self::DaemonNotFound => f.write_str("protected daemon PID not found"),
            Self::AlreadyProtected => f.write_str("daemon PID is already protected"),
            Self::CapacityExceeded => f.write_str("LSA daemon guard capacity exceeded"),
            Self::UnsignedOrTamperedBinary => {
                f.write_str("unsigned or tampered binary rejected for protected daemon")
            }
            Self::UntrustedSigner => f.write_str("untrusted signer rejected for protected daemon"),
            Self::LdPreloadDenied => {
                f.write_str("LD_PRELOAD injection denied for protected daemon")
            }
            Self::UnsignedDlopenDenied => {
                f.write_str("unsigned dlopen rejected for protected daemon")
            }
            Self::IntrospectionDenied => {
                f.write_str("cross-process introspection denied for protected daemon")
            }
            Self::MemorySealed => f.write_str("mutation denied on mseal-locked region"),
            Self::WxTransitionDenied => f.write_str("W+X memory protection transition denied"),
            Self::UnalignedOrEmptyRange => f.write_str("unaligned or empty memory range"),
            Self::AddressOverflow => f.write_str("memory range overflowed u64"),
            Self::RegionConflict => f.write_str("mseal region conflicts with existing region"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DaemonEntry<const MAX_REGIONS: usize> {
    active: bool,
    pid: u32,
    trusted_pki_digest: [u8; 32],
    regions: [Option<MsealRegion>; MAX_REGIONS],
}

impl<const MAX_REGIONS: usize> DaemonEntry<MAX_REGIONS> {
    const fn empty() -> Self {
        Self {
            active: false,
            pid: 0,
            trusted_pki_digest: [0u8; 32],
            regions: [None; MAX_REGIONS],
        }
    }
}

/// Pure-safe policy guard enforcing LSA-style protection for `VTL0` auth/key daemons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LsaDaemonGuard<
    const MAX_DAEMONS: usize = DEFAULT_MAX_PROTECTED_DAEMONS,
    const MAX_REGIONS: usize = DEFAULT_MAX_MSEAL_REGIONS,
> {
    daemons: [DaemonEntry<MAX_REGIONS>; MAX_DAEMONS],
}

impl<const MAX_DAEMONS: usize, const MAX_REGIONS: usize> Default
    for LsaDaemonGuard<MAX_DAEMONS, MAX_REGIONS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DAEMONS: usize, const MAX_REGIONS: usize> LsaDaemonGuard<MAX_DAEMONS, MAX_REGIONS> {
    /// Creates an empty daemon protection policy table.
    pub const fn new() -> Self {
        Self {
            daemons: [DaemonEntry::empty(); MAX_DAEMONS],
        }
    }

    /// Registers `pid` as an LSA-protected auth/key daemon bound to `trusted_pki_digest`.
    pub fn protect_daemon(
        &mut self,
        pid: u32,
        trusted_pki_digest: [u8; 32],
    ) -> Result<(), LsaGuardError> {
        if pid == 0 {
            return Err(LsaGuardError::InvalidPid);
        }
        if self.find_index(pid).is_some() {
            return Err(LsaGuardError::AlreadyProtected);
        }
        let mut i = 0;
        while i < MAX_DAEMONS {
            if !self.daemons[i].active {
                self.daemons[i] = DaemonEntry {
                    active: true,
                    pid,
                    trusted_pki_digest,
                    regions: [None; MAX_REGIONS],
                };
                return Ok(());
            }
            i += 1;
        }
        Err(LsaGuardError::CapacityExceeded)
    }

    /// Removes a protected daemon record upon process exit.
    pub fn unregister_daemon(&mut self, pid: u32) -> Result<(), LsaGuardError> {
        let idx = self.find_index(pid).ok_or(LsaGuardError::DaemonNotFound)?;
        self.daemons[idx] = DaemonEntry::empty();
        Ok(())
    }

    /// Returns `true` if `pid` is currently protected.
    pub fn is_protected(&self, pid: u32) -> bool {
        self.find_index(pid).is_some()
    }

    /// Returns the number of currently protected daemons.
    pub fn protected_count(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < MAX_DAEMONS {
            if self.daemons[i].active {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Verifies an executable, shared library, `dlopen`, or `LD_PRELOAD` load targeting `pid`.
    ///
    /// Unprotected PIDs are unaffected. Protected PIDs unconditionally deny `LD_PRELOAD`
    /// injection and require a valid `SproutSbctl`-anchored signature matching both
    /// `image_sha256` and the daemon's `trusted_pki_digest`.
    pub fn check_load<V: SignatureVerifier>(
        &self,
        pid: u32,
        kind: LoadKind,
        image_sha256: &[u8; 32],
        signature: &[u8],
        verifier: &V,
    ) -> Result<(), LsaGuardError> {
        let Some(idx) = self.find_index(pid) else {
            return Ok(());
        };
        if kind == LoadKind::LdPreload {
            return Err(LsaGuardError::LdPreloadDenied);
        }
        if signature.is_empty() {
            return Err(match kind {
                LoadKind::DynamicDlopen => LsaGuardError::UnsignedDlopenDenied,
                LoadKind::Executable | LoadKind::SharedLibrary => {
                    LsaGuardError::UnsignedOrTamperedBinary
                }
                LoadKind::LdPreload => LsaGuardError::LdPreloadDenied,
            });
        }

        let trusted = &self.daemons[idx].trusted_pki_digest;
        let verdict = verifier.verify_image(image_sha256, signature, trusted);
        if verdict.status != SigStatus::Valid || !digests_equal(&verdict.image_sha256, image_sha256)
        {
            return Err(match kind {
                LoadKind::DynamicDlopen => LsaGuardError::UnsignedDlopenDenied,
                LoadKind::Executable | LoadKind::SharedLibrary => {
                    LsaGuardError::UnsignedOrTamperedBinary
                }
                LoadKind::LdPreload => LsaGuardError::LdPreloadDenied,
            });
        }
        if verdict.keyring != KeyringOrigin::SproutSbctl
            || !digests_equal(&verdict.signer_digest, trusted)
        {
            return Err(LsaGuardError::UntrustedSigner);
        }
        Ok(())
    }

    /// Denies cross-process memory introspection/injection targeting a protected PID.
    pub fn check_introspection(
        &self,
        caller_pid: u32,
        target_pid: u32,
        _op: IntrospectionOp,
    ) -> Result<(), LsaGuardError> {
        if self.is_protected(target_pid) && caller_pid != target_pid {
            return Err(LsaGuardError::IntrospectionDenied);
        }
        Ok(())
    }

    /// Monotonically seals `[start, start + len)` for a protected daemon (`mseal(2)`).
    ///
    /// Exact re-sealing is idempotent. Distinct overlapping sealed regions fail closed with
    /// [`LsaGuardError::RegionConflict`].
    pub fn seal_region(&mut self, pid: u32, start: u64, len: u64) -> Result<(), LsaGuardError> {
        let idx = self.find_index(pid).ok_or(LsaGuardError::DaemonNotFound)?;
        let mut candidate = MsealRegion::new(start, len)?;
        candidate.seal();

        let regions = &mut self.daemons[idx].regions;
        let mut free_slot: Option<usize> = None;
        let mut i = 0;
        while i < MAX_REGIONS {
            match &mut regions[i] {
                Some(existing) => {
                    if existing.start == start && existing.len == len {
                        existing.seal();
                        return Ok(());
                    }
                    if existing.overlaps(start, len)? {
                        return Err(LsaGuardError::RegionConflict);
                    }
                }
                None => {
                    if free_slot.is_none() {
                        free_slot = Some(i);
                    }
                }
            }
            i += 1;
        }
        let slot = free_slot.ok_or(LsaGuardError::CapacityExceeded)?;
        regions[slot] = Some(candidate);
        Ok(())
    }

    /// Checks whether a memory mutation overlapping `[start, start + len)` is allowed.
    pub fn check_mem_mutation(
        &self,
        pid: u32,
        start: u64,
        len: u64,
        op: MemMutationOp,
    ) -> Result<(), LsaGuardError> {
        let Some(idx) = self.find_index(pid) else {
            return Ok(());
        };
        if len == 0 {
            return Err(LsaGuardError::UnalignedOrEmptyRange);
        }
        start
            .checked_add(len)
            .ok_or(LsaGuardError::AddressOverflow)?;

        let regions = &self.daemons[idx].regions;
        let mut i = 0;
        while i < MAX_REGIONS {
            if let Some(region) = regions[i] {
                region.check_mutation(start, len, op)?;
            }
            i += 1;
        }
        Ok(())
    }

    /// Checks an `mprotect(2)` transition for a protected daemon, enforcing both monotonic
    /// `mseal(2)` immutability and `W^X`.
    pub fn check_mprotect(
        &self,
        pid: u32,
        start: u64,
        len: u64,
        new_prot: ProtFlags,
    ) -> Result<(), LsaGuardError> {
        if !self.is_protected(pid) {
            return Ok(());
        }
        self.check_mem_mutation(pid, start, len, MemMutationOp::ProtectRelax)?;
        if !new_prot.is_wx_safe() {
            return Err(LsaGuardError::WxTransitionDenied);
        }
        Ok(())
    }

    /// Returns `true` if `pid` is protected and `[start, start + len)` overlaps a sealed region.
    pub fn is_range_sealed(&self, pid: u32, start: u64, len: u64) -> bool {
        let Some(idx) = self.find_index(pid) else {
            return false;
        };
        let regions = &self.daemons[idx].regions;
        let mut i = 0;
        while i < MAX_REGIONS {
            if let Some(region) = regions[i]
                && region.sealed
                && matches!(region.overlaps(start, len), Ok(true))
            {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Returns the number of monotonically sealed regions registered for `pid`.
    pub fn sealed_region_count(&self, pid: u32) -> usize {
        let Some(idx) = self.find_index(pid) else {
            return 0;
        };
        let mut count = 0;
        let mut i = 0;
        while i < MAX_REGIONS {
            if matches!(self.daemons[idx].regions[i], Some(r) if r.sealed) {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Verifies internal table invariants across every active protected daemon.
    pub fn invariants_hold(&self) -> bool {
        let mut i = 0;
        while i < MAX_DAEMONS {
            let d = &self.daemons[i];
            if d.active {
                if d.pid == 0 {
                    return false;
                }
                let mut j = 0;
                while j < MAX_REGIONS {
                    if let Some(r) = d.regions[j]
                        && (!r.sealed
                            || r.len == 0
                            || !is_page_aligned(r.start)
                            || !is_page_aligned(r.len)
                            || r.start.checked_add(r.len).is_none())
                    {
                        return false;
                    }
                    j += 1;
                }
            }
            i += 1;
        }
        true
    }

    fn find_index(&self, pid: u32) -> Option<usize> {
        let mut i = 0;
        while i < MAX_DAEMONS {
            if self.daemons[i].active && self.daemons[i].pid == pid {
                return Some(i);
            }
            i += 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hvci::SigVerification;
    use crate::npt::PAGE_SIZE;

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
    fn signed_only_load_and_ld_preload_denial() {
        let pki = [0xAA; 32];
        let hash = [0xBB; 32];
        let mut guard = LsaDaemonGuard::<4, 4>::new();
        assert_eq!(guard.protect_daemon(0, pki), Err(LsaGuardError::InvalidPid));
        guard.protect_daemon(42, pki).unwrap();
        assert_eq!(
            guard.protect_daemon(42, pki),
            Err(LsaGuardError::AlreadyProtected)
        );
        assert!(guard.is_protected(42));

        let good = valid_verifier(pki, hash);
        // Valid signed Executable, SharedLibrary, DynamicDlopen pass.
        for kind in [
            LoadKind::Executable,
            LoadKind::SharedLibrary,
            LoadKind::DynamicDlopen,
        ] {
            assert_eq!(guard.check_load(42, kind, &hash, b"sig", &good), Ok(()));
        }
        // LD_PRELOAD is unconditionally denied even with a valid signature.
        assert_eq!(
            guard.check_load(42, LoadKind::LdPreload, &hash, b"sig", &good),
            Err(LsaGuardError::LdPreloadDenied)
        );
        // Empty signature rejected.
        assert_eq!(
            guard.check_load(42, LoadKind::Executable, &hash, &[], &good),
            Err(LsaGuardError::UnsignedOrTamperedBinary)
        );
        assert_eq!(
            guard.check_load(42, LoadKind::DynamicDlopen, &hash, &[], &good),
            Err(LsaGuardError::UnsignedDlopenDenied)
        );

        // Tampered image hash rejected.
        let tampered = valid_verifier(pki, [0xCC; 32]);
        assert_eq!(
            guard.check_load(42, LoadKind::SharedLibrary, &hash, b"sig", &tampered),
            Err(LsaGuardError::UnsignedOrTamperedBinary)
        );

        // Invalid signature status rejected.
        let bad_sig = StubVerifier {
            verdict: SigVerification {
                status: SigStatus::Invalid,
                keyring: KeyringOrigin::SproutSbctl,
                signer_digest: pki,
                image_sha256: hash,
            },
        };
        assert_eq!(
            guard.check_load(42, LoadKind::DynamicDlopen, &hash, b"sig", &bad_sig),
            Err(LsaGuardError::UnsignedDlopenDenied)
        );

        // Untrusted signer / keyring rejected.
        let bad_keyring = StubVerifier {
            verdict: SigVerification {
                status: SigStatus::Valid,
                keyring: KeyringOrigin::Unknown,
                signer_digest: pki,
                image_sha256: hash,
            },
        };
        assert_eq!(
            guard.check_load(42, LoadKind::Executable, &hash, b"sig", &bad_keyring),
            Err(LsaGuardError::UntrustedSigner)
        );
        let wrong_pki = valid_verifier([0xDD; 32], hash);
        assert_eq!(
            guard.check_load(42, LoadKind::SharedLibrary, &hash, b"sig", &wrong_pki),
            Err(LsaGuardError::UntrustedSigner)
        );

        // Unprotected PID is unaffected.
        assert_eq!(
            guard.check_load(99, LoadKind::LdPreload, &hash, &[], &bad_sig),
            Ok(())
        );
    }

    #[test]
    fn cross_process_introspection_hard_denied() {
        let mut guard = LsaDaemonGuard::<4, 4>::new();
        guard.protect_daemon(100, [0x11; 32]).unwrap();

        for op in [
            IntrospectionOp::Ptrace,
            IntrospectionOp::ProcessVmReadv,
            IntrospectionOp::ProcessVmWritev,
            IntrospectionOp::ProcMemOpen,
            IntrospectionOp::ProcMemRead,
            IntrospectionOp::ProcMemWrite,
        ] {
            assert_eq!(
                guard.check_introspection(200, 100, op),
                Err(LsaGuardError::IntrospectionDenied)
            );
            assert_eq!(guard.check_introspection(100, 100, op), Ok(()));
            assert_eq!(guard.check_introspection(200, 300, op), Ok(()));
        }
    }

    #[test]
    fn mseal_latch_permanently_blocks_mutations_and_wx() {
        let mut guard = LsaDaemonGuard::<4, 4>::new();
        guard.protect_daemon(7, [0x22; 32]).unwrap();

        let base = 0x0040_0000;
        let len = PAGE_SIZE * 2;
        assert_eq!(
            guard.seal_region(7, base + 1, len),
            Err(LsaGuardError::UnalignedOrEmptyRange)
        );
        assert_eq!(
            guard.seal_region(7, base, 0),
            Err(LsaGuardError::UnalignedOrEmptyRange)
        );

        guard.seal_region(7, base, len).unwrap();
        // Re-sealing identical range is idempotent; conflicting overlap fails closed.
        guard.seal_region(7, base, len).unwrap();
        assert_eq!(
            guard.seal_region(7, base + PAGE_SIZE, PAGE_SIZE),
            Err(LsaGuardError::RegionConflict)
        );
        assert_eq!(guard.sealed_region_count(7), 1);
        assert!(guard.is_range_sealed(7, base + PAGE_SIZE, PAGE_SIZE));

        for op in [
            MemMutationOp::Unmap,
            MemMutationOp::Remap,
            MemMutationOp::ProtectRelax,
            MemMutationOp::WriteProtectClear,
            MemMutationOp::ExecEnable,
            MemMutationOp::MadviseDontNeed,
        ] {
            assert_eq!(
                guard.check_mem_mutation(7, base, PAGE_SIZE, op),
                Err(LsaGuardError::MemorySealed)
            );
        }

        // Unsealed region permits non-WX mprotect, denies W+X.
        let unsealed = 0x0080_0000;
        assert_eq!(
            guard.check_mprotect(
                7,
                unsealed,
                PAGE_SIZE,
                ProtFlags {
                    read: true,
                    write: true,
                    exec: false,
                },
            ),
            Ok(())
        );
        assert_eq!(
            guard.check_mprotect(
                7,
                unsealed,
                PAGE_SIZE,
                ProtFlags {
                    read: true,
                    write: true,
                    exec: true,
                },
            ),
            Err(LsaGuardError::WxTransitionDenied)
        );
        assert_eq!(
            guard.check_mprotect(
                7,
                base,
                PAGE_SIZE,
                ProtFlags {
                    read: true,
                    write: false,
                    exec: false,
                },
            ),
            Err(LsaGuardError::MemorySealed)
        );
        assert!(guard.invariants_hold());

        guard.unregister_daemon(7).unwrap();
        assert!(!guard.is_protected(7));
    }
}
