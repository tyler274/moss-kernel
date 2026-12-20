//! Core `#![no_std]` identity and boot-contract primitives for the Elysia kernel.
//!
//! Elysia (Miss Pink Elf) is a high-assurance, Linux-compatible Rust OS kernel
//! evolving from Moss. This crate has zero dependencies, forbids `unsafe` code,
//! and exposes shared descriptor types consumed by the kernel, bootloaders, and
//! host tooling.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::cmp::Ordering;
use core::error::Error;
use core::fmt;

/// Canonical boot-contract magic identifying an Elysia kernel descriptor.
///
/// Encodes ASCII `"ELYSIA"` followed by contract revision `0x0001`.
pub const ELYSIA_BOOT_MAGIC: u64 = 0x454C_5953_4941_0001;

/// Canonical kernel name string.
pub const ELYSIA_KERNEL_NAME: &str = "elysia";

/// Semantic version of the current `elysia` crate release.
pub const ELYSIA_VERSION: ElysiaVersion = ElysiaVersion::new(0, 1, 0, Some("alpha.1"));

/// Semantic version descriptor for the Elysia kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ElysiaVersion {
    /// Major ABI/architecture version.
    pub major: u16,
    /// Minor feature version.
    pub minor: u16,
    /// Patch revision.
    pub patch: u16,
    /// Optional SemVer pre-release tag (for example `"alpha.1"`).
    pub pre: Option<&'static str>,
}

impl ElysiaVersion {
    /// Constructs a new [`ElysiaVersion`].
    #[must_use]
    pub const fn new(major: u16, minor: u16, patch: u16, pre: Option<&'static str>) -> Self {
        Self {
            major,
            minor,
            patch,
            pre,
        }
    }

    /// Returns `true` when this version carries a pre-release identifier.
    #[must_use]
    pub const fn is_prerelease(&self) -> bool {
        self.pre.is_some()
    }

    /// Returns the numeric `(major, minor, patch)` triple.
    #[must_use]
    pub const fn as_tuple(&self) -> (u16, u16, u16) {
        (self.major, self.minor, self.patch)
    }
}

impl PartialOrd for ElysiaVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ElysiaVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_tuple()
            .cmp(&other.as_tuple())
            .then_with(|| cmp_prerelease(self.pre, other.pre))
    }
}

impl fmt::Display for ElysiaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = self.pre {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

fn cmp_prerelease(lhs: Option<&str>, rhs: Option<&str>) -> Ordering {
    match (lhs, rhs) {
        (None, None) => Ordering::Equal,
        // Per SemVer 2.0.0 §11.3, a normal release has higher precedence than a pre-release.
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(a), Some(b)) => {
            let mut a_parts = a.split('.');
            let mut b_parts = b.split('.');
            loop {
                match (a_parts.next(), b_parts.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(pa), Some(pb)) => {
                        let ord = cmp_pre_identifier(pa, pb);
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}

fn cmp_pre_identifier(lhs: &str, rhs: &str) -> Ordering {
    let lhs_num = parse_ascii_digits(lhs);
    let rhs_num = parse_ascii_digits(rhs);
    match (lhs_num, rhs_num) {
        (Some(a), Some(b)) => a.cmp(&b),
        // Numeric identifiers always have lower precedence than non-numeric identifiers.
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => lhs.as_bytes().cmp(rhs.as_bytes()),
    }
}

fn parse_ascii_digits(s: &str) -> Option<u128> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u128>().ok()
}

/// CPU architecture targeted by an Elysia kernel image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetArch {
    /// 64-bit x86 (`x86_64`).
    X86_64,
    /// 64-bit ARM (`aarch64`).
    Aarch64,
    /// 64-bit RISC-V (`riscv64`).
    Riscv64,
}

impl TargetArch {
    /// Returns the canonical lowercase architecture identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Riscv64 => "riscv64",
        }
    }

    /// Parses a canonical architecture identifier.
    #[must_use]
    pub fn from_str_name(name: &str) -> Option<Self> {
        match name {
            "x86_64" => Some(Self::X86_64),
            "aarch64" => Some(Self::Aarch64),
            "riscv64" => Some(Self::Riscv64),
            _ => None,
        }
    }

    /// Returns the native virtual-pointer width in bits.
    #[must_use]
    pub const fn pointer_width_bits(&self) -> u16 {
        match self {
            Self::X86_64 | Self::Aarch64 | Self::Riscv64 => 64,
        }
    }

    /// Returns the base translation-table page size in bytes.
    #[must_use]
    pub const fn page_size_bytes(&self) -> usize {
        match self {
            Self::X86_64 | Self::Aarch64 | Self::Riscv64 => 4096,
        }
    }
}

impl fmt::Display for TargetArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Security and scheduling assurance profile selected for an Elysia kernel build.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SecurityProfile {
    /// Maximum hardening: strict W^X, measured boot required, fail-closed policy.
    #[default]
    Strict,
    /// Hardened default balancing protection with broad hardware compatibility.
    Balanced,
    /// Throughput-oriented profile keeping core memory-safety invariants active.
    Performance,
    /// Deterministic real-time profile with strict bounded interrupt latency.
    RtDeterministic,
}

impl SecurityProfile {
    /// Returns the canonical lowercase profile identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
            Self::RtDeterministic => "rt-deterministic",
        }
    }

    /// Returns `true` when strict W^X page permissions are enforced.
    #[must_use]
    pub const fn enforces_wx(&self) -> bool {
        match self {
            Self::Strict | Self::Balanced | Self::Performance | Self::RtDeterministic => true,
        }
    }

    /// Returns `true` when measured-boot verification is mandatory.
    #[must_use]
    pub const fn requires_measured_boot(&self) -> bool {
        matches!(self, Self::Strict)
    }

    /// Returns `true` when bounded interrupt-latency guarantees are required.
    #[must_use]
    pub const fn requires_bounded_irq_latency(&self) -> bool {
        matches!(self, Self::RtDeterministic)
    }
}

impl fmt::Display for SecurityProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Firmware-to-kernel handoff protocol used to boot Elysia.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BootProtocol {
    /// UEFI boot via the Sprout bootloader with optional Secure Boot / TPM2 attestation.
    UefiSprout,
    /// Direct Xen/Firecracker PVH boot protocol (`x86_64`).
    Pvh,
    /// Flattened Device Tree boot protocol (`aarch64`, `riscv64`).
    Fdt,
}

impl BootProtocol {
    /// Returns the canonical lowercase boot-protocol identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::UefiSprout => "uefi-sprout",
            Self::Pvh => "pvh",
            Self::Fdt => "fdt",
        }
    }

    /// Returns `true` when this boot protocol is supported on `arch`.
    #[must_use]
    pub const fn supports_arch(&self, arch: TargetArch) -> bool {
        matches!(
            (self, arch),
            (Self::UefiSprout, TargetArch::X86_64 | TargetArch::Aarch64)
                | (Self::Pvh, TargetArch::X86_64)
                | (Self::Fdt, TargetArch::Aarch64 | TargetArch::Riscv64)
        )
    }
}

impl fmt::Display for BootProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors returned when validating an Elysia kernel contract descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContractError {
    /// The selected boot protocol does not support the target architecture.
    IncompatibleBootProtocol {
        /// Requested target architecture.
        arch: TargetArch,
        /// Requested boot protocol.
        protocol: BootProtocol,
    },
    /// The provided boot-contract magic does not match [`ELYSIA_BOOT_MAGIC`].
    InvalidBootMagic {
        /// Unexpected magic value observed at the boundary.
        found: u64,
    },
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IncompatibleBootProtocol { arch, protocol } => {
                write!(
                    f,
                    "boot protocol '{protocol}' is not supported on architecture '{arch}'"
                )
            }
            Self::InvalidBootMagic { found } => {
                write!(
                    f,
                    "invalid elysia boot magic {found:#018x} (expected {ELYSIA_BOOT_MAGIC:#018x})"
                )
            }
        }
    }
}

impl Error for ContractError {}

/// Validated identity and boot-contract descriptor for an Elysia kernel build.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KernelIdentity {
    /// Kernel name string (typically [`ELYSIA_KERNEL_NAME`]).
    pub name: &'static str,
    /// Kernel semantic version.
    pub version: ElysiaVersion,
    /// Target CPU architecture.
    pub arch: TargetArch,
    /// Selected security and scheduling assurance profile.
    pub security: SecurityProfile,
    /// Boot handoff protocol.
    pub boot_protocol: BootProtocol,
    /// Contract magic tag (must equal [`ELYSIA_BOOT_MAGIC`]).
    pub boot_magic: u64,
}

impl KernelIdentity {
    /// Constructs and validates a [`KernelIdentity`] using [`ELYSIA_KERNEL_NAME`],
    /// [`ELYSIA_VERSION`], and [`ELYSIA_BOOT_MAGIC`].
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::IncompatibleBootProtocol`] if `boot_protocol`
    /// is not supported on `arch`.
    pub const fn new(
        arch: TargetArch,
        security: SecurityProfile,
        boot_protocol: BootProtocol,
    ) -> Result<Self, ContractError> {
        if !boot_protocol.supports_arch(arch) {
            return Err(ContractError::IncompatibleBootProtocol {
                arch,
                protocol: boot_protocol,
            });
        }
        Ok(Self {
            name: ELYSIA_KERNEL_NAME,
            version: ELYSIA_VERSION,
            arch,
            security,
            boot_protocol,
            boot_magic: ELYSIA_BOOT_MAGIC,
        })
    }

    /// Validates that `self.boot_magic` matches [`ELYSIA_BOOT_MAGIC`] and that
    /// `self.boot_protocol` supports `self.arch`.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidBootMagic`] or
    /// [`ContractError::IncompatibleBootProtocol`] on contract violation.
    pub const fn validate(&self) -> Result<(), ContractError> {
        if self.boot_magic != ELYSIA_BOOT_MAGIC {
            return Err(ContractError::InvalidBootMagic {
                found: self.boot_magic,
            });
        }
        if !self.boot_protocol.supports_arch(self.arch) {
            return Err(ContractError::IncompatibleBootProtocol {
                arch: self.arch,
                protocol: self.boot_protocol,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::string::ToString;

    use super::*;

    #[test]
    fn crate_constants_match_contract() {
        assert_eq!(ELYSIA_KERNEL_NAME, "elysia");
        assert_eq!(ELYSIA_BOOT_MAGIC, 0x454C_5953_4941_0001);
        assert_eq!(ELYSIA_VERSION.as_tuple(), (0, 1, 0));
        assert_eq!(ELYSIA_VERSION.pre, Some("alpha.1"));
        assert!(ELYSIA_VERSION.is_prerelease());
        assert_eq!(ELYSIA_VERSION.to_string(), "0.1.0-alpha.1");
    }

    #[test]
    fn version_ordering_follows_semver_rules() {
        let alpha1 = ElysiaVersion::new(0, 1, 0, Some("alpha.1"));
        let alpha2 = ElysiaVersion::new(0, 1, 0, Some("alpha.2"));
        let alpha10 = ElysiaVersion::new(0, 1, 0, Some("alpha.10"));
        let beta1 = ElysiaVersion::new(0, 1, 0, Some("beta.1"));
        let release = ElysiaVersion::new(0, 1, 0, None);
        let next = ElysiaVersion::new(0, 2, 0, None);

        assert!(alpha1 < alpha2);
        assert!(alpha2 < alpha10);
        assert!(alpha10 < beta1);
        assert!(beta1 < release);
        assert!(release < next);
        assert!(!release.is_prerelease());
        assert_eq!(release.to_string(), "0.1.0");
    }

    #[test]
    fn target_arch_round_trip_and_geometry() {
        for arch in [TargetArch::X86_64, TargetArch::Aarch64, TargetArch::Riscv64] {
            assert_eq!(TargetArch::from_str_name(arch.as_str()), Some(arch));
            assert_eq!(arch.to_string(), arch.as_str());
            assert_eq!(arch.pointer_width_bits(), 64);
            assert_eq!(arch.page_size_bytes(), 4096);
        }
        assert_eq!(TargetArch::from_str_name("unknown"), None);
    }

    #[test]
    fn security_profiles_expose_expected_invariants() {
        assert_eq!(SecurityProfile::default(), SecurityProfile::Strict);
        assert!(SecurityProfile::Strict.requires_measured_boot());
        assert!(!SecurityProfile::Balanced.requires_measured_boot());
        assert!(SecurityProfile::RtDeterministic.requires_bounded_irq_latency());
        assert!(!SecurityProfile::Performance.requires_bounded_irq_latency());

        for profile in [
            SecurityProfile::Strict,
            SecurityProfile::Balanced,
            SecurityProfile::Performance,
            SecurityProfile::RtDeterministic,
        ] {
            assert!(profile.enforces_wx());
            assert_eq!(profile.to_string(), profile.as_str());
        }
    }

    #[test]
    fn boot_protocol_arch_matrix() {
        assert!(BootProtocol::UefiSprout.supports_arch(TargetArch::X86_64));
        assert!(BootProtocol::UefiSprout.supports_arch(TargetArch::Aarch64));
        assert!(!BootProtocol::UefiSprout.supports_arch(TargetArch::Riscv64));

        assert!(BootProtocol::Pvh.supports_arch(TargetArch::X86_64));
        assert!(!BootProtocol::Pvh.supports_arch(TargetArch::Aarch64));
        assert!(!BootProtocol::Pvh.supports_arch(TargetArch::Riscv64));

        assert!(!BootProtocol::Fdt.supports_arch(TargetArch::X86_64));
        assert!(BootProtocol::Fdt.supports_arch(TargetArch::Aarch64));
        assert!(BootProtocol::Fdt.supports_arch(TargetArch::Riscv64));
    }

    #[test]
    fn kernel_identity_validates_protocol_and_magic() {
        let id = KernelIdentity::new(
            TargetArch::X86_64,
            SecurityProfile::Strict,
            BootProtocol::UefiSprout,
        )
        .expect("valid x86_64 UEFI identity");
        assert_eq!(id.name, ELYSIA_KERNEL_NAME);
        assert_eq!(id.version, ELYSIA_VERSION);
        assert_eq!(id.boot_magic, ELYSIA_BOOT_MAGIC);
        assert_eq!(id.validate(), Ok(()));

        let bad_proto = KernelIdentity::new(
            TargetArch::Riscv64,
            SecurityProfile::RtDeterministic,
            BootProtocol::Pvh,
        );
        assert_eq!(
            bad_proto,
            Err(ContractError::IncompatibleBootProtocol {
                arch: TargetArch::Riscv64,
                protocol: BootProtocol::Pvh,
            })
        );
        assert!(bad_proto.unwrap_err().to_string().contains("pvh"));

        let mut bad_magic = id;
        bad_magic.boot_magic = 0;
        assert_eq!(
            bad_magic.validate(),
            Err(ContractError::InvalidBootMagic { found: 0 })
        );
        assert!(
            bad_magic
                .validate()
                .unwrap_err()
                .to_string()
                .contains("magic")
        );
    }

    #[test]
    fn prerelease_length_and_numeric_vs_alpha_ordering() {
        let shorter = ElysiaVersion::new(1, 0, 0, Some("alpha"));
        let longer = ElysiaVersion::new(1, 0, 0, Some("alpha.1"));
        let num = ElysiaVersion::new(1, 0, 0, Some("1"));
        let alpha = ElysiaVersion::new(1, 0, 0, Some("alpha"));
        let alpha_eq = ElysiaVersion::new(1, 0, 0, Some("alpha"));

        assert!(shorter < longer);
        assert!(num < alpha);
        assert_eq!(alpha.cmp(&alpha_eq), Ordering::Equal);
    }
}
