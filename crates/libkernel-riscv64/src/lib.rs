//! Pure-safe `#![no_std]` RISC-V 64 ISA foundation (`M11`):
//! - [`sv_mmu`]: Privileged Spec v1.12 `Sv39`/`Sv48`/`Sv57` `Satp`, `Pte64`, `W^X`, hugepage alignment, and canonical VA checks.
//! - [`pmp`]: Physical Memory Protection (`pmpcfg`, overflow-safe `NAPOT` decoder, lowest-index-wins `check_pmp_access`).
//! - [`sbi`]: `SBI v2.0` Extension IDs, `Sbiret` error mapping, and `hart_mask` / `hart_mask_base` builder.
//! - [`elf`]: overflow-checked static `ELF64` executable validation (user window, `W^X`, disjoint pages).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod elf;
pub mod pmp;
pub mod sbi;
pub mod sud;
pub mod sv_mmu;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, not(miri)))]
mod proptest_tests;

/// Unified error type for RISC-V 64 MMU, PMP, and SBI validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RiscvMmuError {
    /// Invalid or reserved `satp.MODE` encoding.
    InvalidSatpMode,
    /// Invalid or non-valid (`V=0`) page-table entry, or reserved PTE bits set.
    InvalidPte,
    /// Reserved `R=0 && W=1` encoding in PTE or `pmpcfg`.
    ReservedRwEncoding,
    /// `W^X` violation (`W=1 && X=1`).
    WxViolation,
    /// Hugepage physical address (`PPN`) is misaligned for the given page level.
    MisalignedHugepage,
    /// Virtual address is not canonically sign-extended for the active `satp.MODE`.
    NonCanonicalVa,
    /// PMP access denied, partial-overlap fault, or zero/overflowing access range.
    PmpDenied,
    /// Invalid PMP configuration or `NAPOT` encoding.
    InvalidPmpConfig,
    /// Invalid SBI parameter or `hart_mask` span (`> 64` harts from base).
    InvalidSbiParam,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pmp::{PmpAccess, PmpAddrMode, PmpCfg, PmpTable, decode_napot};
    use crate::sbi::{HartMask, SbiError, SbiExtensionId, Sbiret};
    use crate::sv_mmu::{
        PTE_A, PTE_D, PTE_R, PTE_V, PTE_W, PTE_X, PageLevel, Pte64, Satp, SatpMode, is_canonical_va,
    };

    #[test]
    fn sv_mmu_satp_pte_and_canonical_va() {
        let satp = Satp::new(SatpMode::Sv48, 0x1234, 0x80200).unwrap();
        assert_eq!(satp.mode(), Ok(SatpMode::Sv48));
        assert_eq!(satp.asid(), 0x1234);
        assert_eq!(satp.ppn(), 0x80200);

        // Reserved R=0 && W=1 rejected.
        let rw_bad = Pte64::from_raw((0x1000 << 10) | PTE_V | PTE_W);
        assert_eq!(
            rw_bad.validate(PageLevel::L0_4K),
            Err(RiscvMmuError::ReservedRwEncoding)
        );

        // W^X rejected.
        let wx_bad = Pte64::from_raw((0x1000 << 10) | PTE_V | PTE_R | PTE_W | PTE_X);
        assert_eq!(
            wx_bad.validate(PageLevel::L0_4K),
            Err(RiscvMmuError::WxViolation)
        );

        // Misaligned 2 MiB hugepage rejected; aligned accepted.
        let mis_2m = Pte64::from_raw((0x1001 << 10) | PTE_V | PTE_R | PTE_A);
        assert_eq!(
            mis_2m.validate(PageLevel::L1_2M),
            Err(RiscvMmuError::MisalignedHugepage)
        );
        let ok_2m = Pte64::from_raw(((1u64 << 9) << 10) | PTE_V | PTE_R | PTE_W | PTE_A | PTE_D);
        assert_eq!(ok_2m.validate(PageLevel::L1_2M), Ok(()));

        assert!(is_canonical_va(SatpMode::Sv39, 0x0000_003F_FFFF_FFFF));
        assert!(is_canonical_va(SatpMode::Sv39, 0xFFFF_FFC0_0000_0000));
        assert!(!is_canonical_va(SatpMode::Sv39, 0x0000_0040_0000_0000));
        assert!(is_canonical_va(SatpMode::Sv48, 0xFFFF_8000_0000_0000));
        assert!(!is_canonical_va(SatpMode::Sv48, 0x0000_8000_0000_0000));
        assert!(is_canonical_va(SatpMode::Sv57, 0xFF00_0000_0000_0000));
        assert!(!is_canonical_va(SatpMode::Sv57, 0x0100_0000_0000_0000));
    }

    #[test]
    fn pmp_napot_and_lowest_index_wins() {
        // 4 KiB NAPOT at 0x8000_0000: pmpaddr = (0x8000_0000 >> 2) | 0x1FF.
        let addr = (0x8000_0000u64 >> 2) | 0x1FF;
        assert_eq!(decode_napot(addr), (0x8000_0000u128, 4096u128));
        assert_eq!(decode_napot(u64::MAX), (0u128, 1u128 << 67));

        let mut pmp = PmpTable::<16>::new();
        // Entry 0: deny write on [0x8000_0000, 0x8000_1000), R+X only.
        pmp.set(
            0,
            PmpCfg::new(true, false, true, PmpAddrMode::Napot, true).unwrap(),
            addr,
        )
        .unwrap();
        // Entry 1: allow R+W everywhere (NAPOT all).
        pmp.set(
            1,
            PmpCfg::new(true, true, false, PmpAddrMode::Napot, true).unwrap(),
            u64::MAX,
        )
        .unwrap();

        // Lowest-index-wins: entry 0 denies Write at 0x8000_0100 despite entry 1 allowing it.
        assert_eq!(
            pmp.check_pmp_access(0x8000_0100, 8, PmpAccess::Read, false),
            Ok(())
        );
        assert_eq!(
            pmp.check_pmp_access(0x8000_0100, 8, PmpAccess::Write, false),
            Err(RiscvMmuError::PmpDenied)
        );
        // Outside entry 0, entry 1 allows Write.
        assert_eq!(
            pmp.check_pmp_access(0x8000_2000, 8, PmpAccess::Write, false),
            Ok(())
        );
        // Overflowing range rejected even against NAPOT-all entry 1.
        assert_eq!(
            pmp.check_pmp_access(u64::MAX, 16, PmpAccess::Write, false),
            Err(RiscvMmuError::PmpDenied)
        );
        // Locked entry 0 cannot be overwritten.
        assert_eq!(
            pmp.set(
                0,
                PmpCfg::new(true, true, false, PmpAddrMode::Off, false).unwrap(),
                0,
            ),
            Err(RiscvMmuError::InvalidPmpConfig)
        );
        // Entry preceding a locked TOR entry cannot be overwritten.
        let mut tor_pmp = PmpTable::<4>::new();
        tor_pmp
            .set(
                1,
                PmpCfg::new(true, false, false, PmpAddrMode::Tor, true).unwrap(),
                0x2000 >> 2,
            )
            .unwrap();
        assert_eq!(
            tor_pmp.set(
                0,
                PmpCfg::new(true, false, false, PmpAddrMode::Off, false).unwrap(),
                0x1000 >> 2,
            ),
            Err(RiscvMmuError::InvalidPmpConfig)
        );
    }

    #[test]
    fn sbi_v2_ret_and_hart_mask() {
        assert_eq!(SbiExtensionId::Timer.raw(), 0x5449_4D45);
        assert_eq!(
            Sbiret {
                error: 0,
                value: 42
            }
            .into_result(),
            Ok(42)
        );
        assert_eq!(
            Sbiret {
                error: -3,
                value: 0
            }
            .into_result(),
            Err(SbiError::InvalidParam)
        );

        let mask = HartMask::from_harts(&[5, 7, 68]).unwrap();
        assert_eq!(mask.hart_mask_base, 5);
        assert!(mask.contains(5));
        assert!(mask.contains(7));
        assert!(mask.contains(68));
        assert!(!mask.contains(6));
        assert_eq!(
            HartMask::from_harts(&[0, 64]),
            Err(RiscvMmuError::InvalidSbiParam)
        );
    }

    #[test]
    fn sbi_spec_version_decode() {
        use crate::sbi::SbiSpecVersion;

        // OpenSBI reporting SBI v3.0 and v0.2.
        let v3 = SbiSpecVersion::from_raw(0x0300_0000).unwrap();
        assert_eq!((v3.major, v3.minor), (3, 0));
        assert!(v3.at_least(2, 0));
        assert!(v3.at_least(3, 0));
        assert!(!v3.at_least(3, 1));
        let v02 = SbiSpecVersion::from_raw(0x0000_0002).unwrap();
        assert_eq!((v02.major, v02.minor), (0, 2));
        assert!(!v02.at_least(1, 0));
        // Bit 31 is reserved and must be zero.
        assert_eq!(
            SbiSpecVersion::from_raw(0x8000_0000),
            Err(RiscvMmuError::InvalidSbiParam)
        );
        assert_eq!(
            SbiSpecVersion::from_raw(1 << 40),
            Err(RiscvMmuError::InvalidSbiParam)
        );
        assert_eq!(SbiExtensionId::DebugConsole.raw(), 0x4442_434E);
        assert_eq!(SbiExtensionId::Srst.raw(), 0x5352_5354);
    }
}
