//! Property-based tests for `libkernel-riscv64` (`M11`).

use crate::elf::parse_exec;
use crate::pmp::{PmpAccess, PmpAddrMode, PmpCfg, PmpTable, decode_napot};
use crate::sbi::HartMask;
use crate::sv_mmu::{
    PTE_R, PTE_V, PTE_W, PTE_X, PageLevel, Pte64, Satp, SatpMode, is_canonical_va,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn satp_roundtrips_all_valid_modes(
        mode_idx in 0usize..4,
        asid in any::<u16>(),
        ppn in 0u64..(1u64 << 44),
    ) {
        let mode = [SatpMode::Bare, SatpMode::Sv39, SatpMode::Sv48, SatpMode::Sv57][mode_idx];
        let satp = Satp::new(mode, asid, ppn).unwrap();
        prop_assert_eq!(satp.mode(), Ok(mode));
        prop_assert_eq!(satp.asid(), asid);
        prop_assert_eq!(satp.ppn(), ppn);
    }

    #[test]
    fn pte64_never_accepts_wx_or_reserved_rw(
        raw in any::<u64>(),
        lvl_idx in 0usize..4,
    ) {
        let level = [PageLevel::L0_4K, PageLevel::L1_2M, PageLevel::L2_1G, PageLevel::L3_512G][lvl_idx];
        let pte = Pte64::from_raw(raw);
        if pte.validate(level).is_ok() {
            prop_assert!((raw & PTE_V) != 0);
            prop_assert!(!((raw & PTE_R) == 0 && (raw & PTE_W) != 0));
            prop_assert!(!((raw & PTE_W) != 0 && (raw & PTE_X) != 0));
        }
    }

    #[test]
    fn canonical_va_matches_sv_sign_extension(va in any::<u64>()) {
        prop_assert!(is_canonical_va(SatpMode::Bare, va));
        let sv39_ok = ((va >> 38) == 0) || ((va >> 38) == ((1u64 << 26) - 1));
        prop_assert_eq!(is_canonical_va(SatpMode::Sv39, va), sv39_ok);
    }

    #[test]
    fn napot_decoder_power_of_two_and_aligned(pmpaddr in any::<u64>()) {
        let (base, size) = decode_napot(pmpaddr);
        prop_assert!(size >= 8);
        prop_assert!(size.is_power_of_two());
        prop_assert_eq!(base % size, 0);
    }

    #[test]
    fn pmp_lowest_entry_shadows_higher_entries(
        offset in 0u64..4088,
    ) {
        let mut pmp = PmpTable::<16>::new();
        let ro = PmpCfg::new(true, false, false, PmpAddrMode::Napot, true).unwrap();
        let rw = PmpCfg::new(true, true, false, PmpAddrMode::Napot, true).unwrap();
        pmp.set(0, ro, (0x1000u64 >> 2) | 0x1FF).unwrap();
        pmp.set(1, rw, u64::MAX).unwrap();
        prop_assert!(pmp.check_pmp_access(0x1000 + offset, 8, PmpAccess::Read, false).is_ok());
        prop_assert!(pmp.check_pmp_access(0x1000 + offset, 8, PmpAccess::Write, false).is_err());
    }

    #[test]
    fn hart_mask_encodes_and_queries_span(
        base in 0u64..1024,
        d1 in 0u64..64,
        d2 in 0u64..64,
        probe in 0u64..1200,
    ) {
        let mask = HartMask::from_harts(&[base, base + d1, base + d2]).unwrap();
        prop_assert_eq!(mask.contains(probe), probe == base || probe == base + d1 || probe == base + d2);
    }

    #[test]
    fn elf_parse_never_panics_and_accepted_segments_are_sound(
        segs in proptest::collection::vec(
            (0u32..8, 0u64..0x30_0000, 0u64..0x3000, 0u64..0x3000),
            0..6,
        ),
        entry in 0u64..0x30_0000,
        corrupt in proptest::collection::vec((0usize..512, any::<u8>()), 0..4),
    ) {
        const LO: u64 = 0x1_0000;
        const HI: u64 = 0x20_0000;
        let mut img = crate::elf::tests::build(entry, &segs);
        for (at, b) in corrupt {
            if let Some(slot) = img.get_mut(at) {
                *slot = b;
            }
        }
        if let Ok(exec) = parse_exec(&img, LO, HI) {
            let all: Vec<_> = exec.segments().copied().collect();
            prop_assert!(!all.is_empty());
            for (i, s) in all.iter().enumerate() {
                prop_assert!(s.vaddr >= LO && s.vaddr + s.mem_len <= HI);
                prop_assert!(!(s.perms.write && s.perms.exec));
                prop_assert!(s.perms.read || s.perms.exec);
                prop_assert!(!s.perms.write || s.perms.read);
                prop_assert!(s.file_len as u64 <= s.mem_len);
                prop_assert!(s.file_offset + s.file_len <= img.len());
                for t in &all[i + 1..] {
                    prop_assert!(s.page_end() <= t.page_start() || t.page_end() <= s.page_start());
                }
            }
            prop_assert!(all.iter().any(|s| s.perms.exec
                && exec.entry >= s.vaddr
                && exec.entry < s.vaddr + s.mem_len));
        }
    }
}
