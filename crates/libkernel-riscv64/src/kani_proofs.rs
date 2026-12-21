//! Bounded Kani formal verification proofs for `libkernel-riscv64` (`M11`).

use crate::RiscvMmuError;
use crate::pmp::{PmpAccess, PmpAddrMode, PmpCfg, PmpTable, decode_napot};
use crate::sbi::HartMask;
use crate::sv_mmu::{
    PTE_R, PTE_V, PTE_W, PTE_X, PageLevel, Pte64, Satp, SatpMode, is_canonical_va,
};

#[kani::proof]
fn kani_satp_roundtrip_and_mode_validation() {
    let mode_raw: u8 = kani::any();
    let asid: u16 = kani::any();
    let ppn: u64 = kani::any();
    if let Ok(mode) = SatpMode::from_raw(mode_raw) {
        if let Ok(satp) = Satp::new(mode, asid, ppn) {
            assert_eq!(satp.mode(), Ok(mode));
            assert_eq!(satp.asid(), asid);
            assert_eq!(satp.ppn(), ppn);
        }
    } else {
        assert!(mode_raw != 0 && mode_raw != 8 && mode_raw != 9 && mode_raw != 10);
    }
}

#[kani::proof]
fn kani_pte64_enforces_wx_reserved_rw_and_hugepage_align() {
    let raw: u64 = kani::any();
    let lvl_idx: u8 = kani::any();
    let level = match lvl_idx & 3 {
        0 => PageLevel::L0_4K,
        1 => PageLevel::L1_2M,
        2 => PageLevel::L2_1G,
        _ => PageLevel::L3_512G,
    };
    let pte = Pte64::from_raw(raw);
    if pte.validate(level).is_ok() {
        assert!((raw & PTE_V) != 0);
        assert!(!((raw & PTE_R) == 0 && (raw & PTE_W) != 0));
        assert!(!((raw & PTE_W) != 0 && (raw & PTE_X) != 0));
        if pte.is_leaf() && !matches!(level, PageLevel::L0_4K) {
            let shift = (level as u32) * 9;
            assert_eq!(pte.ppn() & ((1u64 << shift) - 1), 0);
        }
    }
}

#[kani::proof]
fn kani_canonical_va_sign_extension() {
    let va: u64 = kani::any();
    if is_canonical_va(SatpMode::Sv39, va) {
        let sign = (va >> 38) & 1;
        let high = va >> 39;
        if sign == 0 {
            assert_eq!(high, 0);
        } else {
            assert_eq!(high, (1u64 << 25) - 1);
        }
    }
    if is_canonical_va(SatpMode::Sv48, va) {
        let sign = (va >> 47) & 1;
        let high = va >> 48;
        if sign == 0 {
            assert_eq!(high, 0);
        } else {
            assert_eq!(high, 0xFFFF);
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_pmp_napot_no_overflow_and_lowest_wins() {
    let pmpaddr: u64 = kani::any();
    let (base, size) = decode_napot(pmpaddr);
    assert!(size >= 8);
    assert!(base.checked_add(size).is_some());

    let mut pmp = PmpTable::<2>::new();
    let ro = PmpCfg::new(true, false, false, PmpAddrMode::Napot, true).unwrap();
    let rw = PmpCfg::new(true, true, false, PmpAddrMode::Napot, true).unwrap();
    pmp.set(0, ro, (0x1000u64 >> 2) | 0xFF).unwrap();
    pmp.set(1, rw, u64::MAX).unwrap();
    assert_eq!(
        pmp.check_pmp_access(0x1000, 8, PmpAccess::Write, false),
        Err(RiscvMmuError::PmpDenied)
    );
    let probe_addr: u64 = kani::any();
    let probe_size: u64 = kani::any();
    if probe_addr.checked_add(probe_size).is_none() || probe_size == 0 {
        assert_eq!(
            pmp.check_pmp_access(probe_addr, probe_size, PmpAccess::Read, false),
            Err(RiscvMmuError::PmpDenied)
        );
    }
    assert_eq!(pmp.set(0, rw, 0), Err(RiscvMmuError::InvalidPmpConfig));
}

#[kani::proof]
fn kani_hart_mask_contains_iff_in_window() {
    let h0: u64 = kani::any();
    let h1: u64 = kani::any();
    let probe: u64 = kani::any();
    if let Ok(mask) = HartMask::from_harts(&[h0, h1]) {
        assert_eq!(mask.contains(probe), probe == h0 || probe == h1);
    }
}

#[kani::proof]
fn kani_sud_state_configure_and_bypass_sound() {
    use crate::sud::{
        PR_SYS_DISPATCH_OFF, PR_SYS_DISPATCH_ON, SYSCALL_DISPATCH_FILTER_ALLOW,
        SYSCALL_DISPATCH_FILTER_BLOCK, SelectorVerdict, SudState,
    };

    let mut sud = SudState::new();
    let op: u64 = kani::any();
    let offset: u64 = kani::any();
    let len: u64 = kani::any();
    let sel: u64 = kani::any();
    let sepc: u64 = kani::any();

    let res = sud.configure(op, offset, len, sel);
    match res {
        Ok(()) => {
            if op == PR_SYS_DISPATCH_OFF {
                assert!(!sud.is_active());
                assert!(sud.bypasses(sepc));
            } else {
                assert!(op == PR_SYS_DISPATCH_ON);
                assert!(sud.is_active());
                assert!(offset.checked_add(len).is_some());
                if len == 0 {
                    assert!(!sud.bypasses(sepc));
                }
            }
        }
        Err(_) => {
            assert!(!sud.is_active());
        }
    }

    let b: u8 = kani::any();
    let v = SudState::selector_verdict(b);
    if b == SYSCALL_DISPATCH_FILTER_ALLOW {
        assert!(v == SelectorVerdict::Allow);
    } else if b == SYSCALL_DISPATCH_FILTER_BLOCK {
        assert!(v == SelectorVerdict::Block);
    } else {
        assert!(v == SelectorVerdict::Kill);
    }
}
