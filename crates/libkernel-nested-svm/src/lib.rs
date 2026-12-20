//! Nested SVM policy independent of the hardware world switch.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use libkernel_vmm::{
    nested::NestedSvmState,
    npt::{
        MAX_NPT_GPA_END, NPT_PAGE_MASK, NPT_PTE_NX, NPT_PTE_PRESENT, NPT_PTE_USER, NPT_PTE_WRITE,
        NptPerm, npt_indices,
    },
    vmcb::{NP_ENABLE_BIT, V_GIF_ENABLE_MASK, V_GIF_MASK, V_INTR_VECTOR_MASK, V_IRQ_MASK, Vmcb},
    vmexit::VmExitReason,
};

const LARGE: u64 = 1 << 7;
const ACCESSED: u64 = 1 << 5;
const DIRTY: u64 = 1 << 6;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;

/// Error returned by [`walk`] when translating an L2 GPA through L1's NPT.
#[derive(Debug, PartialEq, Eq)]
pub enum WalkError {
    /// L1's NPT did not authorize the access. Supply the architectural NPF code.
    Reflect(u64),
    /// L0 could not access a guest table, or the entry changed under the walk.
    Backing,
}

/// Resolve L2 -> L1, never an HPA. The caller must still check the final L0 slot.
/// `update` must compare against the observed entry before setting A/D bits.
pub fn walk(
    vmcb12: &Vmcb,
    gpa: u64,
    error: u64,
    mut read: impl FnMut(u64) -> Option<u64>,
    mut update: impl FnMut(u64, u64, u64) -> bool,
) -> Result<u64, WalkError> {
    let fault = error & !0x9; // P and RSVD describe the shadow, not the L1 walk.
    if gpa >= MAX_NPT_GPA_END {
        return Err(WalkError::Backing);
    }
    if vmcb12.control.np_enable & NP_ENABLE_BIT == 0 {
        return Ok(gpa);
    }
    let mut table = vmcb12.control.ncr3;
    let (i4, i3, i2, i1) = npt_indices(gpa);
    let mut writable = true;
    let mut executable = true;
    let mut user = true;
    for (index, shift) in [(i4, 39), (i3, 30), (i2, 21), (i1, 12)] {
        let addr = table + index as u64 * 8;
        let entry = read(addr).ok_or(WalkError::Backing)?;
        if entry & NPT_PTE_PRESENT == 0 {
            return Err(WalkError::Reflect(fault));
        }
        let leaf = shift == 12 || entry & LARGE != 0;
        let mask = (1u64 << shift) - 1;
        // Large leaves may use bit 12 for PAT, not address bits below their size.
        if leaf && (shift == 39 || entry & ADDRESS & mask & !(1 << 12) != 0) {
            return Err(WalkError::Reflect(fault | 9));
        }
        writable &= entry & NPT_PTE_WRITE != 0;
        executable &= entry & NPT_PTE_NX == 0;
        user &= entry & NPT_PTE_USER != 0;
        let write = error & 2 != 0;
        if leaf && (!user || (write && !writable) || (error & 16 != 0 && !executable)) {
            return Err(WalkError::Reflect(fault | 1));
        }
        let marked = entry | ACCESSED | if leaf && write { DIRTY } else { 0 };
        if marked != entry && !update(addr, entry, marked) {
            return Err(WalkError::Backing);
        }
        table = entry & ADDRESS;
        if leaf {
            return Ok((table & !mask) | (gpa & mask));
        }
    }
    unreachable!()
}

/// Install only the access just checked by `walk`. A later write/fetch must
/// fault and pass both levels of protection again before switching RW <-> RX.
#[must_use]
pub fn shadow_leaf(gpa: u64, readonly: bool, error: u64) -> Option<(u64, NptPerm)> {
    let perm = match error & 0x12 {
        0 => NptPerm::RO,
        2 if !readonly => NptPerm::RW,
        16 => NptPerm::RX,
        _ => return None,
    };
    Some((gpa & !NPT_PAGE_MASK, perm))
}

/// Only copy guest-owned dynamic state from VMCB02. In particular L0's
/// intercepts, ASID, bitmap addresses and shadow root must never be exported.
#[must_use]
pub fn snapshot(vmcb12: &Vmcb, active: &Vmcb) -> Vmcb {
    let mut out = *vmcb12;
    out.save = active.save;
    out.control.interrupt_shadow = active.control.interrupt_shadow;
    out.control.event_inj = active.control.event_inj;
    let mut mask = V_IRQ_MASK | V_INTR_VECTOR_MASK | 0xff;
    if active.control.v_tpr_int_ctl & V_GIF_ENABLE_MASK != 0 {
        mask |= V_GIF_MASK;
    }
    out.control.v_tpr_int_ctl =
        (out.control.v_tpr_int_ctl & !mask) | (active.control.v_tpr_int_ctl & mask);
    out
}

/// Hardware runs with the union of intercepts. L0 still owns physical
/// interrupts, but an instruction additionally requested by L1 must be
/// reported to it without emulation. Consult only L1 guest bitmap addresses.
pub fn intercepted(
    vmcb12: &Vmcb,
    reason: VmExitReason,
    code: u64,
    msr: u32,
    mut read: impl FnMut(u64) -> Option<u64>,
) -> Option<bool> {
    let c = &vmcb12.control;
    let intercepted = match code {
        0x00..=0x1f => c.intercept_cr_rw,
        0x20..=0x3f => c.intercept_dr_rw,
        0x40..=0x5f => c.intercept_exceptions,
        0x62..=0x7f => c.intercept_misc1,
        0x80..=0x9f => c.intercept_misc2,
        0xa0..=0xbf => c.intercept_misc3,
        _ => return Some(false),
    };
    if intercepted & (1 << (code & 31)) == 0 {
        return Some(false);
    }
    let mut test = |base: u64, bit: u64| -> Option<bool> {
        let word = read(base.checked_add((bit / 64) * 8)?)?;
        Some(word & (1 << (bit % 64)) != 0)
    };
    match reason {
        VmExitReason::Ioio { port, size, .. } => {
            for i in 0..size {
                if test(c.iopm_base_pa, u64::from(port) + u64::from(i))? {
                    return Some(true);
                }
            }
            Some(false)
        }
        VmExitReason::Msr { is_write } => {
            let offset = match msr {
                0..=0x1fff => 0,
                0xc000_0000..=0xc000_1fff => 0x2000,
                0xc001_0000..=0xc001_1fff => 0x4000,
                _ => return Some(true),
            };
            test(
                c.msrpm_base_pa,
                u64::from(offset + (msr & 0x1fff)) * 2 + u64::from(is_write),
            )
        }
        _ => Some(true),
    }
}

/// Reflect on a copy so a failed guest write never consumes the live L2.
pub fn reflect<E>(
    state: &mut NestedSvmState,
    vmcb12: &Vmcb,
    active: &Vmcb,
    fault: E,
    write: impl FnOnce(u64, &Vmcb) -> Result<(), E>,
) -> Result<Vmcb, E> {
    let mut next = *state;
    let Some(gpa) = next.vmcb12_gpa else {
        return Err(fault);
    };
    let mut guest = snapshot(vmcb12, active);
    let mut l1 = Vmcb::default();
    next.reflect_vmexit_to_l1(&mut l1, &mut guest, active)
        .map_err(|_| fault)?;
    write(gpa, &guest)?;
    *state = next;
    Ok(l1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use libkernel_vmm::{
        nested::{SvmFeatures, Vmcb12},
        vmcb::INTERCEPT_VMRUN,
    };

    #[test]
    fn remap_and_permissions() {
        let v = Vmcb::default();
        let resolve = |root, leaf, error| {
            walk(
                &v,
                0x5123,
                error,
                |addr| match addr {
                    0 => Some(root),
                    0x1000 => Some(0x2007),
                    0x2000 => Some(0x3007),
                    0x3028 => Some(leaf),
                    _ => None,
                },
                |_, _, _| true,
            )
        };
        assert_eq!(resolve(0x1007, 0x9007, 16), Ok(0x9123));
        assert_eq!(resolve(0x1007, 0x9007, 2), Ok(0x9123));
        assert_eq!(resolve(0x1007, 0, 3), Err(WalkError::Reflect(2)));
        assert_eq!(resolve(0x1005, 0x9007, 2), Err(WalkError::Reflect(3)));
        assert_eq!(resolve(0x1007, 0x9003, 0), Err(WalkError::Reflect(1)));
        assert_eq!(
            resolve(0x1007 | NPT_PTE_NX, 0x9007, 16),
            Err(WalkError::Reflect(17))
        );
        assert_eq!(resolve(0x4007, 0x9007, 0), Err(WalkError::Backing));
        assert_eq!(shadow_leaf(0x5123, true, 2), None);
        assert_eq!(shadow_leaf(0x5123, false, 2), Some((0x5000, NptPerm::RW)));
        assert_eq!(shadow_leaf(0x5123, false, 16), Some((0x5000, NptPerm::RX)));
    }

    #[test]
    fn large_pages_and_identity_only_without_np() {
        let mut v = Vmcb::default();
        let resolve = |entry| {
            walk(
                &v,
                0x5123,
                2,
                |addr| Some(if addr == 0 { 0x1007 } else { entry }),
                |_, _, new| new & ACCESSED != 0,
            )
        };
        assert_eq!(resolve(0x4000_0087), Ok(0x4000_5123));
        assert_eq!(resolve(0x4000_2087), Err(WalkError::Reflect(11)));
        v.control.np_enable = 0;
        assert_eq!(
            walk(&v, 0x5123, 2, |_| panic!(), |_, _, _| panic!()),
            Ok(0x5123)
        );
    }

    #[test]
    fn reflect_commits_only_after_guest_writeback() {
        let mut l1 = Vmcb::default();
        l1.save.rip = 0x9000;
        l1.control.next_rip = 0x9003;
        let mut state = NestedSvmState::new(SvmFeatures::zen5_baseline(64));
        let v12 = Vmcb12::new(0x7000, Vmcb::default(), state.features).unwrap();
        let mut active = state.enter_l2(&l1, &v12, 0x40000, 5, 1).unwrap();
        active.control.exit_code = 0x72;
        active.save.rax = 0x123;
        assert_eq!(
            reflect(&mut state, &v12.raw, &active, "state", |_, _| Err("write")),
            Err("write")
        );
        assert!(state.in_guest_mode);
        let resumed = reflect(&mut state, &v12.raw, &active, "state", |gpa, guest| {
            assert_eq!(gpa, 0x7000);
            assert_eq!(guest.control.exit_code, 0x72);
            assert_eq!(guest.control.ncr3, v12.raw.control.ncr3);
            assert_eq!(guest.save.rax, 0x123);
            Ok(())
        })
        .unwrap();
        assert!(!state.in_guest_mode);
        assert_eq!(resumed.save.rip, 0x9003);
    }

    #[test]
    fn routing_respects_l1_intercepts_and_bitmap_boundaries() {
        let mut raw = Vmcb::default();
        assert_eq!(
            intercepted(&raw, VmExitReason::Hlt, 0x78, 0, |_| None),
            Some(true)
        );
        raw.control.intercept_misc1 &= !(1 << 24);
        assert_eq!(
            intercepted(&raw, VmExitReason::Hlt, 0x78, 0, |_| None),
            Some(false)
        );
        raw.control.iopm_base_pa = 0x8000;
        let io = VmExitReason::decode(0x7b, (63 << 16) | 32, 0, 0);
        assert_eq!(
            intercepted(&raw, io, 0x7b, 0, |addr| Some(u64::from(addr == 0x8008))),
            Some(true)
        );
        assert_eq!(intercepted(&raw, io, 0x7b, 0, |_| Some(0)), Some(false));
        assert_eq!(intercepted(&raw, io, 0x7b, 0, |_| None), None);
    }

    #[test]
    fn snapshot_does_not_export_merged_controls() {
        let mut l1 = Vmcb::default();
        l1.control.iopm_base_pa = 0x100000;
        l1.control.msrpm_base_pa = 0x200000;
        let mut raw = Vmcb::default();
        raw.control.intercept_misc1 = 0;
        raw.control.intercept_misc2 = INTERCEPT_VMRUN;
        raw.control.ncr3 = 0x5000;
        raw.control.iopm_base_pa = 0x6000;
        let mut state = NestedSvmState::new(SvmFeatures::zen5_baseline(64));
        let v12 = Vmcb12::new(0x1000, raw, state.features).unwrap();
        let mut active = state.enter_l2(&l1, &v12, 0x300000, 5, 1).unwrap();
        active.save.rax = 0xaa;
        let exported = snapshot(&raw, &active);
        assert_eq!(exported.control, raw.control);
        assert_eq!(exported.save.rax, 0xaa);
    }
}
