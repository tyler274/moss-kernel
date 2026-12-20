//! Ada (`AD102`) firmware staging preflight, delegating ELF64/signature and
//! `WPR2` slot validation to the `#![forbid(unsafe_code)]`
//! `libkernel::pci::gsp_r620::boot_seq` module.
//!
//! No signature verification, WPR programming, or firmware launch occurs here.
//! Run standalone with `rustc --edition 2024 --test src/drivers/gpu/nvidia/boot.rs`.

#[cfg(target_os = "none")]
use libkernel::pci::{gsp_r620::boot_seq, nvidia::Wpr2Bounds};

#[cfg(not(target_os = "none"))]
#[allow(dead_code)]
#[path = "../../../../crates/libkernel-pci/src/nvidia.rs"]
mod nvidia;

#[cfg(not(target_os = "none"))]
#[allow(dead_code)]
#[path = "../../../../crates/libkernel-pci/src/gsp_r620/boot_seq.rs"]
mod boot_seq;

#[cfg(not(target_os = "none"))]
use nvidia::Wpr2Bounds;

pub use boot_seq::{AdaStage, StageError};

/// `boot_addr` is the exclusive image ceiling after the caller reserves the
/// bootloader. Checks only the image slot, not the heap or bootloader.
/// Section names and 64 KiB placement follow Nouveau v6.13 `gsp/{ad102,r535}.c`.
pub fn plan_ada(file: &[u8], wpr: Wpr2Bounds, boot_addr: u64) -> Result<AdaStage<'_>, StageError> {
    boot_seq::plan_ada_stage(file, wpr, boot_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use StageError::*;

    const WPR: Wpr2Bounds = Wpr2Bounds {
        start: 0x20000,
        end: 0x5ffff,
    };

    fn fixture() -> [u8; 400] {
        let mut f = [0; 400];
        f[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        f[20] = 1;
        f[40] = 64;
        f[52] = 64;
        f[58] = 64;
        f[60] = 4;
        f[62] = 1;
        let names = b"\0.fwimage\0.fwsignature_ad10x\0";
        f[320..320 + names.len()].copy_from_slice(names);
        for (base, name, kind, offset, len) in [
            (128, 0, 3, 320u64, names.len()),
            (192, 1, 1, 352, 32),
            (256, 10, 1, 384, 16),
        ] {
            f[base] = name;
            f[base + 4] = kind;
            f[base + 24..base + 32].copy_from_slice(&offset.to_le_bytes());
            f[base + 32] = len as u8;
        }
        f
    }

    #[test]
    fn borrows_one_snapshot_and_aligns_down() {
        let f = fixture();
        let plan = plan_ada(&f, WPR, 0x30000).unwrap();
        assert_eq!(plan.image_addr, WPR.start);
        assert!(core::ptr::eq(plan.image, &f[352..384]));
        assert!(core::ptr::eq(plan.signature, &f[384..]));
    }

    #[test]
    fn rejects_truncation_overflow_and_aliasing() {
        let f = fixture();
        for end in 0..f.len() {
            assert!(plan_ada(&f[..end], WPR, 0x30000).is_err());
        }
        for offset in [40, 152, 160, 216, 224, 280, 288] {
            let mut bad = f;
            bad[offset..offset + 8].fill(0xff);
            assert!(plan_ada(&bad, WPR, 0x30000).is_err());
        }
        for (offset, value) in [
            (5, 2),
            (62, 4),
            (192, 255),
            (196, 8),
            (224, 0),
            (256, 1),
            (280, 100),
            (280, 64),
            (348, 1),
        ] {
            let mut bad = f;
            bad[offset] = value;
            assert!(plan_ada(&bad, WPR, 0x30000).is_err(), "offset {offset}");
        }
    }

    #[test]
    fn rejects_missing_space_or_disabled_wpr() {
        for ceiling in [1, WPR.start + 31, WPR.end + 1, u64::MAX] {
            assert_eq!(plan_ada(&fixture(), WPR, ceiling).unwrap_err(), Wpr);
        }
        for start in [0, 1, 0x80000] {
            assert_eq!(
                plan_ada(&fixture(), Wpr2Bounds { start, ..WPR }, 0x30000).unwrap_err(),
                Wpr
            );
        }
    }
}
