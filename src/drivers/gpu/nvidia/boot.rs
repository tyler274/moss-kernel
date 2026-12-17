//! Host-only Ada boot preflight. No signature verification, WPR programming or firmware launch.
//! Run standalone with `rustc --edition 2024 --test src/drivers/gpu/nvidia/boot.rs`.

#[cfg(target_os = "none")]
use libkernel::pci::nvidia;
#[cfg(not(target_os = "none"))]
#[allow(dead_code)]
#[path = "../../../../crates/libkernel-pci/src/nvidia.rs"]
mod nvidia;
extern crate alloc;
use alloc::vec::Vec;
use nvidia::{GspEventCode, GspMsgQueueState, GspRpcError, GspRpcHeader, Wpr2Bounds};

/// Fetch once, validate the owned snapshot, then commit the consumer cursor.
pub(crate) fn consume_status(
    state: &mut GspMsgQueueState,
    producer: u32,
    fetch: impl FnOnce(usize) -> Vec<u8>,
) -> Result<Option<(GspRpcHeader, Vec<u8>)>, GspRpcError> {
    let mut next = *state;
    if producer >= next.capacity {
        return Err(GspRpcError::SequenceMismatch);
    }
    next.write_ptr = producer;
    let slot = match next.try_pop() {
        Ok(s) => s,
        Err(GspRpcError::RingEmpty) => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut frame = fetch(next.slot_byte_offset(slot));
    let (hdr, payload) = GspRpcHeader::parse_and_verify(&frame)?;
    let len = payload.len();
    frame.copy_within(GspRpcHeader::WIRE_SIZE..GspRpcHeader::WIRE_SIZE + len, 0);
    frame.truncate(len);
    *state = next;
    Ok(Some((hdr, frame)))
}

/// Borrow both payloads from the same immutable file snapshot. `image_addr` is
/// a VRAM address, not a BAR1 offset or permission to write protected memory.
#[derive(Debug)]
pub struct AdaStage<'a> {
    pub image: &'a [u8],
    pub signature: &'a [u8],
    pub image_addr: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StageError {
    InvalidElf,
    InvalidSection,
    InvalidWpr,
}

use StageError::*;

fn field<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], StageError> {
    data.get(offset..)
        .and_then(|s| s.first_chunk())
        .copied()
        .ok_or(InvalidElf)
}

fn extent(header: &[u8], file_len: usize) -> Result<core::ops::Range<usize>, StageError> {
    let start = u64::from_le_bytes(field(header, 24)?);
    let len = u64::from_le_bytes(field(header, 32)?);
    let end = start.checked_add(len).ok_or(InvalidSection)?;
    if start < 64 || len == 0 || end > file_len as u64 {
        return Err(InvalidSection);
    }
    Ok(start as usize..end as usize)
}

/// `boot_addr` is the exclusive image ceiling after the caller reserves the
/// bootloader. This checks only the image slot, not the heap or bootloader.
/// Section names and 64 KiB placement follow Nouveau v6.13 gsp/{ad102,r535}.c.
pub fn plan_ada(file: &[u8], wpr: Wpr2Bounds, boot_addr: u64) -> Result<AdaStage<'_>, StageError> {
    if !file.starts_with(b"\x7fELF\x02\x01\x01")
        || u32::from_le_bytes(field(file, 20)?) != 1
        || u16::from_le_bytes(field(file, 52)?) != 64
        || u16::from_le_bytes(field(file, 58)?) != 64
    {
        return Err(InvalidElf);
    }
    let offset = usize::try_from(u64::from_le_bytes(field(file, 40)?)).map_err(|_| InvalidElf)?;
    let count = usize::from(u16::from_le_bytes(field(file, 60)?));
    let names_idx = usize::from(u16::from_le_bytes(field(file, 62)?));
    if offset < 64 || count > 4096 || names_idx == 0 || names_idx >= count {
        return Err(InvalidElf);
    }
    let table = offset..offset.checked_add(count * 64).ok_or(InvalidElf)?;
    let headers = file.get(table.clone()).ok_or(InvalidElf)?;
    let names_hdr = &headers[names_idx * 64..][..64];
    if u32::from_le_bytes(field(names_hdr, 4)?) != 3 {
        return Err(InvalidElf);
    }
    let names = extent(names_hdr, file.len())?;
    let strings = &file[names.clone()];
    let mut image = None;
    let mut signature = None;
    for hdr in headers.chunks_exact(64).skip(1) {
        let index = u32::from_le_bytes(field(hdr, 0)?) as usize;
        let name = strings.get(index..).ok_or(InvalidSection)?;
        let slot = if name.starts_with(b".fwimage\0") {
            &mut image
        } else if name.starts_with(b".fwsignature_ad10x\0") {
            &mut signature
        } else {
            continue;
        };
        if slot.is_some() || u32::from_le_bytes(field(hdr, 4)?) != 1 {
            return Err(InvalidSection);
        }
        *slot = Some(extent(hdr, file.len())?);
    }
    let image = image.ok_or(InvalidSection)?;
    let signature = signature.ok_or(InvalidSection)?;
    let ranges = [&table, &names, &image, &signature];
    for (i, a) in ranges.iter().enumerate() {
        if ranges[..i]
            .iter()
            .any(|b| a.start < b.end && b.start < a.end)
        {
            return Err(InvalidSection);
        }
    }
    let image = &file[image];
    let image_addr = boot_addr
        .checked_sub(image.len() as u64)
        .ok_or(InvalidWpr)?
        & !0xffff;
    if wpr.start == 0
        || wpr.start & 0x1ffff != 0
        || wpr.end >= 1 << 40
        || wpr.end & 0xfff != 0xfff
        || boot_addr > wpr.end
        || image_addr < wpr.start
    {
        return Err(InvalidWpr);
    }
    Ok(AdaStage {
        image,
        signature: &file[signature],
        image_addr,
    })
}

/// Match a host loopback only. A NOP is never an authenticated INIT_DONE.
pub(crate) fn matches_loopback(header: &GspRpcHeader, seq: u32, payload: &[u8]) -> bool {
    header.sequence == seq
        && header.function == GspEventCode::Nop.to_raw()
        && header.rpc_result == 0
        && header.rpc_result_private == 0
        && payload.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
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
            assert_eq!(plan_ada(&fixture(), WPR, ceiling).unwrap_err(), InvalidWpr);
        }
        for start in [0, 1, 0x80000] {
            assert_eq!(
                plan_ada(&fixture(), Wpr2Bounds { start, ..WPR }, 0x30000).unwrap_err(),
                InvalidWpr
            );
        }
    }

    #[test]
    fn status_fetch_is_transactional() {
        let initial = GspMsgQueueState::new(4, 4096).unwrap();
        let mut state = initial;
        assert_eq!(consume_status(&mut state, 0, |_| unreachable!()), Ok(None));
        assert_eq!(
            consume_status(&mut state, 4, |_| unreachable!()),
            Err(GspRpcError::SequenceMismatch)
        );
        let hdr = GspRpcHeader::build(GspEventCode::Nop, 7, &[42]).unwrap();
        let mut frame = hdr.to_le_bytes().to_vec();
        frame.push(0);
        assert_eq!(
            consume_status(&mut state, 1, |_| frame.clone()),
            Err(GspRpcError::ChecksumMismatch)
        );
        assert_eq!(state, initial);
        frame[32] = 42;
        frame.resize(4096, 0xff);
        let reply = consume_status(&mut state, 1, |off| {
            assert_eq!(off, 0);
            frame
        })
        .unwrap()
        .unwrap();
        assert_eq!(reply.0, hdr);
        assert_eq!(reply.1, [42]);
        assert_eq!(state.read_ptr, 1);
    }

    #[test]
    fn loopback_requires_exact_success() {
        let h = GspRpcHeader::build(GspEventCode::Nop, 7, &[]).unwrap();
        assert!(matches_loopback(&h, 7, &[]));
        assert!(!matches_loopback(&h, 8, &[]));
        assert!(!matches_loopback(&h, 7, &[1]));
        for bad in [
            GspRpcHeader { rpc_result: 1, ..h },
            GspRpcHeader {
                rpc_result_private: 1,
                ..h
            },
            GspRpcHeader::build(GspEventCode::GspInitDone, 7, &[]).unwrap(),
        ] {
            assert!(!matches_loopback(&bad, 7, &[]));
        }
    }
}
