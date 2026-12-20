//! Fast, bounded Kani formal verification harnesses for `moss-zfs-ioctl`.

use crate::drr::DrrType;
use crate::{
    IoctlError, ReplyStatus, ScanMode, ZFS_IOCTL_ABI_VERSION, ZFS_IOCTL_MAGIC, ZfsIoctlCmd,
    ZfsIoctlHeader, ZfsIoctlReply,
};

#[kani::proof]
fn kani_ioctl_cmd_scan_and_drr_discriminants() {
    let raw_cmd: u32 = kani::any();
    if let Ok(cmd) = ZfsIoctlCmd::from_raw(raw_cmd) {
        assert_eq!(cmd.to_raw(), raw_cmd);
    }

    let raw_scan: u32 = kani::any();
    if let Ok(mode) = ScanMode::from_raw(raw_scan) {
        assert_eq!(mode as u32, raw_scan);
    }

    let raw_drr: u32 = kani::any();
    if let Ok(drr) = DrrType::from_raw(raw_drr) {
        assert_eq!(drr as u32, raw_drr);
    }
}

#[kani::proof]
fn kani_ioctl_header_fail_closed() {
    let mut hdr_bytes: [u8; 24] = kani::any();
    if let Ok(hdr) = ZfsIoctlHeader::decode(&hdr_bytes) {
        assert_eq!(hdr.magic, ZFS_IOCTL_MAGIC);
        assert_eq!(hdr.version, ZFS_IOCTL_ABI_VERSION);
        assert!(hdr.payload_len as usize <= crate::ZFS_IOCTL_MAX_PAYLOAD);
        // Flipping any bit in magic of a valid header must fail closed.
        hdr_bytes[0] ^= 1;
        assert!(ZfsIoctlHeader::decode(&hdr_bytes).is_err());
    }
}

#[kani::proof]
fn kani_ioctl_reply_roundtrip_and_truncation() {
    let raw_status: u32 = kani::any();
    let status = match ReplyStatus::from_raw(raw_status) {
        Ok(s) => s,
        Err(_) => return,
    };
    let seq: u32 = kani::any();
    let reply = ZfsIoctlReply {
        cmd: ZfsIoctlCmd::PoolScan,
        seq,
        status,
        txg: kani::any(),
        checksum_errors: kani::any(),
        bytes: kani::any(),
    };
    let rwire = reply.encode();
    let rdec = ZfsIoctlReply::decode(&rwire).expect("reply decodes");
    assert_eq!(rdec, reply);
    assert_eq!(
        ZfsIoctlReply::decode(&rwire[..rwire.len() - 1]),
        Err(IoctlError::Truncated)
    );
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_p0_ioctl_cmd_constants_and_prop_validation() {
    // OpenZFS 2.4.5 include/sys/fs/zfs.h numeric constants ('Z' << 8 = 0x5A00).
    assert_eq!(ZfsIoctlCmd::PoolDestroy.to_raw(), 0x5A01);
    assert_eq!(ZfsIoctlCmd::PoolConfigs.to_raw(), 0x5A04);
    assert_eq!(ZfsIoctlCmd::PoolTryImport.to_raw(), 0x5A06);
    assert_eq!(ZfsIoctlCmd::SetProp.to_raw(), 0x5A16);
    assert_eq!(ZfsIoctlCmd::PoolSetProps.to_raw(), 0x5A26);
    assert_eq!(ZfsIoctlCmd::PoolGetProps.to_raw(), 0x5A27);
    assert_eq!(ZfsIoctlCmd::InheritProp.to_raw(), 0x5A2B);

    let buf: [u8; 8] = kani::any();
    if let Ok(s) = core::str::from_utf8(&buf) {
        if crate::validate_prop_name(s).is_ok() {
            assert!(!s.is_empty());
            assert!(s.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'_' | b':' | b'@' | b'.' | b'-')
            }));
        }
        if crate::validate_prop_value(s).is_ok() {
            assert!(!s.is_empty());
            assert!(s.bytes().all(|b| b != 0 && !b.is_ascii_control()));
        }
    }
}

#[kani::proof]
fn kani_create_destroy_header_and_discriminants() {
    // OpenZFS 2.4.5 include/sys/fs/zfs.h numeric constants ('Z' << 8 = 0x5A00).
    assert_eq!(ZfsIoctlCmd::Create.to_raw(), 0x5A17);
    assert_eq!(ZfsIoctlCmd::Destroy.to_raw(), 0x5A18);
    assert_eq!(ZfsIoctlCmd::from_raw(0x5A17), Ok(ZfsIoctlCmd::Create));
    assert_eq!(ZfsIoctlCmd::from_raw(0x5A18), Ok(ZfsIoctlCmd::Destroy));

    let is_create: bool = kani::any();
    let cmd = if is_create {
        ZfsIoctlCmd::Create
    } else {
        ZfsIoctlCmd::Destroy
    };
    let payload_len: u32 = kani::any();
    let hdr = ZfsIoctlHeader {
        magic: ZFS_IOCTL_MAGIC,
        version: ZFS_IOCTL_ABI_VERSION,
        cmd,
        flags: kani::any(),
        payload_len,
        seq: kani::any(),
    };
    let mut wire = [0u8; crate::ZFS_IOCTL_HEADER_SIZE];
    wire[0..4].copy_from_slice(&hdr.magic.to_le_bytes());
    wire[4..8].copy_from_slice(&hdr.version.to_le_bytes());
    wire[8..12].copy_from_slice(&hdr.cmd.to_raw().to_le_bytes());
    wire[12..16].copy_from_slice(&hdr.flags.to_le_bytes());
    wire[16..20].copy_from_slice(&hdr.payload_len.to_le_bytes());
    wire[20..24].copy_from_slice(&hdr.seq.to_le_bytes());

    if payload_len as usize <= crate::ZFS_IOCTL_MAX_PAYLOAD {
        let dec = ZfsIoctlHeader::decode(&wire).expect("valid header decodes");
        assert_eq!(dec, hdr);
        assert_eq!(
            ZfsIoctlHeader::decode(&wire[..wire.len() - 1]),
            Err(IoctlError::Truncated)
        );
        wire[0] ^= 1;
        assert!(ZfsIoctlHeader::decode(&wire).is_err());
    } else {
        assert_eq!(
            ZfsIoctlHeader::decode(&wire),
            Err(IoctlError::PayloadLengthMismatch)
        );
    }
}

#[kani::proof]
fn kani_snapshot_clone_promote_header_and_discriminants() {
    // OpenZFS 2.4.5 include/sys/fs/zfs.h numeric constants ('Z' << 8 = 0x5A00).
    assert_eq!(ZfsIoctlCmd::Promote.to_raw(), 0x5A22);
    assert_eq!(ZfsIoctlCmd::Snapshot.to_raw(), 0x5A23);
    assert_eq!(ZfsIoctlCmd::Clone.to_raw(), 0x5A42);
    assert_eq!(ZfsIoctlCmd::from_raw(0x5A22), Ok(ZfsIoctlCmd::Promote));
    assert_eq!(ZfsIoctlCmd::from_raw(0x5A23), Ok(ZfsIoctlCmd::Snapshot));
    assert_eq!(ZfsIoctlCmd::from_raw(0x5A42), Ok(ZfsIoctlCmd::Clone));

    let sel: u8 = kani::any();
    let cmd = match sel % 3 {
        0 => ZfsIoctlCmd::Snapshot,
        1 => ZfsIoctlCmd::Clone,
        _ => ZfsIoctlCmd::Promote,
    };
    let payload_len: u32 = kani::any();
    let hdr = ZfsIoctlHeader {
        magic: ZFS_IOCTL_MAGIC,
        version: ZFS_IOCTL_ABI_VERSION,
        cmd,
        flags: kani::any(),
        payload_len,
        seq: kani::any(),
    };
    let mut wire = [0u8; crate::ZFS_IOCTL_HEADER_SIZE];
    wire[0..4].copy_from_slice(&hdr.magic.to_le_bytes());
    wire[4..8].copy_from_slice(&hdr.version.to_le_bytes());
    wire[8..12].copy_from_slice(&hdr.cmd.to_raw().to_le_bytes());
    wire[12..16].copy_from_slice(&hdr.flags.to_le_bytes());
    wire[16..20].copy_from_slice(&hdr.payload_len.to_le_bytes());
    wire[20..24].copy_from_slice(&hdr.seq.to_le_bytes());

    if payload_len as usize <= crate::ZFS_IOCTL_MAX_PAYLOAD {
        let dec = ZfsIoctlHeader::decode(&wire).expect("valid header decodes");
        assert_eq!(dec, hdr);
        assert_eq!(
            ZfsIoctlHeader::decode(&wire[..wire.len() - 1]),
            Err(IoctlError::Truncated)
        );
        wire[0] ^= 1;
        assert!(ZfsIoctlHeader::decode(&wire).is_err());
    } else {
        assert_eq!(
            ZfsIoctlHeader::decode(&wire),
            Err(IoctlError::PayloadLengthMismatch)
        );
    }
}

#[kani::proof]
fn kani_hold_release_get_holds_header_and_discriminants() {
    // OpenZFS 2.4.5 include/sys/fs/zfs.h numeric constants ('Z' << 8 = 0x5A00).
    assert_eq!(ZfsIoctlCmd::Hold.to_raw(), 0x5A30);
    assert_eq!(ZfsIoctlCmd::Release.to_raw(), 0x5A31);
    assert_eq!(ZfsIoctlCmd::GetHolds.to_raw(), 0x5A32);
    assert_eq!(ZfsIoctlCmd::from_raw(0x5A30), Ok(ZfsIoctlCmd::Hold));
    assert_eq!(ZfsIoctlCmd::from_raw(0x5A31), Ok(ZfsIoctlCmd::Release));
    assert_eq!(ZfsIoctlCmd::from_raw(0x5A32), Ok(ZfsIoctlCmd::GetHolds));

    let sel: u8 = kani::any();
    let cmd = match sel % 3 {
        0 => ZfsIoctlCmd::Hold,
        1 => ZfsIoctlCmd::Release,
        _ => ZfsIoctlCmd::GetHolds,
    };
    let payload_len: u32 = kani::any();
    let hdr = ZfsIoctlHeader {
        magic: ZFS_IOCTL_MAGIC,
        version: ZFS_IOCTL_ABI_VERSION,
        cmd,
        flags: kani::any(),
        payload_len,
        seq: kani::any(),
    };
    let mut wire = [0u8; crate::ZFS_IOCTL_HEADER_SIZE];
    wire[0..4].copy_from_slice(&hdr.magic.to_le_bytes());
    wire[4..8].copy_from_slice(&hdr.version.to_le_bytes());
    wire[8..12].copy_from_slice(&hdr.cmd.to_raw().to_le_bytes());
    wire[12..16].copy_from_slice(&hdr.flags.to_le_bytes());
    wire[16..20].copy_from_slice(&hdr.payload_len.to_le_bytes());
    wire[20..24].copy_from_slice(&hdr.seq.to_le_bytes());

    if payload_len as usize <= crate::ZFS_IOCTL_MAX_PAYLOAD {
        let dec = ZfsIoctlHeader::decode(&wire).expect("valid header decodes");
        assert_eq!(dec, hdr);
        assert_eq!(
            ZfsIoctlHeader::decode(&wire[..wire.len() - 1]),
            Err(IoctlError::Truncated)
        );
        wire[0] ^= 1;
        assert!(ZfsIoctlHeader::decode(&wire).is_err());
    } else {
        assert_eq!(
            ZfsIoctlHeader::decode(&wire),
            Err(IoctlError::PayloadLengthMismatch)
        );
    }
}
