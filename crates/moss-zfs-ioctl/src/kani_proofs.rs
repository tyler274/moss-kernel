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
