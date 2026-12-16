//! Copy the musl test executable into a disposable Moss guest with procfs and devfs.
//! In that guest only: `MOSS_ZFS_DISPOSABLE_GUEST=1 ./dev_zfs_guest --ignored --test-threads=1`.
//! Optionally set `MOSS_ZFS_TEST_POOL` to an already mounted guest fixture for a positive lookup.

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::FileTypeExt;

use moss_zfs_ioctl::{
    DevZfsTransportCodec, PoolStatsReq, ReplyStatus, ZFS_IOCTL_HEADER_SIZE, ZfsIoctlCmd,
    ZfsIoctlReply, ZfsIoctlRequest,
};

#[test]
#[ignore = "requires an explicitly opted-in disposable Moss guest"]
fn live_dev_zfs_pool_stats() {
    assert_eq!(
        std::env::var("MOSS_ZFS_DISPOSABLE_GUEST").as_deref(),
        Ok("1")
    );
    // Confirm the Moss kernel before even looking up the device node. Moss stat
    // currently reports st_rdev = 0, so checking a Linux major is not sufficient.
    let mut magic = [0; 8];
    File::open("/proc/moss_trace")
        .unwrap()
        .read_exact(&mut magic)
        .unwrap();
    assert_eq!(&magic, b"MOSSTRC1");
    assert!(
        fs::symlink_metadata("/dev/zfs")
            .unwrap()
            .file_type()
            .is_char_device()
    );

    let open = || {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/zfs")
            .unwrap()
    };
    let mut first = open();
    let mut second = open();
    let pool = std::env::var("MOSS_ZFS_TEST_POOL").ok();
    let missing = "moss_m6m_absent_fixture";
    // Queue both requests before reading: each open must own its pending reply.
    for (file, name, seq) in [
        (&mut first, missing, 1),
        (&mut second, pool.as_deref().unwrap_or(missing), 2),
    ] {
        let req = ZfsIoctlRequest::PoolStats(PoolStatsReq {
            pool_name: name.into(),
        });
        let frame = DevZfsTransportCodec::encode_request(&req, seq, 0).unwrap();
        assert_eq!(file.write(&frame).unwrap(), frame.len());
    }
    for (file, seq) in [(&mut first, 1), (&mut second, 2)] {
        let mut buf = [0; ZfsIoctlReply::WIRE_SIZE];
        let (header, payload) = buf.split_at_mut(ZFS_IOCTL_HEADER_SIZE);
        file.read_exact(header).unwrap();
        file.read_exact(payload).unwrap();
        assert_eq!(file.read(&mut [0]).unwrap(), 0);
        let reply = DevZfsTransportCodec::decode_response(&buf).unwrap();
        assert_eq!((reply.cmd, reply.seq), (ZfsIoctlCmd::PoolStats, seq));
        assert_eq!(reply.checksum_errors, 0);
        if seq == 2 && pool.is_some() {
            assert_eq!(reply.status, ReplyStatus::Ok);
            assert!(reply.bytes > 0);
        } else {
            assert_eq!(reply.status, ReplyStatus::NotFound);
            assert_eq!((reply.txg, reply.bytes), (0, 0));
        }
    }
}
