//! Integration tests verifying `#[derive(Pod)]` defaults to `::libkernel_core`.

use libkernel_core::pod::{self, Pod};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Pod)]
struct DiskHeader {
    magic: u32,
    count: u16,
    flags: u16,
}

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Pod)]
struct SectorNo(u64);

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Pod)]
struct UnalignedRecord {
    tag: u8,
    id: u32,
    seq: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Pod)]
struct UnitStruct;

#[test]
fn derive_pod_default_crate_path_roundtrip() {
    let hdr = DiskHeader {
        magic: 0x4D4F_5353,
        count: 3,
        flags: 0x00A5,
    };
    let mut buf = [0u8; 8];
    assert_eq!(pod::write_to_bytes(&hdr, &mut buf), Some(()));
    assert_eq!(pod::from_bytes::<DiskHeader>(&buf), Some(hdr));

    let sec = SectorNo(0x1122_3344_5566_7788);
    assert_eq!(pod::from_bytes::<SectorNo>(pod::as_bytes(&sec)), Some(sec));

    let rec = UnalignedRecord {
        tag: 0x42,
        id: 0xCAFE_BABE,
        seq: 0x1337,
    };
    let mut rbuf = [0u8; 10];
    let rest = pod::write_to_prefix(&rec, &mut rbuf[1..]).expect("packed write fits");
    assert_eq!(rest.len(), 2);
    let (decoded, tail) = pod::read_from_prefix::<UnalignedRecord>(&rbuf[1..]).expect("decode");
    assert_eq!(tail.len(), 2);
    let (tag, id, seq) = (decoded.tag, decoded.id, decoded.seq);
    assert_eq!((tag, id, seq), (0x42, 0xCAFE_BABE, 0x1337));

    assert_eq!(pod::from_bytes::<UnitStruct>(&[]), Some(UnitStruct));
}
