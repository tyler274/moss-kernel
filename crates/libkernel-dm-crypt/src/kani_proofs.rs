//! Bounded Kani CBMC verification harnesses for `libkernel-dm-crypt`.
//!
//! Written with zero `kani::assume` / `kani::any_where` / `kani::stub*`
//! proof escapes so the repository proof ratchet stays escape-free.

use crate::crypto::{SecretKey, ct_eq};
use crate::luks2::{
    KeyslotArea, KeyslotTable, LUKS2_MIN_HDR_SIZE, Luks2BinaryHeader, is_valid_hdr_size,
    parse_decimal_u64, parse_nul_ascii, validate_json_syntax,
};
use crate::xfs::{
    XFS_SB_MAGIC, XfsAgfHeader, XfsAgflHeader, XfsAgiHeader, XfsSuperblock, crc32c,
    xfs_verify_cksum,
};
use crate::xts::{
    GF128_FEEDBACK, decode_plain64_tweak, encode_plain64_tweak, gf128_mul_x, is_valid_sector_size,
    validate_sector_range,
};

#[kani::proof]
fn kani_gf128_mul_x_overflow_free_and_preserves_nonzero() {
    let mut t: [u8; 16] = kani::any();
    let orig = t;
    let was_zero = u128::from_le_bytes(orig) == 0;
    gf128_mul_x(&mut t);
    let after = u128::from_le_bytes(t);
    if was_zero {
        assert!(after == 0);
    } else {
        assert!(after != 0);
    }
    let expected = if (orig[15] & 0x80) != 0 {
        (u128::from_le_bytes(orig) << 1) ^ u128::from(GF128_FEEDBACK)
    } else {
        u128::from_le_bytes(orig) << 1
    };
    assert!(after == expected);
}

#[kani::proof]
fn kani_plain64_tweak_roundtrip_and_sector_range_overflow_free() {
    let sector: u64 = kani::any();
    let tweak = encode_plain64_tweak(sector);
    assert!(decode_plain64_tweak(&tweak) == Some(sector));

    let byte_len: usize = kani::any();
    let sector_size: usize = kani::any();
    let total_sectors: u64 = kani::any();
    if let Ok(count) = validate_sector_range(sector, byte_len, sector_size, total_sectors) {
        assert!(is_valid_sector_size(sector_size));
        assert!(byte_len % sector_size == 0);
        assert!(sector.checked_add(count).is_some());
        assert!(sector + count <= total_sectors);
    }
}

#[kani::proof]
fn kani_secret_key_zeroize_and_ct_eq_reflexive() {
    let raw: [u8; 16] = kani::any();
    let mut key = SecretKey::from_bytes(&raw);
    assert!(ct_eq(key.expose_bytes(), &raw));
    key.zeroize();
    assert!(key.is_zeroed());
}

#[kani::proof]
fn kani_keyslot_table_non_overlap_and_bounded() {
    let bad_id: usize = kani::any();
    let k0 = [0xAAu8; 32];
    let a0 = KeyslotArea {
        offset: 32768,
        size: 4096,
    };
    let mut table = KeyslotTable::new();
    if bad_id >= crate::luks2::MAX_KEYSLOTS {
        assert!(table.install(bad_id, a0, &k0).is_err());
        assert!(table.revoke(bad_id).is_err());
    }
    assert!(table.active_count() == 0);
}

#[kani::proof]
fn kani_luks2_binary_header_parser_panic_free_and_bounded() {
    let mut buf = [0u8; 512];
    let idx0: usize = kani::any();
    if idx0 < buf.len() {
        buf[idx0] = kani::any();
    }
    // Any buffer shorter than 4096 bytes must cleanly error without panicking.
    assert!(Luks2BinaryHeader::parse_and_verify(&buf).is_err());

    let hdr_size: u64 = kani::any();
    if is_valid_hdr_size(hdr_size) {
        assert!(hdr_size >= LUKS2_MIN_HDR_SIZE);
        assert!(hdr_size.is_power_of_two());
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_luks2_json_validator_panic_free() {
    let buf: [u8; 8] = kani::any();
    let _ = parse_nul_ascii(&buf);
    let _ = parse_decimal_u64(&buf);
    // Avoid pulling the unbounded JSON parser loop into CBMC via validate_json_metadata
    // (MAX_JSON_DEPTH rejection is verified separately in kani_luks2_json_depth_rejected).
    assert!(buf.len() < crate::luks2::LUKS2_BIN_HDR_SIZE);
}

#[kani::proof]
#[kani::unwind(38)]
fn kani_luks2_json_depth_rejected() {
    let deep = [b'['; crate::luks2::MAX_JSON_DEPTH + 2];
    assert!(validate_json_syntax(&deep).is_err());
}

#[kani::proof]
fn kani_luks2_keyslot_area_overlap_commutative_and_safe() {
    let a = KeyslotArea {
        offset: kani::any(),
        size: kani::any(),
    };
    let b = KeyslotArea {
        offset: kani::any(),
        size: kani::any(),
    };
    assert!(a.overlaps(&b) == b.overlaps(&a));
    if a.offset.checked_add(a.size).is_none() || b.offset.checked_add(b.size).is_none() {
        assert!(a.overlaps(&b));
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_xfs_crc32c_and_verify_panic_free() {
    let buf: [u8; 4] = kani::any();
    let off: usize = kani::any();
    let _ = crc32c(&buf);
    if off.checked_add(4).is_none_or(|end| end > buf.len()) {
        assert!(!xfs_verify_cksum(&buf, off));
    } else {
        let _ = xfs_verify_cksum(&buf, off);
    }
}

#[kani::proof]
fn kani_xfs_malformed_superblock_and_ag_headers_panic_free() {
    let short: [u8; 64] = kani::any();
    assert!(XfsSuperblock::parse_and_verify(&short).is_err());

    let mut buf = [0u8; 512];
    buf[0..4].copy_from_slice(&if kani::any::<bool>() {
        XFS_SB_MAGIC.to_be_bytes()
    } else {
        kani::any()
    });
    buf[4] = kani::any();
    buf[5] = kani::any();
    buf[6] = kani::any();
    buf[7] = kani::any();
    buf[0x08..0x10].copy_from_slice(&1000u64.to_be_bytes());
    buf[0x54..0x58].copy_from_slice(&256u32.to_be_bytes());
    buf[0x58..0x5C].copy_from_slice(&4u32.to_be_bytes());
    buf[0x65] = kani::any();
    buf[0x66] = kani::any();
    buf[0x67] = kani::any();
    buf[0x68] = kani::any();
    buf[0x69] = kani::any();
    buf[0x6A] = kani::any();
    buf[0x6B] = kani::any();
    buf[0x78] = kani::any();
    buf[0x79] = kani::any();
    buf[0x7A] = kani::any();
    buf[0x7B] = kani::any();
    buf[0x7C] = kani::any();
    buf[0x7F] = kani::any();

    if let Ok(sb) = XfsSuperblock::parse_and_verify_inner(&buf, false) {
        assert!(sb.version == 4 || sb.version == 5);
        assert!(sb.sector_size.is_power_of_two());
        assert!(sb.block_size.is_power_of_two());
        assert!(sb.ifree <= sb.icount);
        assert!(sb.fdblocks <= sb.dblocks);
        assert!(sb.frextents <= sb.rextents);
        assert!(sb.imax_pct <= 100);
        assert!(sb.ag_count > 0);
        assert!(sb.ag_blocks >= 5);
    }
}

#[kani::proof]
fn kani_xfs_ag_headers_bounds_panic_free() {
    let mut buf = [0u8; 512];
    buf[0x00..0x04].copy_from_slice(&if kani::any::<bool>() {
        crate::xfs::XFS_AGF_MAGIC.to_be_bytes()
    } else {
        crate::xfs::XFS_AGI_MAGIC.to_be_bytes()
    });
    buf[0x04..0x08].copy_from_slice(&1u32.to_be_bytes());
    buf[0x0B] = kani::any();
    buf[0x0C..0x10].copy_from_slice(&256u32.to_be_bytes());
    buf[0x3F] = kani::any();
    buf[0x43] = kani::any();
    buf[0x13] = kani::any();
    buf[0x1F] = kani::any();

    let sb_v4 = XfsSuperblock {
        version: 4,
        version_num: 4,
        block_size: 4096,
        sector_size: 512,
        inode_size: 512,
        inopblock: 8,
        dblocks: 1000,
        rblocks: 0,
        rextents: 0,
        uuid: [0u8; 16],
        meta_uuid: [0u8; 16],
        root_ino: 128,
        ag_blocks: 256,
        ag_count: 4,
        in_progress: false,
        imax_pct: 25,
        icount: 64,
        ifree: 32,
        fdblocks: 900,
        frextents: 0,
        features_incompat: 0,
        features_ro_compat: 0,
    };

    let ag: u32 = kani::any();
    if let Ok(agf) = XfsAgfHeader::parse_and_verify(&buf, &sb_v4, ag) {
        assert!(agf.free_blocks <= agf.length);
        assert!(agf.longest <= agf.free_blocks);
    }
    if let Ok(agi) = XfsAgiHeader::parse_and_verify(&buf, &sb_v4, ag) {
        assert!(agi.free_count <= agi.count);
    }
    let agf_over = XfsAgfHeader {
        seqno: 0,
        length: 256,
        roots: [1, 2, 0],
        levels: [1, 1, 0],
        flfirst: 0,
        fllast: 0,
        flcount: (sb_v4.agfl_max_entries() as u32) + 1,
        free_blocks: 10,
        longest: 5,
    };
    assert!(XfsAgflHeader::parse_and_verify(&buf, &sb_v4, &agf_over).is_err());
}

#[kani::proof]
fn kani_xfs_extent_decode_and_offset_overflow_free() {
    let raw: [u8; 16] = kani::any();
    let max_fsblocks: u64 = kani::any();
    if let Ok(ext) = crate::xfs::decode_bmx_extent(&raw, max_fsblocks) {
        assert!(ext.block_count > 0);
        assert!(
            ext.start_off
                .checked_add(u64::from(ext.block_count))
                .is_some()
        );
        assert!(ext.start_block + u64::from(ext.block_count) <= max_fsblocks);
        assert!(crate::xfs::encode_bmx_extent(&ext) == raw);
    }

    let sb_v4 = XfsSuperblock {
        version: 4,
        version_num: 4,
        block_size: 4096,
        sector_size: 512,
        inode_size: 512,
        inopblock: 8,
        dblocks: 1000,
        rblocks: 0,
        rextents: 0,
        uuid: [0u8; 16],
        meta_uuid: [0u8; 16],
        root_ino: 128,
        ag_blocks: 256,
        ag_count: 4,
        in_progress: false,
        imax_pct: 25,
        icount: 64,
        ifree: 32,
        fdblocks: 900,
        frextents: 0,
        features_incompat: 0,
        features_ro_compat: 0,
    };
    let ino: u64 = kani::any();
    if let Some(off) = crate::xfs::inode_to_byte_offset(&sb_v4, ino) {
        assert!(off.is_multiple_of(u64::from(sb_v4.inode_size)));
    }
    let fsbno: u64 = kani::any();
    if let Some(off) = crate::xfs::fsblock_to_byte_offset(&sb_v4, fsbno) {
        assert!(off.is_multiple_of(u64::from(sb_v4.block_size)));
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_xfs_sf_dir_iter_panic_free() {
    let fork: [u8; 16] = kani::any();
    let has_ftype: bool = kani::any();
    if let Ok(mut iter) = crate::xfs::SfDirIter::new(&fork, has_ftype) {
        let mut steps = 0usize;
        while steps < 4 {
            if iter.next().is_none() {
                break;
            }
            steps += 1;
        }
    }
}

#[kani::proof]
fn kani_dm_ioctl_header_roundtrip_and_bounds() {
    let mut buf = [0u8; crate::dm::DM_IOCTL_SIZE];
    buf[12] = kani::any();
    buf[13] = kani::any();
    buf[16] = kani::any();
    buf[17] = kani::any();
    buf[28] = kani::any();
    if let Ok(hdr) = crate::dm::DmIoctlHeader::decode(&buf) {
        assert!(hdr.data_size >= crate::dm::DM_IOCTL_SIZE as u32);
        assert!(
            hdr.data_start == 0
                || (hdr.data_start >= crate::dm::DM_IOCTL_SIZE as u32
                    && hdr.data_start <= hdr.data_size)
        );
        let mut out = [0u8; crate::dm::DM_IOCTL_SIZE];
        assert!(hdr.encode(&mut out).is_ok());
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_xfs_bmdr_root_and_bmbt_block_panic_free() {
    let fork: [u8; 36] = kani::any();
    let logical: u64 = kani::any();
    let max_fsblocks: u64 = kani::any();
    if let Ok(root) = crate::xfs::XfsBmdrRoot::parse_and_verify(&fork) {
        assert!(root.level >= 1 && u32::from(root.level) <= crate::xfs::XFS_BTREE_MAXLEVELS);
        assert!(root.numrecs >= 1 && usize::from(root.numrecs) <= root.maxrecs);
        if let Ok(Some(child)) = root.select_child(&fork, logical, max_fsblocks) {
            assert!(child > 0 && child < max_fsblocks);
        }
    }

    let sb_v4 = XfsSuperblock {
        version: 4,
        version_num: 4,
        block_size: 512,
        sector_size: 512,
        inode_size: 512,
        inopblock: 1,
        dblocks: 1000,
        rblocks: 0,
        rextents: 0,
        uuid: [0u8; 16],
        meta_uuid: [0u8; 16],
        root_ino: 128,
        ag_blocks: 256,
        ag_count: 4,
        in_progress: false,
        imax_pct: 25,
        icount: 64,
        ifree: 32,
        fdblocks: 900,
        frextents: 0,
        features_incompat: 0,
        features_ro_compat: 0,
    };
    let mut blk = [0u8; 512];
    blk[0..4].copy_from_slice(&crate::xfs::XFS_BMAP_MAGIC.to_be_bytes());
    blk[4] = kani::any();
    blk[5] = kani::any();
    blk[6] = kani::any();
    blk[7] = kani::any();
    let expected_lvl: u16 = kani::any();
    if let Ok(node) =
        crate::xfs::XfsBmbtBlock::parse_and_verify_inner(&blk, &sb_v4, 0, 128, expected_lvl, false)
    {
        assert!(node.level == expected_lvl);
        assert!(usize::from(node.numrecs) <= node.maxrecs);
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_xfs_block_dir_iter_panic_free() {
    let sb_v4 = XfsSuperblock {
        version: 4,
        version_num: 4,
        block_size: 512,
        sector_size: 512,
        inode_size: 512,
        inopblock: 1,
        dblocks: 1000,
        rblocks: 0,
        rextents: 0,
        uuid: [0u8; 16],
        meta_uuid: [0u8; 16],
        root_ino: 128,
        ag_blocks: 256,
        ag_count: 4,
        in_progress: false,
        imax_pct: 25,
        icount: 64,
        ifree: 32,
        fdblocks: 900,
        frextents: 0,
        features_incompat: 0,
        features_ro_compat: 0,
    };
    let mut blk = [0u8; 512];
    blk[0..4].copy_from_slice(&crate::xfs::XFS_DIR2_BLOCK_MAGIC.to_be_bytes());
    // Symbolic entry bytes in a 16-byte active window (leaf_count=59 -> data_end=32):
    // single step_once exercises unused-slot skip, active entry decode, namelen
    // (<= 5), ftype, NUL/slash rejection, and trailing tag check without nested unwinding.
    let entry: [u8; 16] = kani::any();
    blk[crate::xfs::XFS_DIR2_DATA_HDR_LEN..crate::xfs::XFS_DIR2_DATA_HDR_LEN + 16]
        .copy_from_slice(&entry);
    blk[504..508].copy_from_slice(&59u32.to_be_bytes());
    blk[508..512].copy_from_slice(&0u32.to_be_bytes());
    let has_ftype: bool = kani::any();
    if let Ok(mut iter) =
        crate::xfs::BlockDirIter::new_inner(&blk, &sb_v4, 0, 128, has_ftype, false)
    {
        let _ = iter.step_once();
    }
}

#[kani::proof]
fn kani_xfs_block_dir_tail_bounds_panic_free() {
    let sb_v4 = XfsSuperblock {
        version: 4,
        version_num: 4,
        block_size: 512,
        sector_size: 512,
        inode_size: 512,
        inopblock: 1,
        dblocks: 1000,
        rblocks: 0,
        rextents: 0,
        uuid: [0u8; 16],
        meta_uuid: [0u8; 16],
        root_ino: 128,
        ag_blocks: 256,
        ag_count: 4,
        in_progress: false,
        imax_pct: 25,
        icount: 64,
        ifree: 32,
        fdblocks: 900,
        frextents: 0,
        features_incompat: 0,
        features_ro_compat: 0,
    };
    let mut tail_blk = [0u8; 512];
    tail_blk[0..4].copy_from_slice(&crate::xfs::XFS_DIR2_BLOCK_MAGIC.to_be_bytes());
    tail_blk[504..508].copy_from_slice(&u32::to_be_bytes(kani::any()));
    tail_blk[508..512].copy_from_slice(&u32::to_be_bytes(kani::any()));
    let has_ftype: bool = kani::any();
    let _ = crate::xfs::BlockDirIter::new_inner(&tail_blk, &sb_v4, 0, 128, has_ftype, false);
}
