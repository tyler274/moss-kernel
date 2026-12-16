//! Shared minimal OpenZFS pool image builder for host unit/proptest/crash-chaos tests.
//!
//! Uses only public `moss_zfs` APIs (`NvList`, `DnodePhys`, `Blkptr`, `Uberblock`,
//! `encode_micro_zap`, `encode_fat_zap`, `encode_sm1`, `format_vdev_phys`, etc.) so it
//! works seamlessly both from unit tests inside `src/` and integration tests under `tests/`,
//! without depending on external OpenZFS binaries or `/tmp` fixture files.

use super::zfs_root::blkptr::DMU_OT_DNODE;
use super::zfs_root::dmu::encode_micro_zap;
use super::zfs_root::label::{VDEV_PHYS_OFFSET, VDEV_UBERBLOCK_RING_OFFSET, format_vdev_phys};
use super::zfs_root::{
    Blkptr, ChecksumAlgorithm, CompressionAlgo, DnodePhys, Dva, Endianness, FatZapValue, NvList,
    NvValue, S_IFDIR, SA_MAGIC, SPA_VERSION_FEATURES, SpaceMapOp, UBERBLOCK_MAGIC, Uberblock,
    VDEV_LABEL_START_SIZE, VDEV_LABELS, compute_block_checksum, encode_fat_zap, encode_sm_debug,
    encode_sm1, uberblock_size_for_ashift, vdev_label_offset,
};

const POOL_SIZE: usize = 8 * 1024 * 1024;
const ASHIFT: u64 = 12;
const BLK_SZ: usize = 4096;
const METASLAB_SHIFT: u64 = 20; // 1 MiB
const METASLAB_COUNT: usize = 3; // 3 MiB usable pool space (4 MiB start + 3 MiB + 512 KiB end < 8 MiB)
const ASIZE: u64 = (METASLAB_COUNT as u64) << METASLAB_SHIFT;
const INIT_TXG: u64 = 4;

const DMU_OT_OBJECT_DIRECTORY: u8 = 1;
const DMU_OT_OBJECT_ARRAY: u8 = 2;
const DMU_OT_SPACE_MAP_HEADER: u8 = 5;
const DMU_OT_SPACE_MAP: u8 = 6;
const DMU_OT_OBJSET: u8 = 11;
const DMU_OT_DSL_DIR: u8 = 12;
const DMU_OT_DSL_DIR_CHILD_MAP: u8 = 13;
const DMU_OT_DSL_DATASET_SNAP_MAP: u8 = 14;
const DMU_OT_DSL_PROPS: u8 = 15;
const DMU_OT_DSL_DATASET: u8 = 16;
const DMU_OT_DIRECTORY_CONTENTS: u8 = 20;
const DMU_OT_MASTER_NODE: u8 = 21;
const DMU_OT_SA: u8 = 44;
const DMU_OT_SA_MASTER_NODE: u8 = 45;
const DMU_OT_SA_ATTR_REGISTRATION: u8 = 46;
const DMU_OT_SA_ATTR_LAYOUTS: u8 = 47;
const DMU_OT_DEADLIST: u8 = 50;
const DNODE_FLAG_USED_BYTES: u8 = 1 << 0;

struct PoolBuilder {
    img: Vec<u8>,
    next_rel_off: u64,
    endian: Endianness,
}

impl PoolBuilder {
    fn new() -> Self {
        Self {
            img: vec![0u8; POOL_SIZE],
            next_rel_off: 0,
            endian: Endianness::Little,
        }
    }

    fn alloc_blocks(&mut self, len: usize) -> u64 {
        assert_eq!(len % BLK_SZ, 0);
        let rel = self.next_rel_off;
        self.next_rel_off += len as u64;
        assert!(
            self.next_rel_off <= (1u64 << METASLAB_SHIFT),
            "synthetic bootstrap allocations must stay inside metaslab 0"
        );
        rel
    }

    fn write_block_at(
        &mut self,
        rel_off: u64,
        data: &[u8],
        otype: u8,
        level: u8,
        fill: u64,
    ) -> Blkptr {
        let phys = (VDEV_LABEL_START_SIZE + rel_off) as usize;
        self.img[phys..phys + data.len()].copy_from_slice(data);
        let cksum = compute_block_checksum(ChecksumAlgorithm::Fletcher4, self.endian, data, None)
            .expect("fletcher4 checksum");
        let sz = data.len() as u64;
        let mut bp = Blkptr::zero();
        bp.dva[0] = Dva::from_fields(0, rel_off, sz, false);
        bp.prop = Blkptr::pack_prop(
            sz,
            sz,
            CompressionAlgo::Off,
            ChecksumAlgorithm::Fletcher4,
            otype,
            level,
            false,
            false,
            self.endian,
        );
        bp.birth_word = [0, INIT_TXG];
        bp.fill = fill;
        bp.cksum = cksum;
        bp
    }

    fn alloc_and_write(&mut self, data: &[u8], otype: u8, level: u8, fill: u64) -> Blkptr {
        let padded_len = data.len().max(BLK_SZ).next_multiple_of(BLK_SZ);
        let rel = self.alloc_blocks(padded_len);
        // Zero-pad only if caller gave < 4 KiB; note BP lsize/psize is data.len() when >= 512.
        let phys = (VDEV_LABEL_START_SIZE + rel) as usize;
        self.img[phys..phys + data.len()].copy_from_slice(data);
        let cksum = compute_block_checksum(ChecksumAlgorithm::Fletcher4, self.endian, data, None)
            .expect("fletcher4 checksum");
        let sz = data.len() as u64;
        let asz = sz.next_multiple_of(1u64 << ASHIFT);
        let mut bp = Blkptr::zero();
        bp.dva[0] = Dva::from_fields(0, rel, asz, false);
        bp.prop = Blkptr::pack_prop(
            sz,
            sz,
            CompressionAlgo::Off,
            ChecksumAlgorithm::Fletcher4,
            otype,
            level,
            false,
            false,
            self.endian,
        );
        bp.birth_word = [0, INIT_TXG];
        bp.fill = fill;
        bp.cksum = cksum;
        bp
    }
}

fn make_zap_dn(otype: u8, bp: Blkptr, blk_sz: usize, endian: Endianness) -> DnodePhys {
    DnodePhys {
        dn_type: otype,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 1,
        dn_bonustype: 0,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: (blk_sz / 512) as u16,
        dn_bonuslen: 0,
        dn_extra_slots: 0,
        dn_maxblkid: 0,
        dn_used: bp.dva[0].asize(),
        blkptrs: vec![bp],
        bonus: Vec::new(),
        spill_bp: None,
        endian,
    }
}

fn make_root_dir_sa_bonus(endian: Endianness) -> Vec<u8> {
    // SA header (8B): layout 2, hdr_size = 8 bytes (1 word) -> (1 << 10) | 2 = 0x0402.
    // Followed by 7 u64 attrs (56B) + 4 [u64; 2] attrs (64B) = 128B total.
    let mut bonus = vec![0u8; 128];
    let magic_bytes = match endian {
        Endianness::Little => SA_MAGIC.to_le_bytes(),
        Endianness::Big => SA_MAGIC.to_be_bytes(),
    };
    let layout_info: u16 = (1 << 10) | 2;
    let info_bytes = match endian {
        Endianness::Little => layout_info.to_le_bytes(),
        Endianness::Big => layout_info.to_be_bytes(),
    };
    bonus[0..4].copy_from_slice(&magic_bytes);
    bonus[4..6].copy_from_slice(&info_bytes);

    let mode = u64::from(S_IFDIR | 0o755);
    bonus[8..16].copy_from_slice(&endian.write_u64(mode)); // ZPL_MODE
    bonus[16..24].copy_from_slice(&endian.write_u64(2)); // ZPL_SIZE
    bonus[24..32].copy_from_slice(&endian.write_u64(2)); // ZPL_LINKS
    // uid=0, gid=0
    bonus[48..56].copy_from_slice(&endian.write_u64(3)); // ZPL_PARENT (root dir is obj 3)
    bonus[56..64].copy_from_slice(&endian.write_u64(INIT_TXG)); // ZPL_GEN
    let ts = 1_700_000_000u64;
    for off in [64usize, 80, 96, 112] {
        bonus[off..off + 8].copy_from_slice(&endian.write_u64(ts));
    }
    bonus
}

fn build_sa_attr_zap_blocks(endian: Endianness) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let attr_defs: [(&str, u16, u16); 11] = [
        ("ZPL_MODE", 0, 8),
        ("ZPL_SIZE", 1, 8),
        ("ZPL_LINKS", 2, 8),
        ("ZPL_UID", 3, 8),
        ("ZPL_GID", 4, 8),
        ("ZPL_PARENT", 5, 8),
        ("ZPL_GEN", 6, 8),
        ("ZPL_ATIME", 7, 16),
        ("ZPL_MTIME", 8, 16),
        ("ZPL_CTIME", 9, 16),
        ("ZPL_CRTIME", 10, 16),
    ];
    let mut reg_pairs: Vec<(&str, u64)> = Vec::with_capacity(attr_defs.len());
    for &(name, num, len) in &attr_defs {
        let encoded = (u64::from(len) << 24) | u64::from(num);
        reg_pairs.push((name, encoded));
    }
    let reg_blk = encode_micro_zap(&reg_pairs, 0x5a46_5301, 4096, endian).expect("reg zap");
    let mut layout_bytes = Vec::with_capacity(22);
    for id in 0u16..11u16 {
        layout_bytes.extend_from_slice(&id.to_be_bytes());
    }
    let (lay_hdr, mut lay_leaf) = encode_fat_zap(
        &[("2", FatZapValue::Bytes(&layout_bytes))],
        0x5a46_5302,
        1024,
        endian,
    )
    .expect("layouts fatzap");
    // Patch the single entry (chunk 0 at chunks_offset = 112 for 1024B leaf) from
    // `int_size = 1, num_ints = 22` to `int_size = 2, num_ints = 11` so `as_u16_vec` succeeds.
    let eoff = 112usize;
    lay_leaf[eoff + 1] = 2;
    let num_ints = match endian {
        Endianness::Little => 11u16.to_le_bytes(),
        Endianness::Big => 11u16.to_be_bytes(),
    };
    lay_leaf[eoff + 10..eoff + 12].copy_from_slice(&num_ints);
    (reg_blk, lay_hdr, lay_leaf)
}

/// Build a self-contained, 100% valid 16 MiB OpenZFS pool image containing dataset `"testpool"`.
pub fn build_minimal_synthetic_pool() -> Vec<u8> {
    let mut b = PoolBuilder::new();
    let e = b.endian;

    // -----------------------------------------------------------------------
    // 1. Build dataset "testpool" objects (1..=5) and dataset objset_phys_t
    // -----------------------------------------------------------------------
    let (reg_blk, lay_hdr, lay_leaf) = build_sa_attr_zap_blocks(e);
    let reg_bp = b.alloc_and_write(&reg_blk, DMU_OT_SA_ATTR_REGISTRATION, 0, 1);
    let lay_bp0 = b.alloc_and_write(&lay_hdr, DMU_OT_SA_ATTR_LAYOUTS, 0, 1);
    let lay_bp1 = b.alloc_and_write(&lay_leaf, DMU_OT_SA_ATTR_LAYOUTS, 0, 1);

    let sa_master_blk = encode_micro_zap(&[("REGISTRY", 4), ("LAYOUTS", 5)], 0x5a46_5303, 512, e)
        .expect("sa master");
    let sa_master_bp = b.alloc_and_write(&sa_master_blk, DMU_OT_SA_MASTER_NODE, 0, 1);

    let master_blk = encode_micro_zap(&[("SA_ATTRS", 2), ("ROOT", 3)], 0x5a46_5304, 512, e)
        .expect("master node");
    let master_bp = b.alloc_and_write(&master_blk, DMU_OT_MASTER_NODE, 0, 1);

    let root_dir_blk = encode_micro_zap(&[], 0x5a46_5305, 512, e).expect("root dir");
    let root_dir_bp = b.alloc_and_write(&root_dir_blk, DMU_OT_DIRECTORY_CONTENTS, 0, 1);

    let mut ds_dnodes0 = vec![0u8; 16384];
    let ds_dnodes1 = vec![0u8; 16384];
    let write_dn = |buf: &mut [u8], idx: usize, dn: &DnodePhys| {
        dn.write_to(&mut buf[idx * 512..(idx + 1) * 512])
            .expect("write dnode");
    };
    write_dn(
        &mut ds_dnodes0,
        1,
        &make_zap_dn(DMU_OT_MASTER_NODE, master_bp, 512, e),
    );
    write_dn(
        &mut ds_dnodes0,
        2,
        &make_zap_dn(DMU_OT_SA_MASTER_NODE, sa_master_bp, 512, e),
    );
    let root_dir_dn = DnodePhys {
        dn_type: DMU_OT_DIRECTORY_CONTENTS,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 1,
        dn_bonustype: DMU_OT_SA,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: 1,
        dn_bonuslen: 128,
        dn_extra_slots: 0,
        dn_maxblkid: 0,
        dn_used: root_dir_bp.dva[0].asize(),
        blkptrs: vec![root_dir_bp],
        bonus: make_root_dir_sa_bonus(e),
        spill_bp: None,
        endian: e,
    };
    write_dn(&mut ds_dnodes0, 3, &root_dir_dn);
    write_dn(
        &mut ds_dnodes0,
        4,
        &make_zap_dn(DMU_OT_SA_ATTR_REGISTRATION, reg_bp, 4096, e),
    );
    let mut lay_dn = make_zap_dn(DMU_OT_SA_ATTR_LAYOUTS, lay_bp0, 1024, e);
    lay_dn.dn_maxblkid = 1;
    lay_dn.blkptrs = vec![lay_bp0, lay_bp1];
    lay_dn.dn_nblkptr = 2;
    lay_dn.dn_used = lay_bp0.dva[0].asize() + lay_bp1.dva[0].asize();
    write_dn(&mut ds_dnodes0, 5, &lay_dn);

    let ds_meta_bp0 = b.alloc_and_write(&ds_dnodes0, DMU_OT_DNODE, 0, 5);
    let ds_meta_bp1 = b.alloc_and_write(&ds_dnodes1, DMU_OT_DNODE, 0, 0);
    let ds_meta_dn = DnodePhys {
        dn_type: DMU_OT_DNODE,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 2,
        dn_bonustype: 0,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: (16384 / 512) as u16,
        dn_bonuslen: 0,
        dn_extra_slots: 0,
        dn_maxblkid: 1,
        dn_used: ds_meta_bp0.dva[0].asize() + ds_meta_bp1.dva[0].asize(),
        blkptrs: vec![ds_meta_bp0, ds_meta_bp1],
        bonus: Vec::new(),
        spill_bp: None,
        endian: e,
    };
    let mut ds_objset = vec![0u8; 4096];
    ds_meta_dn.write_to(&mut ds_objset[..512]).expect("ds meta");
    ds_objset[704..712].copy_from_slice(&e.write_u64(2)); // DMU_OST_ZFS = 2
    let ds_bp = b.alloc_and_write(&ds_objset, DMU_OT_OBJSET, 0, 1);

    // -----------------------------------------------------------------------
    // 2. Build MOS objects:
    //    1 = DMU_POOL_DIRECTORY_OBJECT ("root_dataset" -> 2)
    //    2 = root dsl_dir (head=3, child_dir=4, props=7)
    //    3 = root dsl_dataset ("testpool", snapnames=8, deadlist=9, ds_bp)
    //    4 = root child_dir_zapobj (empty)
    //    5 = metaslab_array ([10, 11, 12, 13])
    //    7 = root props_zapobj (empty)
    //    8 = root snapnames_zapobj (empty)
    //    9 = root deadlist (empty microZAP)
    //    10..=13 = metaslab 0..3 space map objects (initialized empty; ms 0 filled last!)
    // -----------------------------------------------------------------------
    let obj_dir_blk = encode_micro_zap(
        &[("root_dataset", 2), ("empty_bpobj", 14)],
        0x5a46_5311,
        512,
        e,
    )
    .unwrap();
    let obj_dir_bp = b.alloc_and_write(&obj_dir_blk, DMU_OT_OBJECT_DIRECTORY, 0, 1);

    let child_dir_blk = encode_micro_zap(&[], 0x5a46_5312, 512, e).unwrap();
    let child_dir_bp = b.alloc_and_write(&child_dir_blk, DMU_OT_DSL_DIR_CHILD_MAP, 0, 1);

    let props_blk = encode_micro_zap(&[], 0x5a46_5313, 512, e).unwrap();
    let props_bp = b.alloc_and_write(&props_blk, DMU_OT_DSL_PROPS, 0, 1);

    let snap_blk = encode_micro_zap(&[], 0x5a46_5314, 512, e).unwrap();
    let snap_bp = b.alloc_and_write(&snap_blk, DMU_OT_DSL_DATASET_SNAP_MAP, 0, 1);

    let deadlist_blk = encode_micro_zap(&[], 0x5a46_5315, 512, e).unwrap();
    let deadlist_bp = b.alloc_and_write(&deadlist_blk, DMU_OT_DEADLIST, 0, 1);

    let mut ms_arr_blk = vec![0u8; 512];
    for i in 0..METASLAB_COUNT {
        let sm_obj = 10u64 + i as u64;
        ms_arr_blk[i * 8..(i + 1) * 8].copy_from_slice(&e.write_u64(sm_obj));
    }
    let ms_arr_bp = b.alloc_and_write(&ms_arr_blk, DMU_OT_OBJECT_ARRAY, 0, 1);

    // Reserve exact 4 KiB blocks for sm10..sm13, MOS meta_dnode (16 KiB = 32 dnodes -> 14 used),
    // and MOS objset (4 KiB). Nothing allocates after `mos_objset_rel`, so we know the exact
    // allocated byte span `[0 .. b.next_rel_off)` for metaslab 0's space map!
    let sm0_rel = b.alloc_blocks(BLK_SZ);
    let mos_dnodes0_rel = b.alloc_blocks(16384);
    let mos_dnodes1_rel = b.alloc_blocks(16384);
    let mos_dnodes2_rel = b.alloc_blocks(16384);
    let mos_objset_rel = b.alloc_blocks(BLK_SZ);
    let total_bootstrap_bytes = b.next_rel_off;

    // Encode metaslab 0 space map with [SM_DEBUG(txg=4), SM1(Alloc, 0, blocks)].
    let blocks = total_bootstrap_bytes >> ASHIFT;
    let dbg_w = encode_sm_debug(2, 1, INIT_TXG);
    let alloc_w = encode_sm1(SpaceMapOp::Alloc, 0, blocks).expect("sm1 alloc");
    let mut sm0_blk = vec![0u8; BLK_SZ];
    sm0_blk[0..8].copy_from_slice(&e.write_u64(dbg_w));
    sm0_blk[8..16].copy_from_slice(&e.write_u64(alloc_w));
    let sm0_bp = b.write_block_at(sm0_rel, &sm0_blk, DMU_OT_SPACE_MAP, 0, 1);

    let mut mos_dnodes = vec![0u8; 16384];
    write_dn(
        &mut mos_dnodes,
        1,
        &make_zap_dn(DMU_OT_OBJECT_DIRECTORY, obj_dir_bp, 512, e),
    );

    let mut ddir_bonus = vec![0u8; 256];
    ddir_bonus[0..8].copy_from_slice(&e.write_u64(1_700_000_000)); // creation_time
    ddir_bonus[8..16].copy_from_slice(&e.write_u64(3)); // head_dataset_obj = 3
    ddir_bonus[32..40].copy_from_slice(&e.write_u64(4)); // child_dir_zapobj = 4
    ddir_bonus[80..88].copy_from_slice(&e.write_u64(7)); // props_zapobj = 7
    let ddir_dn = DnodePhys {
        dn_type: DMU_OT_DSL_DIR,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 1,
        dn_bonustype: DMU_OT_DSL_DIR,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: 1,
        dn_bonuslen: 256,
        dn_extra_slots: 0,
        dn_maxblkid: 0,
        dn_used: 0,
        blkptrs: vec![Blkptr::zero()],
        bonus: ddir_bonus,
        spill_bp: None,
        endian: e,
    };
    write_dn(&mut mos_dnodes, 2, &ddir_dn);

    let mut dset_bonus = vec![0u8; 320];
    dset_bonus[0..8].copy_from_slice(&e.write_u64(2)); // dir_obj = 2
    dset_bonus[32..40].copy_from_slice(&e.write_u64(8)); // snapnames_zapobj = 8
    dset_bonus[48..56].copy_from_slice(&e.write_u64(1_700_000_000)); // creation_time
    dset_bonus[56..64].copy_from_slice(&e.write_u64(INIT_TXG)); // creation_txg
    dset_bonus[64..72].copy_from_slice(&e.write_u64(9)); // deadlist_obj = 9
    dset_bonus[104..112].copy_from_slice(&e.write_u64(0x1234_5678_0000_0001)); // fsid_guid
    dset_bonus[112..120].copy_from_slice(&e.write_u64(0x1234_5678_0000_0002)); // guid
    dset_bonus[128..256].copy_from_slice(&ds_bp.to_bytes(e));
    let dset_dn = DnodePhys {
        dn_type: DMU_OT_DSL_DATASET,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 1,
        dn_bonustype: DMU_OT_DSL_DATASET,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: 1,
        dn_bonuslen: 320,
        dn_extra_slots: 0,
        dn_maxblkid: 0,
        dn_used: 0,
        blkptrs: vec![Blkptr::zero()],
        bonus: dset_bonus,
        spill_bp: None,
        endian: e,
    };
    write_dn(&mut mos_dnodes, 3, &dset_dn);
    write_dn(
        &mut mos_dnodes,
        4,
        &make_zap_dn(DMU_OT_DSL_DIR_CHILD_MAP, child_dir_bp, 512, e),
    );
    write_dn(
        &mut mos_dnodes,
        5,
        &make_zap_dn(DMU_OT_OBJECT_ARRAY, ms_arr_bp, 512, e),
    );
    write_dn(
        &mut mos_dnodes,
        7,
        &make_zap_dn(DMU_OT_DSL_PROPS, props_bp, 512, e),
    );
    write_dn(
        &mut mos_dnodes,
        8,
        &make_zap_dn(DMU_OT_DSL_DATASET_SNAP_MAP, snap_bp, 512, e),
    );
    write_dn(
        &mut mos_dnodes,
        9,
        &make_zap_dn(DMU_OT_DEADLIST, deadlist_bp, 512, e),
    );

    // Space map dnodes 10..=13 (metaslab 0 has 16 bytes + total_bootstrap_bytes; ms 1..=3 empty)
    for ms_idx in 0..METASLAB_COUNT {
        let obj = 10u64 + ms_idx as u64;
        let mut sm_bonus = vec![0u8; 320];
        sm_bonus[0..8].copy_from_slice(&e.write_u64(obj)); // smp_object
        if ms_idx == 0 {
            sm_bonus[8..16].copy_from_slice(&e.write_u64(16)); // smp_length
            sm_bonus[16..24].copy_from_slice(&e.write_u64(total_bootstrap_bytes)); // smp_alloc
        }
        let sm_dn = DnodePhys {
            dn_type: DMU_OT_SPACE_MAP,
            dn_indblkshift: 14,
            dn_nlevels: 1,
            dn_nblkptr: 1,
            dn_bonustype: DMU_OT_SPACE_MAP_HEADER,
            dn_checksum: 0,
            dn_compress: 0,
            dn_flags: DNODE_FLAG_USED_BYTES,
            dn_datablkszsec: (BLK_SZ / 512) as u16,
            dn_bonuslen: 320,
            dn_extra_slots: 0,
            dn_maxblkid: 0,
            dn_used: if ms_idx == 0 {
                sm0_bp.dva[0].asize()
            } else {
                0
            },
            blkptrs: vec![if ms_idx == 0 { sm0_bp } else { Blkptr::zero() }],
            bonus: sm_bonus,
            spill_bp: None,
            endian: e,
        };
        write_dn(&mut mos_dnodes, obj as usize, &sm_dn);
    }

    // Object 14: empty_bpobj (DMU_OT_BPOBJ = 18 with empty 32-byte bonus)
    let empty_bpobj_dn = DnodePhys {
        dn_type: 18,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 1,
        dn_bonustype: 18,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: 1,
        dn_bonuslen: 32,
        dn_extra_slots: 0,
        dn_maxblkid: 0,
        dn_used: 0,
        blkptrs: vec![Blkptr::zero()],
        bonus: vec![0u8; 32],
        spill_bp: None,
        endian: e,
    };
    write_dn(&mut mos_dnodes, 14, &empty_bpobj_dn);

    let mos_dnodes0_bp = b.write_block_at(mos_dnodes0_rel, &mos_dnodes, DMU_OT_DNODE, 0, 15);
    let mos_dnodes1_bp = b.write_block_at(mos_dnodes1_rel, &vec![0u8; 16384], DMU_OT_DNODE, 0, 0);
    let mos_dnodes2_bp = b.write_block_at(mos_dnodes2_rel, &vec![0u8; 16384], DMU_OT_DNODE, 0, 0);
    let mos_meta_dn = DnodePhys {
        dn_type: DMU_OT_DNODE,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 3,
        dn_bonustype: 0,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: (16384 / 512) as u16,
        dn_bonuslen: 0,
        dn_extra_slots: 0,
        dn_maxblkid: 2,
        dn_used: mos_dnodes0_bp.dva[0].asize()
            + mos_dnodes1_bp.dva[0].asize()
            + mos_dnodes2_bp.dva[0].asize(),
        blkptrs: vec![mos_dnodes0_bp, mos_dnodes1_bp, mos_dnodes2_bp],
        bonus: Vec::new(),
        spill_bp: None,
        endian: e,
    };
    let mut mos_objset = vec![0u8; BLK_SZ];
    mos_meta_dn.write_to(&mut mos_objset[..512]).unwrap();
    // DMU_OST_META = 0
    let rootbp = b.write_block_at(mos_objset_rel, &mos_objset, DMU_OT_OBJSET, 0, 1);

    // -----------------------------------------------------------------------
    // 3. Write VDEV labels L0..L3 + initial Uberblock (txg = 4)
    // -----------------------------------------------------------------------
    let mut vdev_tree = NvList::new();
    vdev_tree.insert("type", NvValue::String(String::from("file")));
    vdev_tree.insert("id", NvValue::Uint64(0));
    vdev_tree.insert("guid", NvValue::Uint64(0x1122_3344_5566_7788));
    vdev_tree.insert("ashift", NvValue::Uint64(ASHIFT));
    vdev_tree.insert("asize", NvValue::Uint64(ASIZE));
    vdev_tree.insert("metaslab_array", NvValue::Uint64(5));
    vdev_tree.insert("metaslab_shift", NvValue::Uint64(METASLAB_SHIFT));

    let mut cfg = NvList::new();
    cfg.insert("version", NvValue::Uint64(SPA_VERSION_FEATURES));
    cfg.insert("name", NvValue::String(String::from("testpool")));
    cfg.insert("state", NvValue::Uint64(0));
    cfg.insert("txg", NvValue::Uint64(INIT_TXG));
    cfg.insert("pool_guid", NvValue::Uint64(0x5544_3322_1100_0001));
    cfg.insert("top_guid", NvValue::Uint64(0x1122_3344_5566_7788));
    cfg.insert("guid", NvValue::Uint64(0x1122_3344_5566_7788));
    cfg.insert("vdev_children", NvValue::Uint64(1));
    cfg.insert("vdev_tree", NvValue::NvList(vdev_tree));

    let ub = Uberblock {
        magic: UBERBLOCK_MAGIC,
        version: SPA_VERSION_FEATURES,
        txg: INIT_TXG,
        guid_sum: 0x1122_3344_5566_7788,
        timestamp: 1_700_000_000,
        rootbp,
        software_version: SPA_VERSION_FEATURES,
        mmp_magic: 0,
        mmp_delay: 0,
        mmp_config: 0,
        checkpoint_txg: 0,
        raidz_reflow_info: 0,
    };
    let ub_sz = uberblock_size_for_ashift(ASHIFT);
    let slot = (INIT_TXG as usize) & 31;

    for l in 0..VDEV_LABELS {
        let phys_off = vdev_label_offset(POOL_SIZE as u64, l, VDEV_PHYS_OFFSET as u64).unwrap();
        let phys = format_vdev_phys(&cfg, phys_off, e).unwrap();
        b.img[phys_off as usize..phys_off as usize + phys.len()].copy_from_slice(&phys);

        let ub_off = vdev_label_offset(
            POOL_SIZE as u64,
            l,
            (VDEV_UBERBLOCK_RING_OFFSET + slot * ub_sz) as u64,
        )
        .unwrap();
        let mut slot_buf = vec![0u8; ub_sz];
        ub.write_slot(&mut slot_buf, ub_off, e).unwrap();
        b.img[ub_off as usize..ub_off as usize + ub_sz].copy_from_slice(&slot_buf);
    }

    b.img
}
