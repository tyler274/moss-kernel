//! Shared minimal OpenZFS pool image builder for host unit/proptest/crash-chaos/oracle tests.
//!
//! Uses only public `moss_zfs` APIs (`NvList`, `DnodePhys`, `Blkptr`, `Uberblock`,
//! `encode_micro_zap`, `encode_fat_zap`, `encode_sm1`, `format_vdev_phys`, `vdev_raidz_map_alloc`,
//! `raidz_generate_parity`, etc.) to synthesize both single-vdev and multi-disk RAIDZ1/RAIDZ2 pools.

#![allow(dead_code)]

use super::zfs_root::blkptr::DMU_OT_DNODE;
use super::zfs_root::dmu::encode_micro_zap;
use super::zfs_root::label::{VDEV_PHYS_OFFSET, VDEV_UBERBLOCK_RING_OFFSET, format_vdev_phys};
use super::zfs_root::{
    Blkptr, ChecksumAlgorithm, CompressionAlgo, DatasetKey, DnodePhys, Dva, Endianness,
    FatZapValue, IvNonceGenerator, NvList, NvValue, RaidzParity, S_IFDIR, SA_MAGIC,
    SPA_VERSION_FEATURES, SpaceMapOp, UBERBLOCK_MAGIC, Uberblock, VDEV_LABEL_START_SIZE,
    VDEV_LABELS, WrappingKey, ZioCryptKey, ZioCryptSuite, compute_block_checksum,
    dmu_ot_is_encrypted, encode_bp_crypt_params, encode_bp_mac, encode_fat_zap, encode_sm_debug,
    encode_sm1, raidz_generate_parity, raidz_map_geometry, uberblock_size_for_ashift,
    vdev_label_offset, vdev_raidz_map_alloc,
};

const POOL_SIZE: usize = 8 * 1024 * 1024;
const ASHIFT: u64 = 12;
const BLK_SZ: usize = 4096;
const METASLAB_SHIFT: u64 = 20; // 1 MiB
const METASLAB_COUNT: usize = 3; // 3 MiB usable on single disk (<= 3.5 MiB available after 4.5 MiB labels)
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
const DMU_OTN_ZAP_METADATA: u8 = 197;
const DNODE_FLAG_USED_BYTES: u8 = 1 << 0;

struct PoolBuilder {
    disks: Vec<Vec<u8>>,
    raidz: Option<(RaidzParity, usize)>,
    next_rel_off: u64,
    endian: Endianness,
}

impl PoolBuilder {
    fn new(raidz: Option<(RaidzParity, usize)>) -> Self {
        let count = raidz.map_or(1, |(_, dcols)| dcols);
        Self {
            disks: vec![vec![0u8; POOL_SIZE]; count],
            raidz,
            next_rel_off: 0,
            endian: Endianness::Little,
        }
    }

    fn asize_for(&self, data_len: usize) -> u64 {
        let sector = 1u64 << ASHIFT;
        let single = (data_len as u64).max(sector).next_multiple_of(sector);
        if let Some((parity, dcols)) = self.raidz {
            raidz_map_geometry(0, single, ASHIFT as u32, dcols, parity)
                .expect("valid raidz geometry")
                .asize
        } else {
            single
        }
    }

    fn alloc_span(&mut self, asize: u64) -> u64 {
        assert_eq!(asize % (BLK_SZ as u64), 0);
        let rel = self.next_rel_off;
        self.next_rel_off += asize;
        assert!(
            self.next_rel_off <= (1u64 << METASLAB_SHIFT),
            "synthetic bootstrap allocations must stay inside metaslab 0"
        );
        rel
    }

    fn write_payload_at(&mut self, rel_off: u64, data: &[u8]) {
        if let Some((parity, dcols)) = self.raidz {
            let nparity = parity.nparity();
            let sector = 1usize << ASHIFT;
            let aligned_size = data.len().max(sector).next_multiple_of(sector);
            let map =
                vdev_raidz_map_alloc(rel_off, aligned_size as u64, ASHIFT as u32, dcols, parity)
                    .expect("raidz map");
            let stripe_len = map.cols[0].size as usize;
            let mut data_cols: Vec<Vec<u8>> = Vec::with_capacity(map.cols.len() - map.firstdatacol);
            let mut cursor = 0usize;
            for col in map.cols.iter().skip(map.firstdatacol) {
                let len = col.size as usize;
                let mut col_buf = vec![0u8; len];
                if cursor < data.len() {
                    let take = (data.len() - cursor).min(len);
                    col_buf[..take].copy_from_slice(&data[cursor..cursor + take]);
                    cursor += take;
                }
                data_cols.push(col_buf);
            }
            let data_refs: Vec<&[u8]> = data_cols.iter().map(Vec::as_slice).collect();
            let mut p_buf = vec![0u8; stripe_len];
            let mut q_buf = (nparity == 2).then(|| vec![0u8; stripe_len]);
            raidz_generate_parity(parity, &data_refs, &mut p_buf, q_buf.as_deref_mut())
                .expect("raidz parity");
            for (c_idx, col) in map.cols.iter().enumerate() {
                let phys = (VDEV_LABEL_START_SIZE + col.offset) as usize;
                let bytes: &[u8] = if c_idx == 0 {
                    &p_buf
                } else if nparity == 2 && c_idx == 1 {
                    q_buf.as_deref().expect("q_buf")
                } else {
                    &data_cols[c_idx - map.firstdatacol]
                };
                self.disks[col.devidx][phys..phys + bytes.len()].copy_from_slice(bytes);
            }
        } else {
            let phys = (VDEV_LABEL_START_SIZE + rel_off) as usize;
            self.disks[0][phys..phys + data.len()].copy_from_slice(data);
        }
    }

    fn write_block_at(
        &mut self,
        rel_off: u64,
        asize: u64,
        data: &[u8],
        otype: u8,
        level: u8,
        fill: u64,
    ) -> Blkptr {
        self.write_payload_at(rel_off, data);
        let cksum = compute_block_checksum(ChecksumAlgorithm::Fletcher4, self.endian, data, None)
            .expect("fletcher4 checksum");
        let sz = data.len() as u64;
        let mut bp = Blkptr::zero();
        bp.dva[0] = Dva::from_fields(0, rel_off, asize, false);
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
        let asize = self.asize_for(data.len());
        let rel = self.alloc_span(asize);
        self.write_block_at(rel, asize, data, otype, level, fill)
    }

    fn alloc_and_write_ds(
        &mut self,
        data: &[u8],
        otype: u8,
        level: u8,
        fill: u64,
        crypt: Option<(&ZioCryptKey, &mut IvNonceGenerator)>,
    ) -> Blkptr {
        let Some((ck, iv_gen)) = crypt else {
            return self.alloc_and_write(data, otype, level, fill);
        };
        let asize = self.asize_for(data.len());
        let rel = self.alloc_span(asize);
        let (on_disk, crypt_params, mac_only) = if otype == DMU_OT_OBJSET {
            (data.to_vec(), None, None)
        } else if dmu_ot_is_encrypted(otype) {
            let (salt, iv) = iv_gen.next_salt_and_iv().expect("iv");
            let (cipher, mac) = if otype == DMU_OT_DNODE {
                ck.encrypt_dnode_block(&salt, &iv, self.endian, data)
                    .expect("encrypt dnode")
            } else {
                ck.encrypt_normal_block(&salt, &iv, data)
                    .expect("encrypt block")
            };
            (cipher, Some((salt, iv, mac)), None)
        } else {
            let mac = ck.compute_authenticated_mac(data);
            (data.to_vec(), None, Some(mac))
        };
        self.write_payload_at(rel, &on_disk);
        let cksum = compute_block_checksum(ChecksumAlgorithm::Sha256, self.endian, &on_disk, None)
            .expect("sha256 checksum");
        let sz = on_disk.len() as u64;
        let mut bp = Blkptr::zero();
        bp.dva[0] = Dva::from_fields(0, rel, asize, false);
        bp.prop = Blkptr::pack_prop(
            sz,
            sz,
            CompressionAlgo::Off,
            ChecksumAlgorithm::Sha256,
            otype,
            level,
            true,
            false,
            self.endian,
        );
        bp.birth_word = [0, INIT_TXG];
        bp.fill = fill;
        bp.cksum = cksum;
        if let Some((salt, iv, mac)) = crypt_params {
            encode_bp_crypt_params(&mut bp, &salt, &iv, &mac);
        } else if let Some(mac) = mac_only {
            encode_bp_mac(&mut bp, &mac);
        }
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
    bonus[8..16].copy_from_slice(&endian.write_u64(mode));
    bonus[16..24].copy_from_slice(&endian.write_u64(2));
    bonus[24..32].copy_from_slice(&endian.write_u64(2));
    bonus[48..56].copy_from_slice(&endian.write_u64(3));
    bonus[56..64].copy_from_slice(&endian.write_u64(INIT_TXG));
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
    let eoff = 112usize;
    lay_leaf[eoff + 1] = 2;
    let num_ints = match endian {
        Endianness::Little => 11u16.to_le_bytes(),
        Endianness::Big => 11u16.to_be_bytes(),
    };
    lay_leaf[eoff + 10..eoff + 12].copy_from_slice(&num_ints);
    (reg_blk, lay_hdr, lay_leaf)
}

fn build_pool_disks(
    raidz: Option<(RaidzParity, usize)>,
    crypto: Option<DatasetKey<'_>>,
    mos_block_size: usize,
    bootfs: Option<u64>,
) -> Vec<Vec<u8>> {
    let mut b = PoolBuilder::new(raidz);
    let e = b.endian;

    let crypto_state = crypto.map(|k| {
        let (wkey, keyformat, pbkdf2_salt, pbkdf2_iters) = match k {
            DatasetKey::Raw(raw) => (WrappingKey::from_raw_slice(raw).unwrap(), 1u64, None, None),
            DatasetKey::Passphrase(pass) => {
                let s = 0x5544_3322_CAFE_0001u64;
                let it = 100_000u64;
                (
                    WrappingKey::from_passphrase(pass, s, it).unwrap(),
                    3u64,
                    Some(s),
                    Some(it),
                )
            }
            DatasetKey::Wrapping(wk) => (wk.clone(), 1u64, None, None),
            DatasetKey::None => panic!("DatasetKey::None invalid for encrypted synthetic pool"),
        };
        let ck = ZioCryptKey::from_unwrapped(
            ZioCryptSuite::Aes256Gcm,
            1,
            0x5544_3322_9988_7701,
            [0x3bu8; 32],
            [0x71u8; 64],
        );
        let wrap_iv = [1u8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
        let wrapped = ck.wrap(&wkey, wrap_iv).expect("wrap synthetic crypt key");
        let iv_gen = IvNonceGenerator::new(0x1122_3344_5566_7701, 1).expect("iv_gen");
        (ck, iv_gen, wrapped, keyformat, pbkdf2_salt, pbkdf2_iters)
    });
    let is_encrypted = crypto_state.is_some();
    let mut crypt_pair = crypto_state
        .as_ref()
        .map(|(ck, iv_gen, ..)| (ck.clone(), *iv_gen));
    let mut write_ds = |b: &mut PoolBuilder, data: &[u8], otype: u8, lvl: u8, fill: u64| {
        b.alloc_and_write_ds(
            data,
            otype,
            lvl,
            fill,
            crypt_pair.as_mut().map(|(ck, ig)| (&*ck, ig)),
        )
    };

    let (reg_blk, lay_hdr, lay_leaf) = build_sa_attr_zap_blocks(e);
    let reg_bp = write_ds(&mut b, &reg_blk, DMU_OT_SA_ATTR_REGISTRATION, 0, 1);
    let lay_bp0 = write_ds(&mut b, &lay_hdr, DMU_OT_SA_ATTR_LAYOUTS, 0, 1);
    let lay_bp1 = write_ds(&mut b, &lay_leaf, DMU_OT_SA_ATTR_LAYOUTS, 0, 1);

    let sa_master_blk = encode_micro_zap(&[("REGISTRY", 4), ("LAYOUTS", 5)], 0x5a46_5303, 512, e)
        .expect("sa master");
    let sa_master_bp = write_ds(&mut b, &sa_master_blk, DMU_OT_SA_MASTER_NODE, 0, 1);

    let master_blk = encode_micro_zap(&[("SA_ATTRS", 2), ("ROOT", 3)], 0x5a46_5304, 512, e)
        .expect("master node");
    let master_bp = write_ds(&mut b, &master_blk, DMU_OT_MASTER_NODE, 0, 1);

    let root_dir_blk = encode_micro_zap(&[], 0x5a46_5305, 512, e).expect("root dir");
    let root_dir_bp = write_ds(&mut b, &root_dir_blk, DMU_OT_DIRECTORY_CONTENTS, 0, 1);

    let mut ds_dnodes0 = vec![0u8; 16384];
    let ds_dnodes1 = vec![0u8; 16384];
    let write_dn = |buf: &mut [u8], idx: usize, dn: &DnodePhys| {
        dn.write_to(&mut buf[idx * 512..(idx + 1) * 512])
            .expect("write dnode");
    };
    let ds_cksum_raw = if is_encrypted { 7 } else { 0 }; // Sha256 if encrypted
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
        dn_checksum: ds_cksum_raw,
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

    let ds_meta_bp0 = write_ds(&mut b, &ds_dnodes0, DMU_OT_DNODE, 0, 5);
    let ds_meta_bp1 = write_ds(&mut b, &ds_dnodes1, DMU_OT_DNODE, 0, 0);
    let ds_meta_dn = DnodePhys {
        dn_type: DMU_OT_DNODE,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 2,
        dn_bonustype: 0,
        dn_checksum: ds_cksum_raw,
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
    ds_objset[704..712].copy_from_slice(&e.write_u64(2));
    if let Some((ref ck, ..)) = crypto_state {
        ck.update_objset_hmacs(&mut ds_objset, e)
            .expect("update synthetic objset hmacs");
    }
    let ds_bp = write_ds(&mut b, &ds_objset, DMU_OT_OBJSET, 0, 1);

    let mut directory = vec![("root_dataset", 2), ("empty_bpobj", 29)];
    let boot_blocks = bootfs.map(|obj| {
        directory.push(("pool_props", 6));
        let props = encode_micro_zap(&[("bootfs", obj)], 0x5a46_5319, 512, e).unwrap();
        let children = encode_micro_zap(&[("curie", 17)], 0x5a46_531a, 512, e).unwrap();
        (
            b.alloc_and_write(&props, 32, 0, 1),
            b.alloc_and_write(&children, DMU_OT_DSL_DIR_CHILD_MAP, 0, 1),
        )
    });
    let obj_dir_blk = encode_micro_zap(&directory, 0x5a46_5311, 512, e).unwrap();
    let obj_dir_bp = b.alloc_and_write(&obj_dir_blk, DMU_OT_OBJECT_DIRECTORY, 0, 1);
    let children: &[(&str, u64)] = if bootfs.is_some() {
        &[("ROOT", 14)]
    } else {
        &[]
    };
    let child_dir_blk = encode_micro_zap(children, 0x5a46_5312, 512, e).unwrap();
    let child_dir_bp = b.alloc_and_write(&child_dir_blk, DMU_OT_DSL_DIR_CHILD_MAP, 0, 1);
    let props_blk = encode_micro_zap(&[], 0x5a46_5313, 512, e).unwrap();
    let props_bp = b.alloc_and_write(&props_blk, DMU_OT_DSL_PROPS, 0, 1);
    let snap_blk = encode_micro_zap(&[], 0x5a46_5314, 512, e).unwrap();
    let snap_bp = b.alloc_and_write(&snap_blk, DMU_OT_DSL_DATASET_SNAP_MAP, 0, 1);
    let deadlist_blk = encode_micro_zap(&[], 0x5a46_5315, 512, e).unwrap();
    let deadlist_bp = b.alloc_and_write(&deadlist_blk, DMU_OT_DEADLIST, 0, 1);

    let crypto_mos_bps = crypto_state.as_ref().map(|(_, _, wrapped, kf, pbs, pbi)| {
        let ddir_zap = encode_micro_zap(&[("com.datto:crypto_key_obj", 30)], 0x5a46_5316, 512, e)
            .expect("ddir crypto zap");
        let ddir_zap_bp = b.alloc_and_write(&ddir_zap, DMU_OTN_ZAP_METADATA, 0, 1);
        let (dck_hdr, dck_leaf) = encode_fat_zap(
            &[
                ("DSL_CRYPTO_SUITE", FatZapValue::U64(wrapped.suite as u64)),
                ("DSL_CRYPTO_GUID", FatZapValue::U64(wrapped.guid)),
                ("DSL_CRYPTO_VERSION", FatZapValue::U64(wrapped.version)),
                ("DSL_CRYPTO_ROOT_DDOBJ", FatZapValue::U64(2)),
                ("DSL_CRYPTO_REFCOUNT", FatZapValue::U64(1)),
                (
                    "DSL_CRYPTO_MASTER_KEY_1",
                    FatZapValue::Bytes(&wrapped.master_key_enc),
                ),
                (
                    "DSL_CRYPTO_HMAC_KEY_1",
                    FatZapValue::Bytes(&wrapped.hmac_key_enc),
                ),
                ("DSL_CRYPTO_IV", FatZapValue::Bytes(&wrapped.iv)),
                ("DSL_CRYPTO_MAC", FatZapValue::Bytes(&wrapped.mac)),
                ("keyformat", FatZapValue::U64(*kf)),
                ("pbkdf2salt", FatZapValue::U64(pbs.unwrap_or(0))),
                ("pbkdf2iters", FatZapValue::U64(pbi.unwrap_or(0))),
            ],
            0x5a46_5317,
            16384,
            e,
        )
        .expect("dck fatzap");
        let dck_bp0 = b.alloc_and_write(&dck_hdr, DMU_OTN_ZAP_METADATA, 0, 1);
        let dck_bp1 = b.alloc_and_write(&dck_leaf, DMU_OTN_ZAP_METADATA, 0, 1);
        let dset_zap = encode_micro_zap(&[("com.datto:encryption", 0)], 0x5a46_5318, 512, e)
            .expect("dset zap");
        let dset_zap_bp = b.alloc_and_write(&dset_zap, DMU_OT_DSL_DATASET, 0, 1);
        (ddir_zap_bp, dck_bp0, dck_bp1, dset_zap_bp)
    });

    let ms_count = if let Some((_, dcols)) = raidz {
        METASLAB_COUNT * dcols
    } else {
        METASLAB_COUNT
    };
    let mut ms_arr_blk = vec![0u8; 512];
    for i in 0..ms_count {
        let sm_obj = 10u64 + i as u64;
        ms_arr_blk[i * 8..(i + 1) * 8].copy_from_slice(&e.write_u64(sm_obj));
    }
    let ms_arr_bp = b.alloc_and_write(&ms_arr_blk, DMU_OT_OBJECT_ARRAY, 0, 1);

    let sm0_asize = b.asize_for(BLK_SZ);
    let sm0_rel = b.alloc_span(sm0_asize);
    let mos_dn_asize = b.asize_for(mos_block_size);
    let mos_dnodes0_rel = b.alloc_span(mos_dn_asize);
    let mos_dnodes1_rel = b.alloc_span(mos_dn_asize);
    let mos_dnodes2_rel = b.alloc_span(mos_dn_asize);
    let mos_os_asize = b.asize_for(BLK_SZ);
    let mos_objset_rel = b.alloc_span(mos_os_asize);
    let total_bootstrap_bytes = b.next_rel_off;

    let blocks = total_bootstrap_bytes >> ASHIFT;
    let dbg_w = encode_sm_debug(2, 1, INIT_TXG);
    let alloc_w = encode_sm1(SpaceMapOp::Alloc, 0, blocks).expect("sm1 alloc");
    let mut sm0_blk = vec![0u8; BLK_SZ];
    sm0_blk[0..8].copy_from_slice(&e.write_u64(dbg_w));
    sm0_blk[8..16].copy_from_slice(&e.write_u64(alloc_w));
    let sm0_bp = b.write_block_at(sm0_rel, sm0_asize, &sm0_blk, DMU_OT_SPACE_MAP, 0, 1);

    let mut mos_dnodes = vec![0u8; mos_block_size];
    write_dn(
        &mut mos_dnodes,
        1,
        &make_zap_dn(DMU_OT_OBJECT_DIRECTORY, obj_dir_bp, 512, e),
    );

    let mut ddir_bonus = vec![0u8; 256];
    ddir_bonus[0..8].copy_from_slice(&e.write_u64(1_700_000_000));
    ddir_bonus[8..16].copy_from_slice(&e.write_u64(3));
    ddir_bonus[32..40].copy_from_slice(&e.write_u64(4));
    ddir_bonus[80..88].copy_from_slice(&e.write_u64(7));
    let ddir_dn = if let Some((ddir_zap_bp, _, _, _)) = &crypto_mos_bps {
        DnodePhys {
            dn_type: DMU_OTN_ZAP_METADATA,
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
            dn_used: ddir_zap_bp.dva[0].asize(),
            blkptrs: vec![*ddir_zap_bp],
            bonus: ddir_bonus,
            spill_bp: None,
            endian: e,
        }
    } else {
        DnodePhys {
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
        }
    };
    write_dn(&mut mos_dnodes, 2, &ddir_dn);

    let mut dset_bonus = vec![0u8; 320];
    dset_bonus[0..8].copy_from_slice(&e.write_u64(2));
    dset_bonus[32..40].copy_from_slice(&e.write_u64(8));
    dset_bonus[48..56].copy_from_slice(&e.write_u64(1_700_000_000));
    dset_bonus[56..64].copy_from_slice(&e.write_u64(INIT_TXG));
    dset_bonus[64..72].copy_from_slice(&e.write_u64(9));
    dset_bonus[104..112].copy_from_slice(&e.write_u64(0x1234_5678_0000_0001));
    dset_bonus[112..120].copy_from_slice(&e.write_u64(0x1234_5678_0000_0002));
    dset_bonus[128..256].copy_from_slice(&ds_bp.to_bytes(e));
    let dset_dn = if let Some((_, _, _, dset_zap_bp)) = &crypto_mos_bps {
        DnodePhys {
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
            dn_used: dset_zap_bp.dva[0].asize(),
            blkptrs: vec![*dset_zap_bp],
            bonus: dset_bonus,
            spill_bp: None,
            endian: e,
        }
    } else {
        DnodePhys {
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
        }
    };
    write_dn(&mut mos_dnodes, 3, &dset_dn);
    if let Some((props, children)) = boot_blocks {
        write_dn(&mut mos_dnodes, 6, &make_zap_dn(32, props, 512, e));
        write_dn(
            &mut mos_dnodes,
            16,
            &make_zap_dn(DMU_OT_DSL_DIR_CHILD_MAP, children, 512, e),
        );
        for (dir, parent, map) in [(14u64, 2, 16), (17, 14, 0)] {
            let mut dd = ddir_dn.clone();
            dd.bonus[8..16].copy_from_slice(&e.write_u64(dir + 1));
            dd.bonus[16..24].copy_from_slice(&e.write_u64(parent));
            dd.bonus[32..40].copy_from_slice(&e.write_u64(map));
            let mut ds = dset_dn.clone();
            ds.bonus[..8].copy_from_slice(&e.write_u64(dir));
            write_dn(&mut mos_dnodes, dir as usize, &dd);
            write_dn(&mut mos_dnodes, dir as usize + 1, &ds);
        }
    }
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

    for ms_idx in 0..ms_count {
        let obj = 10u64 + ms_idx as u64;
        let mut sm_bonus = vec![0u8; 320];
        sm_bonus[0..8].copy_from_slice(&e.write_u64(obj));
        if ms_idx == 0 {
            sm_bonus[8..16].copy_from_slice(&e.write_u64(16));
            sm_bonus[16..24].copy_from_slice(&e.write_u64(total_bootstrap_bytes));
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

    // Object 29: empty_bpobj (DMU_OT_BPOBJ = 5 with empty 48-byte DMU_OT_BPOBJ_HDR = 6 bonus)
    let empty_bpobj_dn = DnodePhys {
        dn_type: 5,
        dn_indblkshift: 17,
        dn_nlevels: 1,
        dn_nblkptr: 1,
        dn_bonustype: 6,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: 256,
        dn_bonuslen: 48,
        dn_extra_slots: 0,
        dn_maxblkid: 0,
        dn_used: 0,
        blkptrs: vec![Blkptr::zero()],
        bonus: vec![0u8; 48],
        spill_bp: None,
        endian: e,
    };
    write_dn(&mut mos_dnodes, 29, &empty_bpobj_dn);

    if let Some((_, dck_bp0, dck_bp1, _)) = crypto_mos_bps {
        let dck_dn = DnodePhys {
            dn_type: DMU_OTN_ZAP_METADATA,
            dn_indblkshift: 17,
            dn_nlevels: 1,
            dn_nblkptr: 3,
            dn_bonustype: 0,
            dn_checksum: 0,
            dn_compress: 0,
            dn_flags: DNODE_FLAG_USED_BYTES,
            dn_datablkszsec: 32,
            dn_bonuslen: 0,
            dn_extra_slots: 0,
            dn_maxblkid: 1,
            dn_used: dck_bp0.dva[0].asize() + dck_bp1.dva[0].asize(),
            blkptrs: vec![dck_bp0, dck_bp1, Blkptr::zero()],
            bonus: Vec::new(),
            spill_bp: None,
            endian: e,
        };
        write_dn(&mut mos_dnodes, 30, &dck_dn);
    }

    let mos_dnodes0_bp = b.write_block_at(
        mos_dnodes0_rel,
        mos_dn_asize,
        &mos_dnodes,
        DMU_OT_DNODE,
        0,
        (10 + ms_count) as u64,
    );
    let mos_dnodes1_bp = b.write_block_at(
        mos_dnodes1_rel,
        mos_dn_asize,
        &vec![0u8; mos_block_size],
        DMU_OT_DNODE,
        0,
        0,
    );
    let mos_dnodes2_bp = b.write_block_at(
        mos_dnodes2_rel,
        mos_dn_asize,
        &vec![0u8; mos_block_size],
        DMU_OT_DNODE,
        0,
        0,
    );
    let mos_meta_dn = DnodePhys {
        dn_type: DMU_OT_DNODE,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 3,
        dn_bonustype: 0,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: (mos_block_size / 512) as u16,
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
    let rootbp = b.write_block_at(
        mos_objset_rel,
        mos_os_asize,
        &mos_objset,
        DMU_OT_OBJSET,
        0,
        1,
    );

    let top_guid = 0x1122_3344_5566_7700u64;
    let total_asize = (ms_count as u64) << METASLAB_SHIFT;
    let vdev_tree = if let Some((parity, dcols)) = raidz {
        let mut children = Vec::with_capacity(dcols);
        for c in 0..dcols {
            let mut leaf = NvList::new();
            leaf.insert("type", NvValue::String(String::from("file")));
            leaf.insert("id", NvValue::Uint64(c as u64));
            leaf.insert("guid", NvValue::Uint64(0x2200_0000_0000_0001 + c as u64));
            leaf.insert("path", NvValue::String(format!("/dev/raidz{c}")));
            leaf.insert("ashift", NvValue::Uint64(ASHIFT));
            children.push(leaf);
        }
        let mut vt = NvList::new();
        vt.insert("type", NvValue::String(String::from("raidz")));
        vt.insert("id", NvValue::Uint64(0));
        vt.insert("guid", NvValue::Uint64(top_guid));
        vt.insert("nparity", NvValue::Uint64(parity.nparity() as u64));
        vt.insert("ashift", NvValue::Uint64(ASHIFT));
        vt.insert("asize", NvValue::Uint64(total_asize));
        vt.insert("metaslab_array", NvValue::Uint64(5));
        vt.insert("metaslab_shift", NvValue::Uint64(METASLAB_SHIFT));
        vt.insert("children", NvValue::NvListArray(children));
        vt
    } else {
        let mut vt = NvList::new();
        vt.insert("type", NvValue::String(String::from("file")));
        vt.insert("id", NvValue::Uint64(0));
        vt.insert("guid", NvValue::Uint64(top_guid));
        vt.insert("ashift", NvValue::Uint64(ASHIFT));
        vt.insert("asize", NvValue::Uint64(total_asize));
        vt.insert("metaslab_array", NvValue::Uint64(5));
        vt.insert("metaslab_shift", NvValue::Uint64(METASLAB_SHIFT));
        vt
    };

    let pool_guid = 0x5544_3322_1100_0001u64;
    let guid_sum = if let Some((_, dcols)) = raidz {
        let children_sum = (0..dcols)
            .map(|c| 0x2200_0000_0000_0001 + c as u64)
            .fold(0u64, u64::wrapping_add);
        pool_guid.wrapping_add(top_guid).wrapping_add(children_sum)
    } else {
        top_guid
    };
    let ub = Uberblock {
        magic: UBERBLOCK_MAGIC,
        version: SPA_VERSION_FEATURES,
        txg: INIT_TXG,
        guid_sum,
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

    for (disk_idx, disk_img) in b.disks.iter_mut().enumerate() {
        let leaf_guid = if raidz.is_some() {
            0x2200_0000_0000_0001 + disk_idx as u64
        } else {
            top_guid
        };
        let mut cfg = NvList::new();
        cfg.insert("version", NvValue::Uint64(SPA_VERSION_FEATURES));
        cfg.insert("name", NvValue::String(String::from("testpool")));
        cfg.insert("state", NvValue::Uint64(0));
        cfg.insert("txg", NvValue::Uint64(INIT_TXG));
        cfg.insert("pool_guid", NvValue::Uint64(0x5544_3322_1100_0001));
        cfg.insert("top_guid", NvValue::Uint64(top_guid));
        cfg.insert("guid", NvValue::Uint64(leaf_guid));
        cfg.insert("vdev_children", NvValue::Uint64(1));
        cfg.insert("vdev_tree", NvValue::NvList(vdev_tree.clone()));

        for l in 0..VDEV_LABELS {
            let phys_off = vdev_label_offset(POOL_SIZE as u64, l, VDEV_PHYS_OFFSET as u64).unwrap();
            let phys = format_vdev_phys(&cfg, phys_off, e).unwrap();
            disk_img[phys_off as usize..phys_off as usize + phys.len()].copy_from_slice(&phys);

            let ub_off = vdev_label_offset(
                POOL_SIZE as u64,
                l,
                (VDEV_UBERBLOCK_RING_OFFSET + slot * ub_sz) as u64,
            )
            .unwrap();
            let mut slot_buf = vec![0u8; ub_sz];
            ub.write_slot(&mut slot_buf, ub_off, e).unwrap();
            disk_img[ub_off as usize..ub_off as usize + ub_sz].copy_from_slice(&slot_buf);
        }
    }

    b.disks
}

/// Build a self-contained 8 MiB single-vdev OpenZFS pool containing dataset `"testpool"`.
pub fn build_minimal_synthetic_pool() -> Vec<u8> {
    build_pool_disks(None, None, 16384, None).pop().unwrap()
}

/// The writer reserves objects 0..64. Three 16 KiB MOS blocks leave only
/// 32 slots, too few for four clones and three snapshots. Double the block
/// size for the stateful oracle without changing the minimal fixtures.
pub fn build_snapshot_stress_pool() -> Vec<u8> {
    build_pool_disks(None, None, 32768, None).pop().unwrap()
}

/// Locked MOS traversal fixture: the child heads reuse the encrypted root objset.
/// Root head is 3; testpool/ROOT/curie has directory 17 and head 18.
pub fn build_boot_pool(bootfs: u64) -> Vec<u8> {
    build_pool_disks(
        None,
        Some(DatasetKey::Raw(&[0x42; 32])),
        16384,
        Some(bootfs),
    )
    .pop()
    .unwrap()
}

/// Like [`build_boot_pool`], with the encryption root `testpool` wrapped by `key`.
pub fn build_encrypted_boot_pool(bootfs: u64, key: DatasetKey<'_>) -> Vec<u8> {
    build_pool_disks(None, Some(key), 16384, Some(bootfs))
        .pop()
        .unwrap()
}

/// Build a self-contained multi-disk RAIDZ1/RAIDZ2 OpenZFS pool (`8 MiB` per disk)
/// containing dataset `"testpool"`.
pub fn build_minimal_synthetic_raidz_pool(parity: RaidzParity, dcols: usize) -> Vec<Vec<u8>> {
    build_pool_disks(Some((parity, dcols)), None, 16384, None)
}

/// Build a self-contained multi-disk encrypted (`AES-256-GCM`) RAIDZ1/RAIDZ2 OpenZFS pool
/// (`8 MiB` per disk) containing encrypted dataset `"testpool"` wrapped by `key`.
pub fn build_minimal_synthetic_encrypted_raidz_pool(
    parity: RaidzParity,
    dcols: usize,
    key: DatasetKey<'_>,
) -> Vec<Vec<u8>> {
    build_pool_disks(Some((parity, dcols)), Some(key), 16384, None)
}
