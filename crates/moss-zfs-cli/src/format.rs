//! Offline ZFS pool image formatter (`zpool create`) in pure safe Rust.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use moss_zfs::{
    Blkptr, ChecksumAlgorithm, CompressionAlgo, DatasetKey, DnodePhys, Dva, Endianness,
    FatZapValue, NvList, NvValue, RaidzParity, S_IFDIR, SA_MAGIC, SPA_VERSION_FEATURES, SpaceMapOp,
    UBERBLOCK_MAGIC, Uberblock, VDEV_LABEL_START_SIZE, VDEV_LABELS, WrappingKey, ZEC_MAGIC,
    ZioCryptKey, ZioCryptSuite, compute_block_checksum, encode_fat_zap, encode_sm_debug,
    encode_sm1, encode_xdr_nvlist, raidz_generate_parity, uberblock_size_for_ashift,
    vdev_label_offset, vdev_raidz_map_alloc,
};
use moss_zfs_ioctl::{DevZfsTransportCodec, PoolCreateReq, ZfsIoctlRequest};

const DEFAULT_DISK_SIZE: u64 = 64 * 1024 * 1024;
const BLK_SZ: usize = 4096;
const METASLAB_SHIFT: u64 = 20; // 1 MiB
const METASLAB_COUNT: usize = 3;
const INIT_TXG: u64 = 4;

const VDEV_PHYS_OFFSET: usize = 16 * 1024;
const VDEV_PHYS_SIZE: usize = 112 * 1024;
const VDEV_PHYS_NVLIST_SIZE: usize = VDEV_PHYS_SIZE - 40;
const VDEV_UBERBLOCK_RING_OFFSET: usize = 128 * 1024;

const DMU_OT_OBJECT_DIRECTORY: u8 = 1;
const DMU_OT_OBJECT_ARRAY: u8 = 2;
const DMU_OT_PACKED_NVLIST: u8 = 3;
const DMU_OT_PACKED_NVLIST_SIZE: u8 = 4;
const DMU_OT_BPOBJ: u8 = 5;
const DMU_OT_BPOBJ_HDR: u8 = 6;
const DMU_OT_SPACE_MAP_HEADER: u8 = 7;
const DMU_OT_SPACE_MAP: u8 = 8;
const DMU_OT_DNODE: u8 = 10;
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

struct PoolWriter {
    disks: Vec<Vec<u8>>,
    next_rel_off: u64,
    ashift: u64,
    nparity: u8,
    endian: Endianness,
}

impl PoolWriter {
    fn new(disk_sizes: &[usize], ashift: u64, nparity: u8) -> Self {
        Self {
            disks: disk_sizes.iter().map(|&sz| vec![0u8; sz]).collect(),
            next_rel_off: 0,
            ashift,
            nparity,
            endian: Endianness::Little,
        }
    }

    fn alloc_blocks(&mut self, data_len: usize) -> u64 {
        let sector = 1usize << self.ashift;
        let aligned_data = data_len.max(BLK_SZ).next_multiple_of(sector);
        let alloc_span = if self.nparity == 0 {
            aligned_data as u64
        } else {
            let parity = if self.nparity == 1 {
                RaidzParity::Raidz1
            } else {
                RaidzParity::Raidz2
            };
            let rm = vdev_raidz_map_alloc(
                self.next_rel_off,
                aligned_data as u64,
                self.ashift as u32,
                self.disks.len(),
                parity,
            )
            .expect("valid raidz map");
            rm.asize
        };
        let rel = self.next_rel_off;
        self.next_rel_off += alloc_span;
        rel
    }

    fn write_block_at(
        &mut self,
        rel_off: u64,
        data: &[u8],
        otype: u8,
        level: u8,
        fill: u64,
    ) -> Result<Blkptr, String> {
        let cksum = compute_block_checksum(ChecksumAlgorithm::Fletcher4, self.endian, data, None)
            .map_err(|e| format!("checksum failed: {e}"))?;
        let sz = data.len() as u64;
        let unit = 1u64 << self.ashift;
        let asz = if self.nparity == 0 {
            let phys = (VDEV_LABEL_START_SIZE + rel_off) as usize;
            self.disks[0][phys..phys + data.len()].copy_from_slice(data);
            sz.next_multiple_of(unit)
        } else {
            let parity = if self.nparity == 1 {
                RaidzParity::Raidz1
            } else {
                RaidzParity::Raidz2
            };
            let aligned_sz = sz.next_multiple_of(unit);
            let rm = vdev_raidz_map_alloc(
                rel_off,
                aligned_sz,
                self.ashift as u32,
                self.disks.len(),
                parity,
            )
            .map_err(|e| format!("raidz_map_alloc: {e}"))?;
            let mut col_bufs: Vec<Vec<u8>> =
                rm.cols.iter().map(|c| vec![0u8; c.size as usize]).collect();
            let mut data_off = 0usize;
            for (idx, col) in rm.cols.iter().enumerate().skip(self.nparity as usize) {
                let take = (col.size as usize).min(data.len().saturating_sub(data_off));
                col_bufs[idx][..take].copy_from_slice(&data[data_off..data_off + take]);
                data_off += take;
            }
            let (parity_cols, data_cols) = col_bufs.split_at_mut(self.nparity as usize);
            let data_refs: Vec<&[u8]> = data_cols.iter().map(Vec::as_slice).collect();
            let (p_buf, q_rest) = parity_cols
                .split_first_mut()
                .ok_or_else(|| String::from("missing RAIDZ parity column"))?;
            let q_out = q_rest.first_mut().map(Vec::as_mut_slice);
            raidz_generate_parity(parity, &data_refs, p_buf.as_mut_slice(), q_out)
                .map_err(|e| format!("raidz parity failed: {e}"))?;
            for (idx, col) in rm.cols.iter().enumerate() {
                let phys = (VDEV_LABEL_START_SIZE + col.offset) as usize;
                let buf = &col_bufs[idx];
                self.disks[col.devidx][phys..phys + buf.len()].copy_from_slice(buf);
            }
            rm.asize
        };

        let mut bp = Blkptr::zero();
        bp.dva[0] = Dva::from_fields(0, rel_off, asz, false);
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
        Ok(bp)
    }

    fn alloc_and_write(
        &mut self,
        data: &[u8],
        otype: u8,
        level: u8,
        fill: u64,
    ) -> Result<Blkptr, String> {
        let rel = self.alloc_blocks(data.len());
        self.write_block_at(rel, data, otype, level, fill)
    }
}

fn encode_micro_zap(
    entries: &[(&str, u64)],
    salt: u64,
    blk_sz: usize,
    endian: Endianness,
) -> Result<Vec<u8>, String> {
    if blk_sz < 64 || !blk_sz.is_power_of_two() {
        return Err(String::from("invalid microZAP block size"));
    }
    let mut buf = vec![0u8; blk_sz];
    let zbt_micro: u64 = (1u64 << 63) + 3;
    buf[0..8].copy_from_slice(&endian.write_u64(zbt_micro));
    buf[8..16].copy_from_slice(&endian.write_u64(salt));
    for (idx, &(name, val)) in entries.iter().enumerate() {
        let off = 64 + idx * 64;
        if off + 64 > blk_sz {
            return Err(String::from("microZAP capacity exceeded"));
        }
        let nb = name.as_bytes();
        if nb.len() >= 50 {
            return Err(format!("microZAP key `{name}` too long"));
        }
        buf[off..off + 8].copy_from_slice(&endian.write_u64(val));
        buf[off + 14..off + 14 + nb.len()].copy_from_slice(nb);
    }
    Ok(buf)
}

fn format_vdev_phys(nvl: &NvList, phys_offset: u64, endian: Endianness) -> Result<Vec<u8>, String> {
    let encoded = encode_xdr_nvlist(nvl);
    if encoded.len() > VDEV_PHYS_NVLIST_SIZE {
        return Err(String::from("vdev_phys nvlist exceeds 112 KiB"));
    }
    let mut phys_buf = vec![0u8; VDEV_PHYS_SIZE];
    phys_buf[..encoded.len()].copy_from_slice(&encoded);
    let eck_off = VDEV_PHYS_SIZE - 40;
    phys_buf[eck_off..eck_off + 8].copy_from_slice(&endian.write_u64(ZEC_MAGIC));
    phys_buf[eck_off + 8..eck_off + 16].copy_from_slice(&endian.write_u64(phys_offset));
    let cksum = compute_block_checksum(ChecksumAlgorithm::Sha256, endian, &phys_buf, None)
        .map_err(|e| format!("vdev_phys sha256: {e}"))?;
    let cksum_bytes = cksum.to_bytes(endian);
    phys_buf[eck_off + 8..eck_off + 40].copy_from_slice(&cksum_bytes);
    Ok(phys_buf)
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

type SaAttrZapBlocks = (Vec<u8>, Vec<u8>, Vec<u8>);

fn build_sa_attr_zap_blocks(endian: Endianness) -> Result<SaAttrZapBlocks, String> {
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
    let reg_blk = encode_micro_zap(&reg_pairs, 0x5a46_5301, 4096, endian)?;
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
    .map_err(|e| format!("encode_fat_zap: {e}"))?;
    let eoff = 112usize;
    lay_leaf[eoff + 1] = 2;
    let num_ints = match endian {
        Endianness::Little => 11u16.to_le_bytes(),
        Endianness::Big => 11u16.to_be_bytes(),
    };
    lay_leaf[eoff + 10..eoff + 12].copy_from_slice(&num_ints);
    Ok((reg_blk, lay_hdr, lay_leaf))
}

/// Format a new single-disk or RAIDZ1/2 ZFS pool across `disk_paths`.
pub fn format_pool(
    pool_name: &str,
    ashift: u8,
    nparity: u8,
    disk_paths: &[String],
    force: bool,
) -> Result<(u64, usize), String> {
    format_pool_inner(pool_name, ashift, nparity, disk_paths, force, None)
}

/// Format a new encrypted single-disk or RAIDZ1/2 ZFS pool (`Aes256Gcm`) across `disk_paths`.
pub fn format_encrypted_pool(
    pool_name: &str,
    ashift: u8,
    nparity: u8,
    disk_paths: &[String],
    force: bool,
    crypto_key: &DatasetKey<'_>,
) -> Result<(u64, usize), String> {
    format_pool_inner(
        pool_name,
        ashift,
        nparity,
        disk_paths,
        force,
        Some(crypto_key),
    )
}

fn format_pool_inner(
    pool_name: &str,
    ashift: u8,
    nparity: u8,
    disk_paths: &[String],
    force: bool,
    crypto_key: Option<&DatasetKey<'_>>,
) -> Result<(u64, usize), String> {
    if disk_paths.is_empty() {
        return Err(String::from("at least one disk image path is required"));
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in pool_name.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    for p in disk_paths {
        for b in p.as_bytes() {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
    }
    let pool_guid = (hash & 0x00FF_FFFF_FFFF_0000) | 1;
    let child_guids: Vec<u64> = (0..disk_paths.len())
        .map(|idx| {
            ((hash ^ ((idx as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)))
                & 0x0000_FFFF_FFFF_FFFF)
                | 1
        })
        .collect();

    let mut disk_sizes = Vec::with_capacity(disk_paths.len());
    let mut abs_paths = Vec::with_capacity(disk_paths.len());
    for path_str in disk_paths {
        let p = Path::new(path_str);
        if p.exists() && !force {
            let mut f = File::open(p).map_err(|e| format!("open `{path_str}`: {e}"))?;
            let mut hdr = [0u8; 4096];
            if f.read(&mut hdr).unwrap_or(0) > 0 && hdr.iter().any(|&b| b != 0) {
                return Err(format!("`{path_str}` is non-empty; pass -f to overwrite"));
            }
            if f.seek(SeekFrom::Start(VDEV_PHYS_OFFSET as u64)).is_ok()
                && f.read(&mut hdr).unwrap_or(0) > 0
                && hdr.iter().any(|&b| b != 0)
            {
                return Err(format!(
                    "`{path_str}` contains an existing ZFS label; pass -f to overwrite"
                ));
            }
        }
        let mut f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(p)
            .map_err(|e| format!("create `{path_str}`: {e}"))?;
        let cur_len = f
            .seek(SeekFrom::End(0))
            .map_err(|e| format!("seek `{path_str}`: {e}"))?;
        let target_len = if cur_len < DEFAULT_DISK_SIZE {
            f.set_len(DEFAULT_DISK_SIZE)
                .map_err(|e| format!("resize `{path_str}`: {e}"))?;
            DEFAULT_DISK_SIZE
        } else {
            cur_len & !((256 * 1024) - 1)
        };
        disk_sizes.push(target_len as usize);
        let abs = std::fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .display()
            .to_string();
        abs_paths.push(abs);
    }

    let min_disk_size = disk_sizes.iter().copied().min().unwrap_or(0) as u64;
    let req = PoolCreateReq {
        pool_name: pool_name.to_string(),
        ashift,
        nparity,
        disk_size: min_disk_size,
        child_guids: child_guids.clone(),
    };
    let frame = DevZfsTransportCodec::encode_request(&ZfsIoctlRequest::PoolCreate(req), 0, 0)
        .map_err(|e| format!("invalid ZFS_IOC_POOL_CREATE request: {e:?}"))?;
    let _ = DevZfsTransportCodec::decode_request(&frame)
        .map_err(|e| format!("decode ZFS_IOC_POOL_CREATE: {e:?}"))?;

    let mut b = PoolWriter::new(&disk_sizes, u64::from(ashift), nparity);
    let e = b.endian;

    // 1. Dataset objects (1..=5) and dataset objset_phys_t
    let (reg_blk, lay_hdr, lay_leaf) = build_sa_attr_zap_blocks(e)?;
    let reg_bp = b.alloc_and_write(&reg_blk, DMU_OT_SA_ATTR_REGISTRATION, 0, 1)?;
    let lay_bp0 = b.alloc_and_write(&lay_hdr, DMU_OT_SA_ATTR_LAYOUTS, 0, 1)?;
    let lay_bp1 = b.alloc_and_write(&lay_leaf, DMU_OT_SA_ATTR_LAYOUTS, 0, 1)?;

    let sa_master_blk = encode_micro_zap(&[("REGISTRY", 4), ("LAYOUTS", 5)], 0x5a46_5303, 512, e)?;
    let sa_master_bp = b.alloc_and_write(&sa_master_blk, DMU_OT_SA_MASTER_NODE, 0, 1)?;

    let master_blk = encode_micro_zap(&[("SA_ATTRS", 2), ("ROOT", 3)], 0x5a46_5304, 512, e)?;
    let master_bp = b.alloc_and_write(&master_blk, DMU_OT_MASTER_NODE, 0, 1)?;

    let root_dir_blk = encode_micro_zap(&[], 0x5a46_5305, 512, e)?;
    let root_dir_bp = b.alloc_and_write(&root_dir_blk, DMU_OT_DIRECTORY_CONTENTS, 0, 1)?;

    let mut ds_dnodes0 = vec![0u8; 16384];
    let ds_dnodes1 = vec![0u8; 16384];
    let write_dn = |buf: &mut [u8], idx: usize, dn: &DnodePhys| -> Result<(), String> {
        dn.write_to(&mut buf[idx * 512..(idx + 1) * 512])
            .map_err(|err| format!("write dnode {idx}: {err}"))
    };
    write_dn(
        &mut ds_dnodes0,
        1,
        &make_zap_dn(DMU_OT_MASTER_NODE, master_bp, 512, e),
    )?;
    write_dn(
        &mut ds_dnodes0,
        2,
        &make_zap_dn(DMU_OT_SA_MASTER_NODE, sa_master_bp, 512, e),
    )?;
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
    write_dn(&mut ds_dnodes0, 3, &root_dir_dn)?;
    write_dn(
        &mut ds_dnodes0,
        4,
        &make_zap_dn(DMU_OT_SA_ATTR_REGISTRATION, reg_bp, 4096, e),
    )?;
    let mut lay_dn = make_zap_dn(DMU_OT_SA_ATTR_LAYOUTS, lay_bp0, 1024, e);
    lay_dn.dn_maxblkid = 1;
    lay_dn.blkptrs = vec![lay_bp0, lay_bp1];
    lay_dn.dn_nblkptr = 2;
    lay_dn.dn_used = lay_bp0.dva[0].asize() + lay_bp1.dva[0].asize();
    write_dn(&mut ds_dnodes0, 5, &lay_dn)?;

    let ds_meta_bp0 = b.alloc_and_write(&ds_dnodes0, DMU_OT_DNODE, 0, 5)?;
    let ds_meta_bp1 = b.alloc_and_write(&ds_dnodes1, DMU_OT_DNODE, 0, 0)?;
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
    ds_meta_dn
        .write_to(&mut ds_objset[..512])
        .map_err(|err| format!("ds_meta_dn: {err}"))?;
    ds_objset[704..712].copy_from_slice(&e.write_u64(2)); // DMU_OST_ZFS = 2
    let ds_bp = b.alloc_and_write(&ds_objset, DMU_OT_OBJSET, 0, 1)?;

    // Build MOS config nvlist (object 15) first so we can reference it in object directory.
    let top_guid = if nparity == 0 {
        child_guids[0]
    } else {
        ((hash ^ 0xA5A5_5A5A_1234_5678) & 0x0000_FFFF_FFFF_FFFF) | 1
    };
    let children_sum: u64 = child_guids.iter().copied().fold(0u64, u64::wrapping_add);
    let guid_sum: u64 = if nparity == 0 {
        pool_guid.wrapping_add(child_guids[0])
    } else {
        pool_guid.wrapping_add(top_guid).wrapping_add(children_sum)
    };
    let asize = (METASLAB_COUNT as u64) << METASLAB_SHIFT;
    let build_vdev_tree = |with_children: bool| -> NvList {
        let mut vt = NvList::new();
        if nparity == 0 {
            vt.insert("type", NvValue::String(String::from("file")));
            vt.insert("id", NvValue::Uint64(0));
            vt.insert("guid", NvValue::Uint64(child_guids[0]));
            vt.insert("path", NvValue::String(abs_paths[0].clone()));
            vt.insert("whole_disk", NvValue::Uint64(0));
            vt.insert("ashift", NvValue::Uint64(u64::from(ashift)));
            vt.insert("asize", NvValue::Uint64(asize));
            vt.insert("is_log", NvValue::Uint64(0));
            vt.insert("create_txg", NvValue::Uint64(INIT_TXG));
            vt.insert("metaslab_array", NvValue::Uint64(5));
            vt.insert("metaslab_shift", NvValue::Uint64(METASLAB_SHIFT));
        } else {
            vt.insert("type", NvValue::String(String::from("raidz")));
            vt.insert("id", NvValue::Uint64(0));
            vt.insert("guid", NvValue::Uint64(top_guid));
            vt.insert("nparity", NvValue::Uint64(u64::from(nparity)));
            vt.insert("ashift", NvValue::Uint64(u64::from(ashift)));
            vt.insert("asize", NvValue::Uint64(asize));
            vt.insert("is_log", NvValue::Uint64(0));
            vt.insert("create_txg", NvValue::Uint64(INIT_TXG));
            vt.insert("metaslab_array", NvValue::Uint64(5));
            vt.insert("metaslab_shift", NvValue::Uint64(METASLAB_SHIFT));
            if with_children {
                let mut children = Vec::with_capacity(disk_paths.len());
                for (c_idx, &c_guid) in child_guids.iter().enumerate() {
                    let mut child = NvList::new();
                    child.insert("type", NvValue::String(String::from("file")));
                    child.insert("id", NvValue::Uint64(c_idx as u64));
                    child.insert("guid", NvValue::Uint64(c_guid));
                    child.insert("path", NvValue::String(abs_paths[c_idx].clone()));
                    child.insert("whole_disk", NvValue::Uint64(0));
                    child.insert("ashift", NvValue::Uint64(u64::from(ashift)));
                    child.insert("asize", NvValue::Uint64(asize));
                    children.push(child);
                }
                vt.insert("children", NvValue::NvListArray(children));
            }
        }
        vt
    };

    let mut root_vt = NvList::new();
    root_vt.insert("type", NvValue::String(String::from("root")));
    root_vt.insert("id", NvValue::Uint64(0));
    root_vt.insert("guid", NvValue::Uint64(pool_guid));
    root_vt.insert(
        "children",
        NvValue::NvListArray(vec![build_vdev_tree(true)]),
    );

    let mut mos_cfg_nvl = NvList::new();
    mos_cfg_nvl.insert("version", NvValue::Uint64(SPA_VERSION_FEATURES));
    mos_cfg_nvl.insert("name", NvValue::String(String::from(pool_name)));
    mos_cfg_nvl.insert("state", NvValue::Uint64(1));
    mos_cfg_nvl.insert("txg", NvValue::Uint64(INIT_TXG));
    mos_cfg_nvl.insert("pool_guid", NvValue::Uint64(pool_guid));
    mos_cfg_nvl.insert("vdev_children", NvValue::Uint64(1));
    mos_cfg_nvl.insert("vdev_tree", NvValue::NvList(root_vt));
    let mos_cfg_xdr = encode_xdr_nvlist(&mos_cfg_nvl);
    let mos_cfg_sz = mos_cfg_xdr.len() as u64;
    let mut mos_cfg_blk = vec![0u8; mos_cfg_xdr.len().max(512).next_multiple_of(512)];
    mos_cfg_blk[..mos_cfg_xdr.len()].copy_from_slice(&mos_cfg_xdr);
    let mos_cfg_bp = b.alloc_and_write(&mos_cfg_blk, DMU_OT_PACKED_NVLIST, 0, 1)?;

    let ffr_blk = encode_micro_zap(&[], 0x5a46_5323, 512, e)?;
    let ffr_bp = b.alloc_and_write(&ffr_blk, 27, 0, 1)?;
    let fdesc_blk = encode_micro_zap(&[], 0x5a46_5326, 512, e)?;
    let fdesc_bp = b.alloc_and_write(&fdesc_blk, 27, 0, 1)?;
    let ffw_blk = encode_micro_zap(
        &[
            ("com.delphix:empty_bpobj", 1),
            ("com.delphix:enabled_txg", 1),
            ("com.delphix:spacemap_histogram", METASLAB_COUNT as u64),
        ],
        0x5a46_5324,
        512,
        e,
    )?;
    let ffw_bp = b.alloc_and_write(&ffw_blk, 27, 0, 1)?;
    let fet_blk = encode_micro_zap(
        &[
            ("com.delphix:empty_bpobj", INIT_TXG),
            ("com.delphix:enabled_txg", INIT_TXG),
            ("com.delphix:spacemap_histogram", INIT_TXG),
        ],
        0x5a46_5325,
        512,
        e,
    )?;
    let fet_bp = b.alloc_and_write(&fet_blk, 27, 0, 1)?;

    // 2. MOS objects
    let obj_dir_blk = encode_micro_zap(
        &[
            ("root_dataset", 2),
            ("empty_bpobj", 14),
            ("sync_bplist", 34),
            ("free_bpobj", 35),
            ("config", 15),
            ("pool_props", 6),
            ("features_for_read", 23),
            ("features_for_write", 24),
            ("feature_descriptions", 25),
            ("feature_enabled_txg", 26),
        ],
        0x5a46_5311,
        4096,
        e,
    )?;
    let obj_dir_bp = b.alloc_and_write(&obj_dir_blk, DMU_OT_OBJECT_DIRECTORY, 0, 1)?;

    let child_dir_blk = encode_micro_zap(
        &[("$MOS", 16), ("$FREE", 17), ("$ORIGIN", 18)],
        0x5a46_5312,
        512,
        e,
    )?;
    let child_dir_bp = b.alloc_and_write(&child_dir_blk, DMU_OT_DSL_DIR_CHILD_MAP, 0, 1)?;
    let origin_snaps_blk = encode_micro_zap(&[("$ORIGIN", 22)], 0x5a46_5321, 512, e)?;
    let origin_snaps_bp =
        b.alloc_and_write(&origin_snaps_blk, DMU_OT_DSL_DATASET_SNAP_MAP, 0, 1)?;

    let props_entries: Vec<(&str, u64)> = match crypto_key {
        Some(DatasetKey::Raw(_)) => vec![("encryption", 8), ("keyformat", 1)],
        Some(DatasetKey::Passphrase(_)) => vec![
            ("encryption", 8),
            ("keyformat", 3), // ZFS_KEYFORMAT_PASSPHRASE = 3
            ("pbkdf2salt", 0x1122_3344_5566_7788),
            ("pbkdf2iters", 1000),
        ],
        _ => Vec::new(),
    };
    let props_blk = encode_micro_zap(&props_entries, 0x5a46_5313, 512, e)?;
    let props_bp = b.alloc_and_write(&props_blk, DMU_OT_DSL_PROPS, 0, 1)?;

    let (ddir_bp, dck_bp) = if let Some(ck) = crypto_key {
        let (wkey, kf, salt_val, iters_val) = match ck {
            DatasetKey::Raw(raw) => (
                WrappingKey::from_raw_slice(raw).map_err(|err| format!("raw key: {err}"))?,
                1u64,
                0u64,
                0u64,
            ),
            DatasetKey::Passphrase(pw) => (
                WrappingKey::from_passphrase(pw, 0x1122_3344_5566_7788, 1000)
                    .map_err(|err| format!("passphrase key: {err}"))?,
                3u64,
                0x1122_3344_5566_7788,
                1000,
            ),
            _ => {
                return Err(String::from(
                    "unsupported DatasetKey for format_encrypted_pool",
                ));
            }
        };
        let crypt_key = ZioCryptKey::from_unwrapped(
            ZioCryptSuite::Aes256Gcm,
            1,
            0xCAFE_BABE_0000_0001,
            [0x11u8; 32],
            [0x22u8; 64],
        );
        let wrapped = crypt_key
            .wrap(&wkey, [0x44u8; 12])
            .map_err(|err| format!("wrap key: {err}"))?;
        let dck_entries = vec![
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
            ("keyformat", FatZapValue::U64(kf)),
            ("pbkdf2salt", FatZapValue::U64(salt_val)),
            ("pbkdf2iters", FatZapValue::U64(iters_val)),
        ];
        let (dck_hdr, dck_leaf) = encode_fat_zap(&dck_entries, 0x5a46_5336, 16384, e)
            .map_err(|err| format!("dck fat_zap: {err}"))?;
        let dck_hdr_bp = b.alloc_and_write(&dck_hdr, 196, 0, 1)?;
        let dck_leaf_bp = b.alloc_and_write(&dck_leaf, 196, 0, 1)?;
        let ddir_zap = encode_micro_zap(&[("com.datto:crypto_key_obj", 36)], 0x5a46_5302, 512, e)?;
        let ddir_bp = b.alloc_and_write(&ddir_zap, 196, 0, 1)?;
        (Some(ddir_bp), Some((dck_hdr_bp, dck_leaf_bp)))
    } else {
        (None, None)
    };

    let snap_blk = encode_micro_zap(&[], 0x5a46_5314, 512, e)?;
    let snap_bp = b.alloc_and_write(&snap_blk, DMU_OT_DSL_DATASET_SNAP_MAP, 0, 1)?;

    let deadlist_blk = encode_micro_zap(&[], 0x5a46_5315, 512, e)?;
    let deadlist_bp = b.alloc_and_write(&deadlist_blk, DMU_OT_DEADLIST, 0, 1)?;

    let pool_props_blk = encode_micro_zap(&[], 0x5a46_5306, 512, e)?;
    let pool_props_bp = b.alloc_and_write(&pool_props_blk, 32, 0, 1)?; // DMU_OT_POOL_PROPS = 32

    let mut special_cdir_bps = Vec::new();
    for (cdir_obj, salt) in [
        (19usize, 0x5a46_5319u64),
        (27, 0x5a46_5327),
        (29, 0x5a46_5329),
    ] {
        let c_blk = encode_micro_zap(&[], salt, 512, e)?;
        let c_bp = b.alloc_and_write(&c_blk, DMU_OT_DSL_DIR_CHILD_MAP, 0, 1)?;
        special_cdir_bps.push((cdir_obj, c_bp));
    }
    let mut special_props_bps = Vec::new();
    for (p_obj, salt) in [
        (28usize, 0x5a46_5328u64),
        (30, 0x5a46_5330),
        (31, 0x5a46_5331),
    ] {
        let p_blk = encode_micro_zap(&[], salt, 512, e)?;
        let p_bp = b.alloc_and_write(&p_blk, DMU_OT_DSL_PROPS, 0, 1)?;
        special_props_bps.push((p_obj, p_bp));
    }
    let mut origin_dl_bps = Vec::new();
    for (idx, salt) in [(0usize, 0x5a46_5332u64), (1usize, 0x5a46_5333u64)] {
        let dl_blk = encode_micro_zap(&[], salt, 512, e)?;
        let dl_bp = b.alloc_and_write(&dl_blk, DMU_OT_DEADLIST, 0, 1)?;
        origin_dl_bps.push((idx, dl_bp));
    }

    let mut ms_arr_blk = vec![0u8; 512];
    for i in 0..METASLAB_COUNT {
        let sm_obj = 10u64 + i as u64;
        ms_arr_blk[i * 8..(i + 1) * 8].copy_from_slice(&e.write_u64(sm_obj));
    }
    let ms_arr_bp = b.alloc_and_write(&ms_arr_blk, DMU_OT_OBJECT_ARRAY, 0, 1)?;

    let sm0_rel = b.alloc_blocks(BLK_SZ);
    let mos_dnodes0_rel = b.alloc_blocks(16384);
    let mos_dnodes1_rel = b.alloc_blocks(16384);
    let mos_dnodes2_rel = b.alloc_blocks(16384);
    let mos_objset_rel = b.alloc_blocks(BLK_SZ);
    let total_bootstrap_bytes = b.next_rel_off;

    let blocks = total_bootstrap_bytes >> u64::from(ashift);
    let dbg_w = encode_sm_debug(2, 1, INIT_TXG);
    let alloc_w =
        encode_sm1(SpaceMapOp::Alloc, 0, blocks).map_err(|err| format!("sm1 alloc: {err}"))?;
    let mut sm0_blk = vec![0u8; BLK_SZ];
    sm0_blk[0..8].copy_from_slice(&e.write_u64(dbg_w));
    sm0_blk[8..16].copy_from_slice(&e.write_u64(alloc_w));
    let sm0_bp = b.write_block_at(sm0_rel, &sm0_blk, DMU_OT_SPACE_MAP, 0, 1)?;

    let mut mos_dnodes = vec![0u8; 16384];
    write_dn(
        &mut mos_dnodes,
        1,
        &make_zap_dn(DMU_OT_OBJECT_DIRECTORY, obj_dir_bp, 4096, e),
    )?;

    let mut ddir_bonus = vec![0u8; 256];
    ddir_bonus[0..8].copy_from_slice(&e.write_u64(1_700_000_000));
    ddir_bonus[8..16].copy_from_slice(&e.write_u64(3));
    ddir_bonus[32..40].copy_from_slice(&e.write_u64(4));
    ddir_bonus[80..88].copy_from_slice(&e.write_u64(7));
    if crypto_key.is_some() {
        ddir_bonus[104..112].copy_from_slice(&e.write_u64(1)); // DD_FLAG_USED_BREAKDOWN
    }
    let ddir_dn = DnodePhys {
        dn_type: if crypto_key.is_some() {
            196 // DMU_OTN_ZAP_METADATA so OpenZFS treats root DSL_DIR as ZAP
        } else {
            DMU_OT_DSL_DIR
        },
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
        dn_used: ddir_bp.map_or(0, |bp| bp.dva[0].asize()),
        blkptrs: vec![ddir_bp.unwrap_or_else(Blkptr::zero)],
        bonus: ddir_bonus,
        spill_bp: None,
        endian: e,
    };
    write_dn(&mut mos_dnodes, 2, &ddir_dn)?;

    let mut dset_bonus = vec![0u8; 320];
    dset_bonus[0..8].copy_from_slice(&e.write_u64(2));
    dset_bonus[8..16].copy_from_slice(&e.write_u64(22)); // ds_prev_snap_obj = 22 ($ORIGIN@origin)
    dset_bonus[32..40].copy_from_slice(&e.write_u64(8));
    dset_bonus[48..56].copy_from_slice(&e.write_u64(1_700_000_000));
    dset_bonus[56..64].copy_from_slice(&e.write_u64(INIT_TXG));
    dset_bonus[64..72].copy_from_slice(&e.write_u64(9));
    dset_bonus[104..112].copy_from_slice(&e.write_u64(0x1234_5678_0000_0001));
    dset_bonus[112..120].copy_from_slice(&e.write_u64(0x1234_5678_0000_0002));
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
    write_dn(&mut mos_dnodes, 3, &dset_dn)?;
    write_dn(
        &mut mos_dnodes,
        4,
        &make_zap_dn(DMU_OT_DSL_DIR_CHILD_MAP, child_dir_bp, 512, e),
    )?;
    write_dn(
        &mut mos_dnodes,
        5,
        &make_zap_dn(DMU_OT_OBJECT_ARRAY, ms_arr_bp, 512, e),
    )?;
    write_dn(&mut mos_dnodes, 6, &make_zap_dn(32, pool_props_bp, 512, e))?;
    write_dn(
        &mut mos_dnodes,
        7,
        &make_zap_dn(DMU_OT_DSL_PROPS, props_bp, 512, e),
    )?;
    write_dn(
        &mut mos_dnodes,
        8,
        &make_zap_dn(DMU_OT_DSL_DATASET_SNAP_MAP, snap_bp, 512, e),
    )?;
    let mut deadlist_dn = make_zap_dn(DMU_OT_DEADLIST, deadlist_bp, 512, e);
    deadlist_dn.dn_bonustype = 51; // DMU_OT_DEADLIST_HDR
    deadlist_dn.dn_bonuslen = 24;
    deadlist_dn.bonus = vec![0u8; 24];
    write_dn(&mut mos_dnodes, 9, &deadlist_dn)?;

    for ms_idx in 0..METASLAB_COUNT {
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
        write_dn(&mut mos_dnodes, obj as usize, &sm_dn)?;
    }

    let empty_bpobj_dn = DnodePhys {
        dn_type: DMU_OT_BPOBJ,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 1,
        dn_bonustype: DMU_OT_BPOBJ_HDR,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: (16384 / 512) as u16,
        dn_bonuslen: 48,
        dn_extra_slots: 0,
        dn_maxblkid: 0,
        dn_used: 0,
        blkptrs: vec![Blkptr::zero()],
        bonus: vec![0u8; 48],
        spill_bp: None,
        endian: e,
    };
    write_dn(&mut mos_dnodes, 14, &empty_bpobj_dn)?;

    let mut cfg_dn = DnodePhys {
        dn_type: DMU_OT_PACKED_NVLIST,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 1,
        dn_bonustype: DMU_OT_PACKED_NVLIST_SIZE,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: (mos_cfg_blk.len() / 512) as u16,
        dn_bonuslen: 8,
        dn_extra_slots: 0,
        dn_maxblkid: 0,
        dn_used: mos_cfg_bp.dva[0].asize(),
        blkptrs: vec![mos_cfg_bp],
        bonus: e.write_u64(mos_cfg_sz).to_vec(),
        spill_bp: None,
        endian: e,
    };
    let _ = &mut cfg_dn;
    write_dn(&mut mos_dnodes, 15, &cfg_dn)?;

    // Objects 16..=18: $MOS, $FREE, $ORIGIN special DSL directories (parent_dir_obj = 2)
    // Each directory must own distinct child_dir_zapobj and props_zapobj.
    for (obj, cdir_obj, props_obj) in [(16usize, 27usize, 28usize), (17, 29, 30), (18, 19, 31)] {
        let mut special_bonus = vec![0u8; 256];
        special_bonus[0..8].copy_from_slice(&e.write_u64(1_700_000_000));
        if obj == 18 {
            special_bonus[8..16].copy_from_slice(&e.write_u64(20)); // $ORIGIN head_dataset_obj = 20
        }
        special_bonus[16..24].copy_from_slice(&e.write_u64(2)); // parent_dir_obj = 2
        special_bonus[32..40].copy_from_slice(&e.write_u64(cdir_obj as u64));
        special_bonus[80..88].copy_from_slice(&e.write_u64(props_obj as u64));
        let s_dn = DnodePhys {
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
            bonus: special_bonus,
            spill_bp: None,
            endian: e,
        };
        write_dn(&mut mos_dnodes, obj, &s_dn)?;
    }
    for (cdir_obj, c_bp) in special_cdir_bps {
        write_dn(
            &mut mos_dnodes,
            cdir_obj,
            &make_zap_dn(DMU_OT_DSL_DIR_CHILD_MAP, c_bp, 512, e),
        )?;
    }
    for (p_obj, p_bp) in special_props_bps {
        write_dn(
            &mut mos_dnodes,
            p_obj,
            &make_zap_dn(DMU_OT_DSL_PROPS, p_bp, 512, e),
        )?;
    }

    // Object 20: $ORIGIN head dsl_dataset; Object 21: $ORIGIN snapnames; Object 22: $ORIGIN@origin snap
    for (obj, prev_snap, next_snap, snap_zap, dl_obj) in [
        (20usize, 22u64, 0u64, 21u64, 32u64),
        (22usize, 0u64, 20u64, 0u64, 33u64),
    ] {
        let mut o_bonus = vec![0u8; 320];
        o_bonus[0..8].copy_from_slice(&e.write_u64(18)); // ds_dir_obj = 18
        o_bonus[8..16].copy_from_slice(&e.write_u64(prev_snap)); // ds_prev_snap_obj
        o_bonus[24..32].copy_from_slice(&e.write_u64(next_snap)); // ds_next_snap_obj
        o_bonus[32..40].copy_from_slice(&e.write_u64(snap_zap)); // ds_snapnames_zapobj
        if obj == 22 {
            o_bonus[40..48].copy_from_slice(&e.write_u64(1)); // ds_num_children >= 1 for $ORIGIN@origin
        }
        o_bonus[48..56].copy_from_slice(&e.write_u64(1_700_000_000));
        o_bonus[56..64].copy_from_slice(&e.write_u64(INIT_TXG));
        o_bonus[64..72].copy_from_slice(&e.write_u64(dl_obj)); // ds_deadlist_obj
        o_bonus[104..112].copy_from_slice(&e.write_u64(0x1234_5678_0000_0010 + obj as u64));
        o_bonus[112..120].copy_from_slice(&e.write_u64(0x1234_5678_0000_0020 + obj as u64));
        let o_dn = DnodePhys {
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
            bonus: o_bonus,
            spill_bp: None,
            endian: e,
        };
        write_dn(&mut mos_dnodes, obj, &o_dn)?;
    }
    write_dn(
        &mut mos_dnodes,
        21,
        &make_zap_dn(DMU_OT_DSL_DATASET_SNAP_MAP, origin_snaps_bp, 512, e),
    )?;

    let mut mos_dnodes1 = vec![0u8; 16384];
    for (idx, dl_bp) in origin_dl_bps {
        let mut dl_dn = make_zap_dn(DMU_OT_DEADLIST, dl_bp, 512, e);
        dl_dn.dn_bonustype = 51; // DMU_OT_DEADLIST_HDR
        dl_dn.dn_bonuslen = 24;
        dl_dn.bonus = vec![0u8; 24];
        write_dn(&mut mos_dnodes1, idx, &dl_dn)?;
    }
    write_dn(&mut mos_dnodes1, 2, &empty_bpobj_dn)?;
    write_dn(&mut mos_dnodes1, 3, &empty_bpobj_dn)?;
    let mut mos_dnodes1_fill = 4u64;
    if let Some((dck_hdr_bp, dck_leaf_bp)) = dck_bp {
        let dck_dn = DnodePhys {
            dn_type: 196,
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
            dn_used: dck_hdr_bp.dva[0].asize() + dck_leaf_bp.dva[0].asize(),
            blkptrs: vec![dck_hdr_bp, dck_leaf_bp, Blkptr::zero()],
            bonus: Vec::new(),
            spill_bp: None,
            endian: e,
        };
        write_dn(&mut mos_dnodes1, 4, &dck_dn)?;
        mos_dnodes1_fill = 5;
    }

    for (obj, bp) in [
        (23usize, ffr_bp),
        (24usize, ffw_bp),
        (25usize, fdesc_bp),
        (26usize, fet_bp),
    ] {
        write_dn(&mut mos_dnodes, obj, &make_zap_dn(27, bp, 512, e))?;
    }

    let mos_dnodes0_bp = b.write_block_at(mos_dnodes0_rel, &mos_dnodes, DMU_OT_DNODE, 0, 31)?;
    let mos_dnodes1_bp = b.write_block_at(
        mos_dnodes1_rel,
        &mos_dnodes1,
        DMU_OT_DNODE,
        0,
        mos_dnodes1_fill,
    )?;
    let mos_dnodes2_bp =
        b.write_block_at(mos_dnodes2_rel, &vec![0u8; 16384], DMU_OT_DNODE, 0, 0)?;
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
    mos_meta_dn
        .write_to(&mut mos_objset[..512])
        .map_err(|err| format!("mos_meta_dn: {err}"))?;
    mos_objset[704..712].copy_from_slice(&e.write_u64(1)); // DMU_OST_META = 1
    let rootbp = b.write_block_at(mos_objset_rel, &mos_objset, DMU_OT_OBJSET, 0, 1)?;

    // 3. Write 4x 256 KiB VDEV labels + active Uberblock on every disk.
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
    let ub_sz = uberblock_size_for_ashift(u64::from(ashift));
    let slot = (INIT_TXG as usize) & 31;

    for (disk_idx, disk_path) in disk_paths.iter().enumerate() {
        let vdev_tree = build_vdev_tree(true);

        let mut cfg = NvList::new();
        cfg.insert("version", NvValue::Uint64(SPA_VERSION_FEATURES));
        cfg.insert("name", NvValue::String(String::from(pool_name)));
        cfg.insert("state", NvValue::Uint64(1)); // POOL_STATE_EXPORTED
        cfg.insert("txg", NvValue::Uint64(INIT_TXG));
        cfg.insert("pool_guid", NvValue::Uint64(pool_guid));
        cfg.insert("top_guid", NvValue::Uint64(top_guid));
        cfg.insert("guid", NvValue::Uint64(child_guids[disk_idx]));
        cfg.insert("vdev_children", NvValue::Uint64(1));
        cfg.insert("vdev_tree", NvValue::NvList(vdev_tree));
        cfg.insert("features_for_read", NvValue::NvList(NvList::new()));

        let dsize = disk_sizes[disk_idx] as u64;
        for l in 0..VDEV_LABELS {
            let phys_off = vdev_label_offset(dsize, l, VDEV_PHYS_OFFSET as u64)
                .map_err(|err| format!("vdev_label_offset phys: {err}"))?;
            let phys = format_vdev_phys(&cfg, phys_off, e)?;
            b.disks[disk_idx][phys_off as usize..phys_off as usize + phys.len()]
                .copy_from_slice(&phys);

            let ub_off =
                vdev_label_offset(dsize, l, (VDEV_UBERBLOCK_RING_OFFSET + slot * ub_sz) as u64)
                    .map_err(|err| format!("vdev_label_offset ub: {err}"))?;
            let mut slot_buf = vec![0u8; ub_sz];
            ub.write_slot(&mut slot_buf, ub_off, e)
                .map_err(|err| format!("write_slot: {err}"))?;
            b.disks[disk_idx][ub_off as usize..ub_off as usize + ub_sz].copy_from_slice(&slot_buf);
        }

        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(disk_path)
            .map_err(|err| format!("write `{disk_path}`: {err}"))?;
        f.write_all(&b.disks[disk_idx])
            .map_err(|err| format!("write_all `{disk_path}`: {err}"))?;
        f.sync_all()
            .map_err(|err| format!("sync `{disk_path}`: {err}"))?;
    }

    Ok((pool_guid, disk_paths.len()))
}
