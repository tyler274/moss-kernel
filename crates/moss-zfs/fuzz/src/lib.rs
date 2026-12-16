//! Shared bounded panic-free parser/reconstruction entry points for `moss-zfs` libFuzzer
//! targets and deterministic corpus replay tests.

#![forbid(unsafe_code)]

use moss_zfs::dmu::{DnodePhys, DslDatasetPhys, DslDirPhys, ObjsetPhys};
use moss_zfs::raidz::{
    RaidzParity, raidz_generate_parity, raidz_reconstruct_slices, vdev_raidz_map_alloc,
};
use moss_zfs::sa::SaDecoded;
use moss_zfs::spacemap::{ExtentTree, SpaceMapEntry, SpaceMapPhys, decode_spacemap_stream};
use moss_zfs::zio::{ZioReadContext, read_block, read_embedded_bp};
use moss_zfs::{
    Blkptr, CompressionAlgo, Endianness, SaTable, SliceDevice, VdevLabelConfig, decode_sa_dxattrs,
    decode_xdr_nvlist, decode_zpl_dirent, decompress, parse_fat_zap_leaf, parse_micro_zap,
    zfs_zstd_parse_header,
};

const MAX_FUZZ_DECOMPRESS_LEN: usize = 64 * 1024;
const MAX_FUZZ_RAIDZ_STRIPE_LEN: usize = 4096;

pub fn fuzz_xdr_nvlist(data: &[u8]) {
    if let Ok((nvl, _)) = decode_xdr_nvlist(data) {
        let _ = VdevLabelConfig::from_nvlist(&nvl);
    }
}

pub fn fuzz_blkptr_gang(data: &[u8]) {
    if data.len() < 128 {
        return;
    }
    let bp_raw: [u8; 128] = data[..128].try_into().unwrap();
    let rest = &data[128..];
    for endian in [Endianness::Little, Endianness::Big] {
        let bp = Blkptr::from_bytes(&bp_raw, endian);
        let _ = (
            bp.is_hole(),
            bp.is_gang(),
            bp.is_embedded(),
            bp.uses_crypt(),
            bp.lsize(),
            bp.psize(),
            bp.level(),
            bp.checksum(),
            bp.compression(),
        );
        if bp.is_embedded() {
            let _ = read_embedded_bp(&bp);
        }
        // Bound synthetic device-backed `read_block` to at most 256 KiB lsize so fuzz mutations
        // cannot trigger multi-megabyte zero-allocations in `read_block`.
        if !rest.is_empty() && bp.lsize() <= 256 * 1024 && bp.psize() <= 256 * 1024 {
            let dev = SliceDevice::new(rest);
            let ctx = ZioReadContext::default();
            let _ = read_block(&dev, &bp, &ctx);
        }
    }
}

pub fn fuzz_compress_codecs(data: &[u8]) {
    if data.len() < 3 {
        return;
    }
    let algo = match data[0] & 3 {
        0 => CompressionAlgo::Lz4,
        1 => CompressionAlgo::Zle,
        2 => CompressionAlgo::Zstd,
        _ => CompressionAlgo::Empty,
    };
    let raw_lsize = u16::from_le_bytes([data[1], data[2]]) as usize;
    let lsize = raw_lsize.clamp(1, MAX_FUZZ_DECOMPRESS_LEN);
    let src = &data[3..];
    if algo == CompressionAlgo::Zstd {
        let _ = zfs_zstd_parse_header(src);
    }
    let _ = decompress(algo, src, lsize);
}

pub fn fuzz_zap_sa(data: &[u8]) {
    for endian in [Endianness::Little, Endianness::Big] {
        let _ = parse_micro_zap(data, endian);
        let mut fat_entries = Vec::new();
        let _ = parse_fat_zap_leaf(data, endian, &mut fat_entries);
        let _ = DnodePhys::parse(data, endian);
        let _ = ObjsetPhys::parse(data, endian);
        let _ = DslDirPhys::parse(data, endian);
        let _ = DslDatasetPhys::parse(data, endian);

        let mut table = SaTable::new();
        table.register_attr(0, 8, 0, "ZPL_MODE");
        table.register_attr(1, 8, 0, "ZPL_SIZE");
        table.register_layout(2, vec![0, 1]);
        let mut decoded = SaDecoded::default();
        let _ = table.parse_sa_buffer(data, endian, &mut decoded);
    }
    let _ = decode_sa_dxattrs(data);
    if data.len() >= 8 {
        let val = u64::from_le_bytes(data[..8].try_into().unwrap());
        let _ = decode_zpl_dirent(val);
    }
}

pub fn fuzz_spacemap_sm1_sm2(data: &[u8]) {
    for endian in [Endianness::Little, Endianness::Big] {
        let _ = SpaceMapPhys::parse(data, endian);
        if let Ok(entries) = decode_spacemap_stream(data, endian) {
            let mut tree = ExtentTree::new();
            for entry in entries.into_iter().take(256) {
                match entry {
                    SpaceMapEntry::OneWord {
                        op,
                        offset_units,
                        run_units,
                    }
                    | SpaceMapEntry::TwoWord {
                        op,
                        offset_units,
                        run_units,
                        ..
                    } => {
                        let Some(start) = offset_units.checked_shl(12) else {
                            continue;
                        };
                        let Some(len) = run_units.checked_shl(12) else {
                            continue;
                        };
                        match op {
                            moss_zfs::SpaceMapOp::Alloc => {
                                let _ = tree.add(start, len);
                            }
                            moss_zfs::SpaceMapOp::Free => {
                                let _ = tree.remove(start, len);
                            }
                        }
                    }
                    SpaceMapEntry::Debug { .. } => {}
                }
            }
        }
    }
}

pub fn fuzz_raidz_reconstruct(data: &[u8]) {
    if data.len() < 8 {
        return;
    }
    let parity = if (data[0] & 1) == 0 {
        RaidzParity::Raidz1
    } else {
        RaidzParity::Raidz2
    };
    let ashift = 9u32 + u32::from(data[1] & 3);
    let dcols = 3usize + usize::from(data[2] & 3); // 3..=6
    let offset = u64::from(data[3]) << ashift;
    let size = (u64::from(data[4] & 7) + 1) << ashift;
    let fail_a = usize::from(data[5]) % dcols;
    let fail_b = usize::from(data[6]) % dcols;
    let payload_seed = &data[7..];

    let Ok(map) = vdev_raidz_map_alloc(offset, size, ashift, dcols, parity) else {
        return;
    };
    if map
        .cols
        .iter()
        .any(|c| c.size == 0 || c.size as usize > MAX_FUZZ_RAIDZ_STRIPE_LEN)
    {
        return;
    }

    let nparity = map.firstdatacol;
    let mut cols: Vec<Vec<u8>> = map
        .cols
        .iter()
        .map(|c| vec![0u8; c.size as usize])
        .collect();
    if !payload_seed.is_empty() {
        for (i, col) in cols.iter_mut().enumerate().skip(nparity) {
            for (j, slot) in col.iter_mut().enumerate() {
                *slot = payload_seed[(i * 31 + j) % payload_seed.len()];
            }
        }
    }
    {
        let (par_bufs, data_bufs) = cols.split_at_mut(nparity);
        let data_refs: Vec<&[u8]> = data_bufs.iter().map(|v| v.as_slice()).collect();
        let gen_res = match nparity {
            1 => raidz_generate_parity(parity, &data_refs, &mut par_bufs[0], None),
            2 => {
                let (p, q) = par_bufs.split_at_mut(1);
                raidz_generate_parity(parity, &data_refs, &mut p[0], Some(&mut q[0]))
            }
            _ => return,
        };
        if gen_res.is_err() {
            return;
        }
    }

    let active = cols.len();
    let mut failed = vec![fail_a % active];
    cols[failed[0]].fill(0);
    if matches!(parity, RaidzParity::Raidz2) && (fail_b % active) != failed[0] {
        let fb = fail_b % active;
        cols[fb].fill(0);
        failed.push(fb);
    }
    let mut slices: Vec<&mut [u8]> = cols.iter_mut().map(|v| v.as_mut_slice()).collect();
    let _ = raidz_reconstruct_slices(parity, &mut slices, &failed);
}
