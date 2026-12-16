//! Deterministic positive-path stress tests. Only construct valid in-memory
//! records and compare with the original values or an independent page model.

#![forbid(unsafe_code)]

use moss_zfs::blkptr::DMU_OT_INTENT_LOG;
use moss_zfs::dmu::encode_micro_zap;
use moss_zfs::{
    Blkptr, ChecksumAlgorithm, CompressionAlgo, Dva, Endianness, ExtentTree, FatZapValue, NvList,
    NvValue, SA_MAGIC, SaDecoded, SaTable, SliceDevice, SpaceMapEntry, SpaceMapOp,
    VDEV_LABEL_START_SIZE, ZilHeader, ZilIntent, ZilRecord, ZioCksum, decode_spacemap_stream,
    decode_xdr_nvlist, encode_fat_zap, encode_sm_debug, encode_sm1, encode_sm2, encode_xdr_nvlist,
    format_zil_block, parse_fat_zap_leaf, parse_micro_zap, scan_zil_chain, zfs_lz4_decompress,
    zfs_zle_decompress, zfs_zstd_decompress,
};

const ORDERS: [Endianness; 2] = [Endianness::Little, Endianness::Big];

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 157 + len) as u8).collect()
}

#[test]
fn literal_codecs_agree_across_length_boundaries() {
    for len in (1..=280).chain([509, 510, 511, 512, 1024, 4096, 16384]) {
        let plain = payload(len);
        let mut lz4 = vec![0; 4];
        lz4.push((len.min(15) << 4) as u8);
        if len >= 15 {
            lz4.extend(std::iter::repeat_n(255, (len - 15) / 255));
            lz4.push(((len - 15) % 255) as u8);
        }
        lz4.extend_from_slice(&plain);
        let compressed = (lz4.len() - 4) as u32;
        lz4[..4].copy_from_slice(&compressed.to_be_bytes());

        let mut zle = Vec::new();
        for run in plain.chunks(64) {
            zle.push((run.len() - 1) as u8);
            zle.extend_from_slice(run);
        }

        // Magicless ZSTD single segment with four-byte FCS and a final raw block.
        let mut zstd = (len as u32 + 8).to_be_bytes().to_vec();
        zstd.extend_from_slice(&[3, 0, 0x29, 0x0b, 0xa0]);
        zstd.extend_from_slice(&(len as u32).to_le_bytes());
        zstd.extend_from_slice(&((len as u32) << 3 | 1).to_le_bytes()[..3]);
        zstd.extend_from_slice(&plain);
        let mut out = vec![0; len];
        zfs_lz4_decompress(&lz4, &mut out).unwrap();
        assert_eq!(out, plain);
        out.fill(0xff);
        zfs_zle_decompress(&zle, &mut out).unwrap();
        assert_eq!(out, plain);
        out.fill(0xaa);
        let meta = zfs_zstd_decompress(&zstd, &mut out).unwrap();
        assert_eq!(meta.compressed_len, len + 8);
        assert_eq!(out, plain);
    }
}

#[test]
fn nested_xdr_zap_and_sa_preserve_values() {
    let mut table = SaTable::new();
    table.register_attr(1, 0, 0, "ZPL_SYMLINK");
    table.register_attr(2, 8, 0, "ZPL_SIZE");
    table.register_layout(2, vec![1, 2]);
    for len in 1..=128 {
        let bytes = payload(len);
        let name = "n".repeat(1 + (len - 1) % 49);
        let value = (len as u64) * 0x0102_0304_0506_0708;
        let mut child = NvList::new();
        child.insert(&name, NvValue::ByteArray(bytes.clone()));
        child.insert("size", NvValue::Uint64(value));
        let mut parent = NvList::new();
        parent.insert("children", NvValue::NvListArray(vec![child]));
        let wire = encode_xdr_nvlist(&parent);
        assert_eq!(decode_xdr_nvlist(&wire).unwrap(), (parent, wire.len()));
        for endian in ORDERS {
            let micro = encode_micro_zap(&[(&name, value)], 37, 512, endian).unwrap();
            let small = parse_micro_zap(&micro, endian).unwrap();
            assert_eq!(small.len(), 1);
            assert_eq!(small[0].name, name);
            assert_eq!(small[0].raw_value, value.to_be_bytes());
            let entries = [
                (&*name, FatZapValue::U64(value)),
                ("bytes", FatZapValue::Bytes(&bytes)),
            ];
            let (_, leaf) = encode_fat_zap(&entries, 37, 4096, endian).unwrap();
            let mut large = Vec::new();
            parse_fat_zap_leaf(&leaf, endian, &mut large).unwrap();
            assert_eq!(large.len(), 2);
            assert!(large.contains(&small[0]));
            assert!(
                large
                    .iter()
                    .any(|e| e.name == "bytes" && e.int_size == 1 && e.raw_value == bytes)
            );

            // Patching a fixed attribute after a variable one must respect padding.
            let layout = (1u16 << 10) | 2;
            let mut bonus = match endian {
                Endianness::Little => [
                    SA_MAGIC.to_le_bytes().as_slice(),
                    &layout.to_le_bytes(),
                    &(len as u16).to_le_bytes(),
                ]
                .concat(),
                Endianness::Big => [
                    SA_MAGIC.to_be_bytes().as_slice(),
                    &layout.to_be_bytes(),
                    &(len as u16).to_be_bytes(),
                ]
                .concat(),
            };
            bonus.extend_from_slice(&bytes);
            bonus.resize(bonus.len().next_multiple_of(8) + 8, 0);
            let field = endian.write_u64(value);
            assert!(
                table
                    .patch_sa_attr_bytes(&mut bonus, endian, "ZPL_SIZE", &field)
                    .unwrap()
            );
            let mut decoded = SaDecoded::default();
            table.parse_sa_buffer(&bonus, endian, &mut decoded).unwrap();
            assert_eq!(decoded.values[&1], bytes);
            assert_eq!(decoded.values[&2], field);
        }
    }
}

#[test]
fn replay_two_log_blocks_at_every_checkpoint() {
    let base = VDEV_LABEL_START_SIZE as usize;
    let mut image = vec![0; base + 8192];
    for endian in ORDERS {
        let records: Vec<_> = (1..=16)
            .map(|seq| ZilRecord {
                txg: 42,
                seq,
                intent: if seq % 8 == 0 {
                    ZilIntent::Commit
                } else {
                    ZilIntent::Write {
                        ino: 11,
                        offset: seq * 512,
                        data: payload(seq as usize * 17),
                    }
                },
            })
            .collect();
        let mut next = Blkptr::zero();
        for i in (0..2).rev() {
            let mut bp = Blkptr::zero();
            bp.dva[0] = Dva::from_fields(0, (i * 4096) as u64, 4096, false);
            bp.prop = Blkptr::pack_prop(
                4096,
                4096,
                CompressionAlgo::Off,
                ChecksumAlgorithm::Zilog2,
                DMU_OT_INTENT_LOG,
                0,
                false,
                false,
                endian,
            );
            bp.birth_word[1] = 42;
            bp.cksum = ZioCksum::new([42, 11, 5, i as u64 + 1]);
            let block =
                format_zil_block(&records[i * 8..][..8], next, 4096, bp.cksum, endian).unwrap();
            image[base + i * 4096..][..4096].copy_from_slice(&block);
            next = bp;
        }
        let device = SliceDevice::new(&image);
        let mut header = ZilHeader::empty();
        header.zh_log = next;
        for checkpoint in 0..=records.len() {
            header.zh_replay_seq = checkpoint as u64;
            let saved = ZilHeader::parse(&header.to_bytes(endian), endian).unwrap();
            let suffix = scan_zil_chain(&device, &saved, 2).unwrap();
            assert_eq!(suffix, records[checkpoint..]);
        }
    }
}

#[test]
fn encrypted_raidz_stripes_roundtrip_every_recoverable_column_set() {
    use moss_zfs::{
        IvNonceGenerator, RaidzParity, aes_gcm_decrypt, aes_gcm_encrypt, raidz_generate_parity,
        raidz_reconstruct_slices,
    };

    let key = [0x5a; 32];
    let mut nonces = IvNonceGenerator::new(7, 0).unwrap();
    for parity in [RaidzParity::Raidz1, RaidzParity::Raidz2] {
        let n = parity.nparity();
        for width in [1, 2, 3, 7] {
            // Give the final data column a shorter tail, as in a partial row.
            let len = 1024 * width - 512;
            let plain = payload(len);
            let iv = nonces.next_iv_strict().unwrap();
            let mut encrypted = vec![0; len];
            let tag = aes_gcm_encrypt(&key, &iv, b"stripe", &plain, &mut encrypted).unwrap();
            let data: Vec<_> = encrypted.chunks(1024).collect();
            let mut p = vec![0; data[0].len()];
            let mut q = vec![0; p.len()];
            raidz_generate_parity(parity, &data, &mut p, (n == 2).then_some(&mut q)).unwrap();
            let mut original = vec![p];
            if n == 2 {
                original.push(q);
            }
            original.extend(data.into_iter().map(<[u8]>::to_vec));
            for first in 0..original.len() {
                let end = if n == 1 { first + 1 } else { original.len() };
                for second in first..end {
                    let cols = [first, second];
                    let missing = &cols[..if first == second { 1 } else { 2 }];
                    let mut recovered = original.clone();
                    for &col in missing {
                        recovered[col].fill(0);
                    }
                    let mut slices: Vec<_> = recovered.iter_mut().map(Vec::as_mut_slice).collect();
                    raidz_reconstruct_slices(parity, &mut slices, missing).unwrap();
                    assert_eq!(recovered, original);
                    let mut decoded = vec![0; len];
                    aes_gcm_decrypt(
                        &key,
                        &iv,
                        b"stripe",
                        &recovered[n..].concat(),
                        &tag,
                        &mut decoded,
                    )
                    .unwrap();
                    assert_eq!(decoded, plain);
                }
            }
        }
    }
}

#[test]
fn mixed_space_map_stream_matches_page_model() {
    const PAGE: u64 = 4096;
    for endian in ORDERS {
        let mut stream = Vec::new();
        let mut expected = Vec::new();
        // Odd strides permute all 256 pages. Use different release order to
        // exercise splitting and coalescing repeatedly across TXG boundaries.
        for txg in 1..=16 {
            stream.extend_from_slice(&endian.write_u64(encode_sm_debug(0, 1, txg)));
            for (op, stride) in [(SpaceMapOp::Alloc, 17), (SpaceMapOp::Free, 83)] {
                for i in 0..256 {
                    let page = (i * stride + txg) % 256;
                    if i % 2 == 0 {
                        stream
                            .extend_from_slice(&endian.write_u64(encode_sm1(op, page, 1).unwrap()));
                    } else {
                        for word in encode_sm2(0, op, page, 1).unwrap() {
                            stream.extend_from_slice(&endian.write_u64(word));
                        }
                    }
                    expected.push((op, page));
                }
            }
        }
        let mut live = [false; 256];
        let mut tree = ExtentTree::new();
        let mut operations = expected.into_iter();
        let mut generation = 0;
        for entry in decode_spacemap_stream(&stream, endian).unwrap() {
            let (op, page) = match entry {
                SpaceMapEntry::Debug { txg, .. } => {
                    generation += 1;
                    assert_eq!(generation, txg);
                    assert!(tree.is_empty());
                    continue;
                }
                SpaceMapEntry::OneWord {
                    op,
                    offset_units,
                    run_units: 1,
                }
                | SpaceMapEntry::TwoWord {
                    op,
                    offset_units,
                    run_units: 1,
                    vdev_id: 0,
                } => (op, offset_units),
                _ => panic!("unexpected space-map extent"),
            };
            assert_eq!(operations.next(), Some((op, page)));
            let allocated = op == SpaceMapOp::Alloc;
            assert_ne!(live[page as usize], allocated);
            live[page as usize] = allocated;
            if allocated {
                tree.add(page * PAGE, PAGE).unwrap();
            } else {
                tree.remove(page * PAGE, PAGE).unwrap();
            }
            assert_eq!(
                tree.total_bytes(),
                live.iter().filter(|&&v| v).count() as u64 * PAGE
            );
            let mut observed = [false; 256];
            for extent in tree.iter() {
                assert_eq!((extent.start | extent.len) % PAGE, 0);
                let range = (extent.start / PAGE) as usize..(extent.end().unwrap() / PAGE) as usize;
                observed[range].fill(true);
            }
            assert_eq!(observed, live);
        }
        assert_eq!(generation, 16);
        assert!(operations.next().is_none() && tree.is_empty());
    }
}
