//! Positive-path specifications shared by bounded Kani proofs and host tests.
//! Construct valid inputs directly: success is required, not an implication.

use crate::blkptr::{Blkptr, CompressionAlgo, Dva, EmbeddedType};
use crate::checksum::Endianness;
use crate::compress::{lz4_decompress_block, zfs_zle_decompress, zfs_zstd_parse_header};
use crate::crypto::{WrappingKey, ZioCryptSuite, ct_eq_32};
use crate::label::{
    VDEV_LABEL_SIZE, VDEV_MIN_LABELS_DEVICE_SIZE, VDEV_UBERBLOCK_RING, aligned_vdev_size,
    vdev_label_bases, vdev_label_offset,
};
use crate::uberblock::{uberblock_count_for_ashift, uberblock_size_for_ashift};
use crate::zil::{ZIL_LR_HEADER_SIZE, ZilHeader, ZilRecordHeader};

fn label_locations(size: u64, inner: u32) {
    let size = size.max(VDEV_MIN_LABELS_DEVICE_SIZE);
    let aligned = aligned_vdev_size(size).unwrap();
    let width = VDEV_LABEL_SIZE as u64;
    let offset = u64::from(inner) % width;
    let bases = vdev_label_bases(size).unwrap();
    assert_eq!(bases[0], 0);
    assert_eq!(bases[3] + width, aligned);
    assert!(aligned <= size && size - aligned < width);
    for i in 0..4 {
        let physical = vdev_label_offset(aligned, i, offset).unwrap();
        assert_eq!(physical, bases[i] + offset);
        assert!(physical < aligned);
        if i > 0 {
            assert!(bases[i - 1] + width <= bases[i]);
        }
    }
}

fn ring_rotation(ashift: u64, txg: u64) {
    let count = uberblock_count_for_ashift(ashift);
    let size = uberblock_size_for_ashift(ashift);
    assert!(count.is_power_of_two() && count > 1);
    assert_eq!(count * size, VDEV_UBERBLOCK_RING);
    let slot = |t: u64| (t as usize & (count - 1)) * size;
    let current = slot(txg);
    let next = slot(txg.wrapping_add(1));
    assert!(current + size <= VDEV_UBERBLOCK_RING);
    assert!(next + size <= current || current + size <= next);
}

fn neighboring_dvas(page: u32, pages: u16, gang: bool, endian: Endianness) {
    let start = u64::from(page) << 12;
    let len = (u64::from(pages) + 1) << 12;
    let wire = |off, len| Dva::from_fields(3, off, len, gang).to_bytes(endian);
    let a = Dva::from_bytes(wire(start, len), endian);
    let b = Dva::from_bytes(wire(start + len, 4096), endian);
    assert_eq!(a.vdev(), b.vdev());
    assert_eq!(a.grid(), b.grid());
    assert_eq!(a.is_gang(), gang);
    assert_eq!(a.asize(), len);
    assert_eq!(
        a.physical_offset().unwrap() + a.asize(),
        b.physical_offset().unwrap()
    );
}

fn embedded_words(data: [u64; 14], birth: u64, endian: Endianness) {
    let mut bp = Blkptr::zero();
    bp.prop = Blkptr::pack_embedded_prop(
        112,
        112,
        CompressionAlgo::Off,
        EmbeddedType::Data,
        19,
        0,
        endian,
    );
    bp.birth_word[1] = birth;
    let mut wire = bp.to_bytes(endian);
    for (i, word) in data.iter().enumerate() {
        let slot = i + usize::from(i >= 6) + usize::from(i >= 9);
        wire[8 * slot..8 * slot + 8].copy_from_slice(&endian.write_u64(*word));
    }
    let decoded = Blkptr::from_bytes(&wire, endian);
    assert_eq!(decoded.logical_birth(), birth);
    assert_eq!(decoded.prop, bp.prop);
    let (payload, size) = decoded.embedded_payload().unwrap();
    assert_eq!(size, 112);
    for (&chunk, word) in payload.as_chunks::<8>().0.iter().zip(data) {
        assert_eq!(u64::from_le_bytes(chunk), word);
    }
}

fn zstd_metadata(length: u32, level: u8, minor: u8, patch: u8) {
    // Layout with a zero high version byte and two nonzero low bytes.
    let mut header = [0, 0, 0, 0, level, 0, minor | 1, patch | 1];
    header[..4].copy_from_slice(&length.to_be_bytes());
    let meta = zfs_zstd_parse_header(&header).unwrap();
    assert_eq!(meta.compressed_len, length as usize);
    assert_eq!(meta.level, level);
    assert_eq!(
        meta.version,
        u32::from(u16::from_be_bytes([minor | 1, patch | 1]))
    );
}

fn zle_runs(a: u8, b: u8, c: u8) {
    let mut out = [0xff; 6];
    zfs_zle_decompress(&[1, a, b, 66, 0, c], &mut out).unwrap();
    assert_eq!(out, [a, b, 0, 0, 0, c]);
}

fn lz4_match(a: u8, b: u8, tail: [u8; 5]) {
    // Eight-byte overlapping match followed by five terminal literals.
    let mut src = [0x24, a, b, 2, 0, 0x50, 0, 0, 0, 0, 0];
    src[6..].copy_from_slice(&tail);
    let mut out = [0; 15];
    assert_eq!(lz4_decompress_block(&src, &mut out).unwrap(), out.len());
    assert_eq!(&out[..10], &[a, b, a, b, a, b, a, b, a, b]);
    assert_eq!(&out[10..], &tail);
}

fn mac_equality(a: [u8; 32], b: [u8; 32]) {
    assert!(ct_eq_32(&a, &a));
    assert_eq!(ct_eq_32(&a, &b), a == b);
}

fn wrapping_key_prefix(raw: [u8; 32]) {
    let key = WrappingKey::from_raw_slice(&raw).unwrap();
    assert_eq!(key.key_for_suite(ZioCryptSuite::Aes128Gcm), &raw[..16]);
    assert_eq!(key.key_for_suite(ZioCryptSuite::Aes192Gcm), &raw[..24]);
    assert_eq!(key.key_for_suite(ZioCryptSuite::Aes256Gcm), &raw);
}

fn zil_record(txg: u64, seq: u64, kind: u64, endian: Endianness) {
    let record = ZilRecordHeader {
        lrc_txtype: kind,
        lrc_reclen: ZIL_LR_HEADER_SIZE as u64,
        lrc_txg: txg,
        lrc_seq: seq,
    };
    let bytes = record.to_bytes(endian);
    assert_eq!(
        ZilRecordHeader::parse_bounded(&bytes, endian).unwrap(),
        record
    );
}

fn replay_checkpoint(checkpoint: u64, seq: u64, endian: Endianness) {
    let mut hdr = ZilHeader::empty();
    hdr.zh_replay_seq = checkpoint;
    if hdr.needs_replay(seq) {
        hdr.zh_replay_seq = seq;
    }
    let saved = ZilHeader::parse(&hdr.to_bytes(endian), endian).unwrap();
    assert_eq!(saved.zh_replay_seq, checkpoint.max(seq));
    assert!(!saved.needs_replay(seq));
    assert!(!saved.needs_replay(checkpoint));
    if saved.zh_replay_seq < u64::MAX {
        assert!(saved.needs_replay(saved.zh_replay_seq + 1));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use kani::any;

    fn endian() -> Endianness {
        if any() {
            Endianness::Little
        } else {
            Endianness::Big
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_fv_label_locations() {
        label_locations(any(), any());
    }

    #[kani::proof]
    fn kani_fv_ring_rotation() {
        ring_rotation(any(), any());
    }

    #[kani::proof]
    fn kani_fv_neighboring_dvas() {
        neighboring_dvas(any(), any(), any(), endian());
    }

    #[kani::proof]
    #[kani::unwind(18)]
    fn kani_fv_embedded_words() {
        embedded_words(any(), any(), endian());
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_fv_zstd_metadata() {
        zstd_metadata(any(), any(), any(), any());
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_fv_zle_runs() {
        zle_runs(any(), any(), any());
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn kani_fv_lz4_match() {
        lz4_match(any(), any(), any());
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn kani_fv_mac_equality() {
        mac_equality(any(), any());
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn kani_fv_wrapping_key_prefix() {
        wrapping_key_prefix(any());
    }

    #[kani::proof]
    fn kani_fv_zil_record() {
        zil_record(any(), any(), any(), endian());
    }

    #[kani::proof]
    #[kani::unwind(18)]
    fn kani_fv_replay_checkpoint() {
        replay_checkpoint(any(), any(), endian());
    }
}

#[test]
fn wire_roundtrips() {
    for endian in [Endianness::Little, Endianness::Big] {
        for n in [0, 1, 4095, u64::MAX] {
            label_locations(n, n as u32);
            neighboring_dvas(n as u32, n as u16, n % 2 == 0, endian);
            embedded_words(core::array::from_fn(|i| n ^ i as u64), n, endian);
            zil_record(n, !n, 4, endian);
            for seq in [0, n, !n, u64::MAX] {
                replay_checkpoint(n, seq, endian);
            }
            for ashift in 9..=17 {
                ring_rotation(ashift, n);
            }
        }
    }
}

#[test]
fn codec_and_crypto_roundtrips() {
    let key = core::array::from_fn(|i| i as u8);
    wrapping_key_prefix(key);
    mac_equality(key, key);
    for i in 0..32 {
        let mut other = key;
        other[i] ^= 1;
        mac_equality(key, other);
    }
    zstd_metadata(0x12345678, 3, 0x28, 0x51);
    zle_runs(0, 1, 255);
    lz4_match(17, 39, *b"abcde");
}
