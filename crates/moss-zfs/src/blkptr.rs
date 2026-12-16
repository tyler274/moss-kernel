//! OpenZFS 128-byte `blkptr_t` and 16-byte `dva_t` on-disk structures and bitfield decoders.
//!
//! Layout and bitfield masks match OpenZFS 2.4.4 `include/sys/spa.h` and
//! `include/sys/zio_compress.h`.

use core::mem::{offset_of, size_of};

use crate::checksum::{ChecksumAlgorithm, Endianness, ZioCksum};
use crate::label::VDEV_LABEL_START_SIZE;

/// Minimum ZFS block shift (`512` bytes = `1 << 9`).
pub const SPA_MINBLOCKSHIFT: u32 = 9;
/// Minimum ZFS block size in bytes.
pub const SPA_MINBLOCKSIZE: u64 = 1 << SPA_MINBLOCKSHIFT;
/// Number of DVAs in a standard `blkptr_t`.
pub const SPA_DVAS_PER_BP: usize = 3;
/// Exact on-disk size of `blkptr_t` in bytes.
pub const BLKPTR_SIZE: usize = 128;
/// Maximum payload bytes stored inline in an embedded `blkptr_t` (`14 * 8 = 112`).
pub const BPE_PAYLOAD_SIZE: usize = 112;

/// OpenZFS `DMU_OT_NEWTYPE` flag (bit 7 of `dmu_object_type_t`).
pub const DMU_OT_NEWTYPE: u8 = 0x80;
/// OpenZFS `DMU_OT_ENCRYPTED` flag for new-type DMU object types (bit 5).
pub const DMU_OT_ENCRYPTED: u8 = 0x20;
/// `DMU_OT_INTENT_LOG` (`9`).
pub const DMU_OT_INTENT_LOG: u8 = 9;
/// `DMU_OT_DNODE` (`10`).
pub const DMU_OT_DNODE: u8 = 10;
/// `DMU_OT_OBJSET` (`11`).
pub const DMU_OT_OBJSET: u8 = 11;

/// Exact OpenZFS `DMU_OT_IS_ENCRYPTED(ot)` predicate (`module/zfs/dmu.c`).
#[must_use]
pub const fn dmu_ot_is_encrypted(ot: u8) -> bool {
    if (ot & DMU_OT_NEWTYPE) != 0 {
        (ot & DMU_OT_ENCRYPTED) != 0
    } else {
        matches!(
            ot,
            9 | 10
                | 18
                | 19
                | 20
                | 22
                | 23
                | 25
                | 26
                | 33
                | 34
                | 35
                | 39
                | 40
                | 44
                | 45
                | 46
                | 47
                | 49
        )
    }
}

/// OpenZFS compression algorithm identifiers (`enum zio_compress` in `include/sys/zio_compress.h`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionAlgo {
    Inherit = 0,
    On = 1,
    Off = 2,
    Lzjb = 3,
    Empty = 4,
    Gzip1 = 5,
    Gzip2 = 6,
    Gzip3 = 7,
    Gzip4 = 8,
    Gzip5 = 9,
    Gzip6 = 10,
    Gzip7 = 11,
    Gzip8 = 12,
    Gzip9 = 13,
    Zle = 14,
    Lz4 = 15,
    Zstd = 16,
}

impl CompressionAlgo {
    /// Decode a 7-bit compression identifier from `blk_prop[32..39]`.
    #[must_use]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::Inherit),
            1 => Some(Self::On),
            2 => Some(Self::Off),
            3 => Some(Self::Lzjb),
            4 => Some(Self::Empty),
            5 => Some(Self::Gzip1),
            6 => Some(Self::Gzip2),
            7 => Some(Self::Gzip3),
            8 => Some(Self::Gzip4),
            9 => Some(Self::Gzip5),
            10 => Some(Self::Gzip6),
            11 => Some(Self::Gzip7),
            12 => Some(Self::Gzip8),
            13 => Some(Self::Gzip9),
            14 => Some(Self::Zle),
            15 => Some(Self::Lz4),
            16 => Some(Self::Zstd),
            _ => None,
        }
    }

    /// Canonical OpenZFS compression name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inherit => "inherit",
            Self::On => "on",
            Self::Off => "off",
            Self::Lzjb => "lzjb",
            Self::Empty => "empty",
            Self::Gzip1 => "gzip-1",
            Self::Gzip2 => "gzip-2",
            Self::Gzip3 => "gzip-3",
            Self::Gzip4 => "gzip-4",
            Self::Gzip5 => "gzip-5",
            Self::Gzip6 => "gzip-6",
            Self::Gzip7 => "gzip-7",
            Self::Gzip8 => "gzip-8",
            Self::Gzip9 => "gzip-9",
            Self::Zle => "zle",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
        }
    }
}

/// Embedded block pointer payload type (`enum bp_embedded_type` in `include/sys/spa.h`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmbeddedType {
    Data = 0,
    Reserved = 1,
    Redacted = 2,
}

impl EmbeddedType {
    /// Convert a raw 8-bit `etype` from `blk_prop[40..48]` on an embedded BP.
    #[must_use]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::Data),
            1 => Some(Self::Reserved),
            2 => Some(Self::Redacted),
            _ => None,
        }
    }
}

/// 128-bit Data Virtual Address (`dva_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dva {
    pub words: [u64; 2],
}

const _: () = {
    assert!(size_of::<Dva>() == 16);
    assert!(offset_of!(Dva, words) == 0);
};

impl Dva {
    /// Construct a `Dva` from raw words.
    #[must_use]
    pub const fn new(word0: u64, word1: u64) -> Self {
        Self {
            words: [word0, word1],
        }
    }

    /// Construct a `Dva` from logical fields (`vdev`, `offset` in bytes, `asize` in bytes, `gang`).
    ///
    /// `offset` and `asize` must be multiples of 512 bytes (`SPA_MINBLOCKSIZE`).
    #[must_use]
    pub const fn from_fields(vdev: u32, offset: u64, asize: u64, gang: bool) -> Self {
        let asize_sectors = (asize >> SPA_MINBLOCKSHIFT) & 0x00ff_ffff;
        let vdev_bits = ((vdev as u64) & 0x00ff_ffff) << 32;
        let word0 = asize_sectors | vdev_bits;
        let offset_sectors = (offset >> SPA_MINBLOCKSHIFT) & 0x7fff_ffff_ffff_ffff;
        let gang_bit = if gang { 1u64 << 63 } else { 0 };
        let word1 = offset_sectors | gang_bit;
        Self {
            words: [word0, word1],
        }
    }

    /// Decode a `Dva` from 16 bytes in the given endianness.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16], endian: Endianness) -> Self {
        let w0 = endian.read_u64([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let w1 = endian.read_u64([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Self { words: [w0, w1] }
    }

    /// Encode this `Dva` into 16 bytes in the given endianness.
    #[must_use]
    pub const fn to_bytes(self, endian: Endianness) -> [u8; 16] {
        let b0 = endian.write_u64(self.words[0]);
        let b1 = endian.write_u64(self.words[1]);
        [
            b0[0], b0[1], b0[2], b0[3], b0[4], b0[5], b0[6], b0[7], b1[0], b1[1], b1[2], b1[3],
            b1[4], b1[5], b1[6], b1[7],
        ]
    }

    /// Allocated size in bytes (`DVA_GET_ASIZE`).
    #[must_use]
    pub const fn asize(&self) -> u64 {
        (self.words[0] & 0x00ff_ffff) << SPA_MINBLOCKSHIFT
    }

    /// Grid bits (`words[0][24..32]`).
    #[must_use]
    pub const fn grid(&self) -> u8 {
        ((self.words[0] >> 24) & 0xff) as u8
    }

    /// Top-level virtual device ID (`DVA_GET_VDEV`).
    #[must_use]
    pub const fn vdev(&self) -> u32 {
        ((self.words[0] >> 32) & 0x00ff_ffff) as u32
    }

    /// Relative byte offset past the 4 MiB vdev label/boot area (`DVA_GET_OFFSET`).
    #[must_use]
    pub const fn offset(&self) -> u64 {
        (self.words[1] & 0x7fff_ffff_ffff_ffff) << SPA_MINBLOCKSHIFT
    }

    /// Physical byte offset on a leaf vdev (`offset + VDEV_LABEL_START_SIZE`).
    #[must_use]
    pub const fn physical_offset(&self) -> Option<u64> {
        self.offset().checked_add(VDEV_LABEL_START_SIZE)
    }

    /// Whether this DVA points to a gang block header (`DVA_GET_GANG`).
    #[must_use]
    pub const fn is_gang(&self) -> bool {
        (self.words[1] >> 63) != 0
    }

    /// Whether this DVA has non-zero allocated size (`DVA_IS_VALID`).
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.asize() != 0
    }

    /// Whether both words of this DVA are zero (`DVA_IS_EMPTY`).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.words[0] == 0 && self.words[1] == 0
    }
}

/// 128-byte OpenZFS block pointer (`blkptr_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Blkptr {
    pub dva: [Dva; SPA_DVAS_PER_BP],
    pub prop: u64,
    pub prop2: u64,
    pub pad: u64,
    /// `[0]` = raw physical birth TXG (0 if equal to logical), `[1]` = logical birth TXG.
    pub birth_word: [u64; 2],
    pub fill: u64,
    pub cksum: ZioCksum,
}

const _: () = {
    assert!(size_of::<Blkptr>() == BLKPTR_SIZE);
    assert!(offset_of!(Blkptr, dva) == 0);
    assert!(offset_of!(Blkptr, prop) == 48);
    assert!(offset_of!(Blkptr, prop2) == 56);
    assert!(offset_of!(Blkptr, pad) == 64);
    assert!(offset_of!(Blkptr, birth_word) == 72);
    assert!(offset_of!(Blkptr, fill) == 88);
    assert!(offset_of!(Blkptr, cksum) == 96);
};

impl Blkptr {
    /// Return an all-zero hole block pointer (`BP_ZERO`).
    #[must_use]
    pub const fn zero() -> Self {
        Self {
            dva: [Dva::new(0, 0); SPA_DVAS_PER_BP],
            prop: 0,
            prop2: 0,
            pad: 0,
            birth_word: [0, 0],
            fill: 0,
            cksum: ZioCksum::zero(),
        }
    }

    /// Decode a 128-byte `Blkptr` in the given byte order.
    #[must_use]
    pub const fn from_bytes(bytes: &[u8; BLKPTR_SIZE], endian: Endianness) -> Self {
        let mut w = [0u64; 16];
        let mut i = 0;
        while i < 16 {
            let b = i * 8;
            w[i] = endian.read_u64([
                bytes[b],
                bytes[b + 1],
                bytes[b + 2],
                bytes[b + 3],
                bytes[b + 4],
                bytes[b + 5],
                bytes[b + 6],
                bytes[b + 7],
            ]);
            i += 1;
        }
        Self {
            dva: [
                Dva::new(w[0], w[1]),
                Dva::new(w[2], w[3]),
                Dva::new(w[4], w[5]),
            ],
            prop: w[6],
            prop2: w[7],
            pad: w[8],
            birth_word: [w[9], w[10]],
            fill: w[11],
            cksum: ZioCksum::new([w[12], w[13], w[14], w[15]]),
        }
    }

    /// Encode this `Blkptr` into 128 bytes in the given byte order.
    #[must_use]
    pub const fn to_bytes(self, endian: Endianness) -> [u8; BLKPTR_SIZE] {
        let words = self.as_u64_words();
        let mut out = [0u8; BLKPTR_SIZE];
        let mut i = 0;
        while i < 16 {
            let b = endian.write_u64(words[i]);
            let off = i * 8;
            out[off] = b[0];
            out[off + 1] = b[1];
            out[off + 2] = b[2];
            out[off + 3] = b[3];
            out[off + 4] = b[4];
            out[off + 5] = b[5];
            out[off + 6] = b[6];
            out[off + 7] = b[7];
            i += 1;
        }
        out
    }

    /// Return all sixteen 64-bit words of this `Blkptr` in on-disk word order.
    #[must_use]
    pub const fn as_u64_words(&self) -> [u64; 16] {
        [
            self.dva[0].words[0],
            self.dva[0].words[1],
            self.dva[1].words[0],
            self.dva[1].words[1],
            self.dva[2].words[0],
            self.dva[2].words[1],
            self.prop,
            self.prop2,
            self.pad,
            self.birth_word[0],
            self.birth_word[1],
            self.fill,
            self.cksum.words[0],
            self.cksum.words[1],
            self.cksum.words[2],
            self.cksum.words[3],
        ]
    }

    /// Whether this BP stores embedded data inline (`BP_IS_EMBEDDED`, bit 39 of `blk_prop`).
    #[must_use]
    pub const fn is_embedded(&self) -> bool {
        ((self.prop >> 39) & 1) != 0
    }

    /// Raw embedded type byte (`BPE_GET_ETYPE`, bits `40..48`) if embedded.
    #[must_use]
    pub const fn embedded_type_raw(&self) -> Option<u8> {
        if self.is_embedded() {
            Some(((self.prop >> 40) & 0xff) as u8)
        } else {
            None
        }
    }

    /// Decoded [`EmbeddedType`] if embedded and recognized.
    #[must_use]
    pub const fn embedded_type(&self) -> Option<EmbeddedType> {
        match self.embedded_type_raw() {
            Some(v) => EmbeddedType::from_u8(v),
            None => None,
        }
    }

    /// Embedded logical size in bytes (`BPE_GET_LSIZE`, bits `0..25` + 1).
    #[must_use]
    pub const fn embedded_lsize(&self) -> Option<u64> {
        if self.is_embedded() {
            Some((self.prop & 0x01ff_ffff) + 1)
        } else {
            None
        }
    }

    /// Embedded physical payload size in bytes (`BPE_GET_PSIZE`, bits `25..32` + 1).
    #[must_use]
    pub const fn embedded_psize(&self) -> Option<u64> {
        if self.is_embedded() {
            Some(((self.prop >> 25) & 0x7f) + 1)
        } else {
            None
        }
    }

    /// Logical block size in bytes (`BP_GET_LSIZE`).
    #[must_use]
    pub const fn lsize(&self) -> u64 {
        if self.is_embedded() {
            match self.embedded_type_raw() {
                Some(0) => (self.prop & 0x01ff_ffff) + 1,
                _ => 0,
            }
        } else {
            ((self.prop & 0xffff) + 1) << SPA_MINBLOCKSHIFT
        }
    }

    /// Physical (compressed) block size in bytes (`BP_GET_PSIZE`). Returns `0` for embedded BPs.
    #[must_use]
    pub const fn psize(&self) -> u64 {
        if self.is_embedded() {
            0
        } else {
            (((self.prop >> 16) & 0xffff) + 1) << SPA_MINBLOCKSHIFT
        }
    }

    /// Raw 7-bit compression identifier (`BP_GET_COMPRESS`, bits `32..39`).
    #[must_use]
    pub const fn compression_raw(&self) -> u8 {
        ((self.prop >> 32) & 0x7f) as u8
    }

    /// Decoded [`CompressionAlgo`].
    #[must_use]
    pub const fn compression(&self) -> Option<CompressionAlgo> {
        CompressionAlgo::from_u8(self.compression_raw())
    }

    /// Raw 8-bit checksum identifier (`BP_GET_CHECKSUM`, bits `40..48`, or `ZIO_CHECKSUM_OFF` if embedded).
    #[must_use]
    pub const fn checksum_raw(&self) -> u8 {
        if self.is_embedded() {
            ChecksumAlgorithm::Off as u8
        } else {
            ((self.prop >> 40) & 0xff) as u8
        }
    }

    /// Decoded [`ChecksumAlgorithm`].
    #[must_use]
    pub const fn checksum(&self) -> Option<ChecksumAlgorithm> {
        ChecksumAlgorithm::from_u8(self.checksum_raw())
    }

    /// DMU object type byte (`BP_GET_TYPE`, bits `48..56`).
    #[must_use]
    pub const fn object_type(&self) -> u8 {
        ((self.prop >> 48) & 0xff) as u8
    }

    /// Block tree indirection level (`BP_GET_LEVEL`, bits `56..61`).
    #[must_use]
    pub const fn level(&self) -> u8 {
        ((self.prop >> 56) & 0x1f) as u8
    }

    /// Whether this BP uses encryption / authentication / indirect MAC (`BP_USES_CRYPT`, bit 61).
    #[must_use]
    pub const fn uses_crypt(&self) -> bool {
        ((self.prop >> 61) & 1) != 0
    }

    /// Whether this BP has an indirect MAC checksum (`BP_HAS_INDIRECT_MAC_CKSUM`).
    #[must_use]
    pub const fn has_indirect_mac_cksum(&self) -> bool {
        self.uses_crypt() && self.level() > 0
    }

    /// Whether this BP is deduplicated (`BP_GET_DEDUP`, bit 62).
    #[must_use]
    pub const fn is_dedup(&self) -> bool {
        ((self.prop >> 62) & 1) != 0
    }

    /// Byte order of the referenced block (`BP_GET_BYTEORDER`, bit 63: `1` = LE, `0` = BE).
    #[must_use]
    pub const fn byte_order(&self) -> Endianness {
        if (self.prop >> 63) != 0 {
            Endianness::Little
        } else {
            Endianness::Big
        }
    }

    /// Whether the referenced block requires byte-swapping on this host (`BP_SHOULD_BYTESWAP`).
    #[must_use]
    pub const fn should_byteswap(&self) -> bool {
        self.byte_order().needs_byteswap()
    }

    /// Whether the block was rewritten at `physical_birth` (`BP_GET_REWRITE`, bit 63 of `blk_prop2`).
    #[must_use]
    pub const fn is_rewrite(&self) -> bool {
        if self.is_embedded() {
            false
        } else {
            (self.prop2 >> 63) != 0
        }
    }

    /// Logical birth TXG (`BP_GET_LOGICAL_BIRTH`).
    #[must_use]
    pub const fn logical_birth(&self) -> u64 {
        self.birth_word[1]
    }

    /// Raw physical birth TXG (`BP_GET_RAW_PHYSICAL_BIRTH`, zero if equal to logical).
    #[must_use]
    pub const fn raw_physical_birth(&self) -> u64 {
        self.birth_word[0]
    }

    /// Effective physical birth TXG (`BP_GET_PHYSICAL_BIRTH`).
    #[must_use]
    pub const fn physical_birth(&self) -> u64 {
        if self.is_embedded() {
            0
        } else if self.birth_word[0] != 0 {
            self.birth_word[0]
        } else {
            self.birth_word[1]
        }
    }

    /// Effective allocation birth TXG (`BP_GET_BIRTH`).
    #[must_use]
    pub const fn birth(&self) -> u64 {
        if self.is_embedded() || !self.is_rewrite() {
            self.logical_birth()
        } else {
            self.physical_birth()
        }
    }

    /// Whether this BP represents a sparse hole (`BP_IS_HOLE`).
    #[must_use]
    pub const fn is_hole(&self) -> bool {
        !self.is_embedded() && self.dva[0].is_empty()
    }

    /// Whether this BP points to a gang block (`BP_IS_GANG`).
    #[must_use]
    pub const fn is_gang(&self) -> bool {
        !self.is_embedded() && self.dva[0].is_gang()
    }

    /// Whether this BP is a redacted embedded BP (`BP_IS_REDACTED`).
    #[must_use]
    pub const fn is_redacted(&self) -> bool {
        matches!(self.embedded_type(), Some(EmbeddedType::Redacted))
    }

    /// Number of valid DVAs (at most 2 for encrypted level-0 data blocks, 3 otherwise).
    #[must_use]
    pub const fn ndvas(&self, is_encrypted_level0: bool) -> usize {
        if self.is_embedded() {
            return 0;
        }
        let d0 = self.dva[0].is_valid() as usize;
        let d1 = self.dva[1].is_valid() as usize;
        let d2 = if is_encrypted_level0 {
            0
        } else {
            self.dva[2].is_valid() as usize
        };
        d0 + d1 + d2
    }

    /// Total allocated size across all valid DVAs (`BP_GET_ASIZE`).
    #[must_use]
    pub const fn asize(&self, is_encrypted_level0: bool) -> u64 {
        if self.is_embedded() {
            return 0;
        }
        let mut total = self.dva[0].asize() + self.dva[1].asize();
        if !is_encrypted_level0 {
            total += self.dva[2].asize();
        }
        total
    }

    /// Fill count (`BP_GET_FILL`). For encrypted level-0 blocks, only the low 32 bits are fill count.
    #[must_use]
    pub const fn fill_count(&self, is_encrypted_level0: bool) -> u64 {
        if self.is_embedded() {
            1
        } else if is_encrypted_level0 {
            self.fill & 0xffff_ffff
        } else {
            self.fill
        }
    }

    /// Encryption salt stored in `dva[2].words[0]` for encrypted blocks.
    #[must_use]
    pub const fn crypt_salt(&self) -> u64 {
        self.dva[2].words[0]
    }

    /// First 64 bits of the 96-bit encryption IV (`dva[2].words[1]`).
    #[must_use]
    pub const fn crypt_iv1(&self) -> u64 {
        self.dva[2].words[1]
    }

    /// Upper 32 bits of the 96-bit encryption IV (`blk_fill[32..64]`).
    #[must_use]
    pub const fn crypt_iv2(&self) -> u32 {
        (self.fill >> 32) as u32
    }

    /// 128-bit encryption MAC stored in `cksum.words[2..4]`.
    #[must_use]
    pub const fn crypt_mac(&self) -> [u64; 2] {
        [self.cksum.words[2], self.cksum.words[3]]
    }

    /// Whether this level-0 BP references an encrypted block (`BP_IS_ENCRYPTED`).
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.uses_crypt() && self.level() == 0 && dmu_ot_is_encrypted(self.object_type())
    }

    /// Whether this level-0 BP references an HMAC-authenticated unencrypted block (`BP_IS_AUTHENTICATED`).
    #[must_use]
    pub const fn is_authenticated(&self) -> bool {
        self.uses_crypt() && self.level() == 0 && !dmu_ot_is_encrypted(self.object_type())
    }

    /// Extract the inline payload bytes from an embedded `Blkptr` (`decode_embedded_bp_compressed`).
    ///
    /// OpenZFS packs byte `i` into bits `(i % 8) * 8 .. +8` of each 64-bit payload word
    /// (little-endian byte order within every word regardless of host endianness),
    /// skipping word 6 (`blk_prop`) and word 10 (`blk_birth_word[1]`).
    #[must_use]
    pub fn embedded_payload(&self) -> Option<([u8; BPE_PAYLOAD_SIZE], usize)> {
        if !self.is_embedded() {
            return None;
        }
        let psize = self.embedded_psize()? as usize;
        if psize > BPE_PAYLOAD_SIZE {
            return None;
        }
        let words = self.as_u64_words();
        let mut buf = [0u8; BPE_PAYLOAD_SIZE];
        // Unrolled copy of the 14 payload u64 words (skipping word 6 = blk_prop and word 10 = blk_birth).
        buf[0..8].copy_from_slice(&words[0].to_le_bytes());
        buf[8..16].copy_from_slice(&words[1].to_le_bytes());
        buf[16..24].copy_from_slice(&words[2].to_le_bytes());
        buf[24..32].copy_from_slice(&words[3].to_le_bytes());
        buf[32..40].copy_from_slice(&words[4].to_le_bytes());
        buf[40..48].copy_from_slice(&words[5].to_le_bytes());
        buf[48..56].copy_from_slice(&words[7].to_le_bytes());
        buf[56..64].copy_from_slice(&words[8].to_le_bytes());
        buf[64..72].copy_from_slice(&words[9].to_le_bytes());
        buf[72..80].copy_from_slice(&words[11].to_le_bytes());
        buf[80..88].copy_from_slice(&words[12].to_le_bytes());
        buf[88..96].copy_from_slice(&words[13].to_le_bytes());
        buf[96..104].copy_from_slice(&words[14].to_le_bytes());
        buf[104..112].copy_from_slice(&words[15].to_le_bytes());
        Some((buf, psize))
    }

    /// Helper to pack the `blk_prop` word for a non-embedded block pointer.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn pack_prop(
        lsize: u64,
        psize: u64,
        compression: CompressionAlgo,
        checksum: ChecksumAlgorithm,
        object_type: u8,
        level: u8,
        uses_crypt: bool,
        dedup: bool,
        byte_order: Endianness,
    ) -> u64 {
        let l = ((lsize >> SPA_MINBLOCKSHIFT).saturating_sub(1)) & 0xffff;
        let p = ((psize >> SPA_MINBLOCKSHIFT).saturating_sub(1)) & 0xffff;
        let comp = ((compression as u64) & 0x7f) << 32;
        let cksum = ((checksum as u64) & 0xff) << 40;
        let otype = (object_type as u64) << 48;
        let lvl = ((level as u64) & 0x1f) << 56;
        let crypt = if uses_crypt { 1u64 << 61 } else { 0 };
        let dedup_bit = if dedup { 1u64 << 62 } else { 0 };
        let bo = match byte_order {
            Endianness::Little => 1u64 << 63,
            Endianness::Big => 0,
        };
        l | (p << 16) | comp | cksum | otype | lvl | crypt | dedup_bit | bo
    }

    /// Helper to pack the `blk_prop` word for an embedded block pointer.
    #[must_use]
    pub const fn pack_embedded_prop(
        lsize: u64,
        psize: u64,
        compression: CompressionAlgo,
        etype: EmbeddedType,
        object_type: u8,
        level: u8,
        byte_order: Endianness,
    ) -> u64 {
        let l = lsize.saturating_sub(1) & 0x01ff_ffff;
        let p = (psize.saturating_sub(1) & 0x7f) << 25;
        let comp = ((compression as u64) & 0x7f) << 32;
        let emb = 1u64 << 39;
        let et = ((etype as u64) & 0xff) << 40;
        let otype = (object_type as u64) << 48;
        let lvl = ((level as u64) & 0x1f) << 56;
        let bo = match byte_order {
            Endianness::Little => 1u64 << 63,
            Endianness::Big => 0,
        };
        l | p | comp | emb | et | otype | lvl | bo
    }
}
