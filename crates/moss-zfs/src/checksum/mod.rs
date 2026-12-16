//! OpenZFS checksums (`fletcher2`, `fletcher4`, `sha256`, `blake3`) and
//! `zio_eck_t` embedded tail checksum verification.

pub mod blake3;
pub mod fletcher;
pub mod sha256;

use core::mem::{offset_of, size_of};

use crate::accel::{ScalarAccel, ZfsAccel};
use crate::error::ZfsError;

pub use self::blake3::{
    Blake3, blake3_hash, blake3_keyed_hash, zio_checksum_blake3_byteswap,
    zio_checksum_blake3_native,
};
pub use self::fletcher::{
    Fletcher4Hasher, fletcher2_byteswap, fletcher2_native, fletcher4_byteswap, fletcher4_native,
};
pub use self::sha256::{Sha256, sha256_digest, zio_checksum_sha256};

/// Magic number stored in `zio_eck_t::zec_magic` ("ZIO data block tail").
pub const ZEC_MAGIC: u64 = 0x0210_da7a_b10c_7a11_u64;

/// Size of `zio_eck_t` in bytes (8-byte magic + 32-byte checksum).
pub const ZIO_ECK_SIZE: usize = 40;

/// On-disk byte order of a block or embedded checksum tail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endianness {
    /// Little-endian (byteorder bit = 1 in OpenZFS `blkptr_t`).
    Little,
    /// Big-endian (byteorder bit = 0 in OpenZFS `blkptr_t`).
    Big,
}

impl Endianness {
    /// Host platform endianness.
    #[must_use]
    pub const fn host() -> Self {
        #[cfg(target_endian = "little")]
        {
            Self::Little
        }
        #[cfg(target_endian = "big")]
        {
            Self::Big
        }
    }

    /// Returns `true` if `self` differs from the host platform byte order.
    #[must_use]
    pub const fn needs_byteswap(self) -> bool {
        !matches!(
            (self, Self::host()),
            (Self::Little, Self::Little) | (Self::Big, Self::Big)
        )
    }

    /// Decode a `u64` from 8 bytes in this endianness.
    #[must_use]
    pub const fn read_u64(self, bytes: [u8; 8]) -> u64 {
        match self {
            Self::Little => u64::from_le_bytes(bytes),
            Self::Big => u64::from_be_bytes(bytes),
        }
    }

    /// Encode a `u64` into 8 bytes in this endianness.
    #[must_use]
    pub const fn write_u64(self, val: u64) -> [u8; 8] {
        match self {
            Self::Little => val.to_le_bytes(),
            Self::Big => val.to_be_bytes(),
        }
    }
}

/// OpenZFS 256-bit block checksum (`zio_cksum_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ZioCksum {
    pub words: [u64; 4],
}

const _: () = {
    assert!(size_of::<ZioCksum>() == 32);
    assert!(offset_of!(ZioCksum, words) == 0);
};

impl ZioCksum {
    /// Construct a `ZioCksum` from four 64-bit words.
    #[must_use]
    pub const fn new(words: [u64; 4]) -> Self {
        Self { words }
    }

    /// Return the all-zero checksum.
    #[must_use]
    pub const fn zero() -> Self {
        Self { words: [0; 4] }
    }

    /// Check whether all four words are zero.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        (self.words[0] | self.words[1] | self.words[2] | self.words[3]) == 0
    }

    /// Byte-swap each 64-bit word (`ZIO_CHECKSUM_BSWAP`).
    #[must_use]
    pub const fn swap_bytes(self) -> Self {
        Self {
            words: [
                self.words[0].swap_bytes(),
                self.words[1].swap_bytes(),
                self.words[2].swap_bytes(),
                self.words[3].swap_bytes(),
            ],
        }
    }

    /// Read 32 bytes as four `u64` words in host-native byte order.
    #[must_use]
    pub const fn from_ne_bytes(bytes: [u8; 32]) -> Self {
        Self {
            words: [
                u64::from_ne_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]),
                u64::from_ne_bytes([
                    bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                    bytes[15],
                ]),
                u64::from_ne_bytes([
                    bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                    bytes[23],
                ]),
                u64::from_ne_bytes([
                    bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                    bytes[31],
                ]),
            ],
        }
    }

    /// Decode 32 bytes in the given endianness.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32], endian: Endianness) -> Self {
        Self {
            words: [
                endian.read_u64([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]),
                endian.read_u64([
                    bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                    bytes[15],
                ]),
                endian.read_u64([
                    bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                    bytes[23],
                ]),
                endian.read_u64([
                    bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                    bytes[31],
                ]),
            ],
        }
    }

    /// Encode into 32 bytes in the given endianness.
    #[must_use]
    pub const fn to_bytes(self, endian: Endianness) -> [u8; 32] {
        let w0 = endian.write_u64(self.words[0]);
        let w1 = endian.write_u64(self.words[1]);
        let w2 = endian.write_u64(self.words[2]);
        let w3 = endian.write_u64(self.words[3]);
        [
            w0[0], w0[1], w0[2], w0[3], w0[4], w0[5], w0[6], w0[7], w1[0], w1[1], w1[2], w1[3],
            w1[4], w1[5], w1[6], w1[7], w2[0], w2[1], w2[2], w2[3], w2[4], w2[5], w2[6], w2[7],
            w3[0], w3[1], w3[2], w3[3], w3[4], w3[5], w3[6], w3[7],
        ]
    }
}

/// Embedded checksum trailer (`zio_eck_t`) placed at the end of self-checksumming
/// blocks such as vdev labels (`vdev_phys_t`), bootenv blocks, uberblocks, and
/// gang headers.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZioEck {
    pub magic: u64,
    pub cksum: ZioCksum,
}

const _: () = {
    assert!(size_of::<ZioEck>() == ZIO_ECK_SIZE);
    assert!(offset_of!(ZioEck, magic) == 0);
    assert!(offset_of!(ZioEck, cksum) == 8);
};

impl ZioEck {
    /// Decode a `zio_eck_t` from 40 bytes and detect its on-disk endianness from `zec_magic`.
    pub fn parse_auto(bytes: &[u8]) -> Result<(Self, Endianness), ZfsError> {
        if bytes.len() != ZIO_ECK_SIZE {
            return Err(ZfsError::InvalidBufferLength {
                expected: ZIO_ECK_SIZE,
                actual: bytes.len(),
            });
        }
        let magic_bytes = [
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ];
        let magic_le = u64::from_le_bytes(magic_bytes);
        let magic_be = u64::from_be_bytes(magic_bytes);
        let endian = if magic_le == ZEC_MAGIC {
            Endianness::Little
        } else if magic_be == ZEC_MAGIC {
            Endianness::Big
        } else {
            return Err(ZfsError::BadEckMagic(magic_le));
        };

        let mut cksum_bytes = [0u8; 32];
        cksum_bytes.copy_from_slice(&bytes[8..40]);
        let cksum = ZioCksum::from_bytes(cksum_bytes, endian);
        Ok((
            Self {
                magic: ZEC_MAGIC,
                cksum,
            },
            endian,
        ))
    }

    /// Encode this `zio_eck_t` into 40 bytes in the specified endianness.
    #[must_use]
    pub const fn to_bytes(self, endian: Endianness) -> [u8; ZIO_ECK_SIZE] {
        let m = endian.write_u64(self.magic);
        let c = self.cksum.to_bytes(endian);
        [
            m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], c[0], c[1], c[2], c[3], c[4], c[5],
            c[6], c[7], c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15], c[16], c[17], c[18],
            c[19], c[20], c[21], c[22], c[23], c[24], c[25], c[26], c[27], c[28], c[29], c[30],
            c[31],
        ]
    }
}

/// OpenZFS checksum algorithm identifiers (`enum zio_checksum` in `include/sys/zio.h`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumAlgorithm {
    Inherit = 0,
    On = 1,
    Off = 2,
    Label = 3,
    GangHeader = 4,
    Zilog = 5,
    Fletcher2 = 6,
    Fletcher4 = 7,
    Sha256 = 8,
    Zilog2 = 9,
    NoParity = 10,
    Sha512 = 11,
    Skein = 12,
    Edonr = 13,
    Blake3 = 14,
}

impl ChecksumAlgorithm {
    /// Convert a raw 8-bit `blkptr_t` checksum ID into a `ChecksumAlgorithm`.
    #[must_use]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::Inherit),
            1 => Some(Self::On),
            2 => Some(Self::Off),
            3 => Some(Self::Label),
            4 => Some(Self::GangHeader),
            5 => Some(Self::Zilog),
            6 => Some(Self::Fletcher2),
            7 => Some(Self::Fletcher4),
            8 => Some(Self::Sha256),
            9 => Some(Self::Zilog2),
            10 => Some(Self::NoParity),
            11 => Some(Self::Sha512),
            12 => Some(Self::Skein),
            13 => Some(Self::Edonr),
            14 => Some(Self::Blake3),
            _ => None,
        }
    }

    /// OpenZFS canonical algorithm name (matching `zio_checksum_table[].ci_name`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inherit => "inherit",
            Self::On => "on",
            Self::Off => "off",
            Self::Label => "label",
            Self::GangHeader => "gang_header",
            Self::Zilog => "zilog",
            Self::Fletcher2 => "fletcher2",
            Self::Fletcher4 => "fletcher4",
            Self::Sha256 => "sha256",
            Self::Zilog2 => "zilog2",
            Self::NoParity => "noparity",
            Self::Sha512 => "sha512",
            Self::Skein => "skein",
            Self::Edonr => "edonr",
            Self::Blake3 => "blake3",
        }
    }
}

/// Compute a non-embedded block checksum using the given algorithm, endianness,
/// and optional 32-byte pool checksum salt (required for `Blake3`).
pub fn compute_block_checksum(
    algo: ChecksumAlgorithm,
    endian: Endianness,
    data: &[u8],
    salt: Option<&[u8; 32]>,
) -> Result<ZioCksum, ZfsError> {
    compute_block_checksum_with_accel(algo, endian, data, salt, &ScalarAccel)
}

/// Compute a non-embedded block checksum using a caller-supplied [`ZfsAccel`] backend.
pub fn compute_block_checksum_with_accel<A: ZfsAccel + ?Sized>(
    algo: ChecksumAlgorithm,
    endian: Endianness,
    data: &[u8],
    salt: Option<&[u8; 32]>,
    accel: &A,
) -> Result<ZioCksum, ZfsError> {
    let byteswap = endian.needs_byteswap();
    match algo {
        ChecksumAlgorithm::Off | ChecksumAlgorithm::NoParity => Ok(ZioCksum::zero()),
        ChecksumAlgorithm::Fletcher2 => {
            if byteswap {
                fletcher2_byteswap(data)
            } else {
                fletcher2_native(data)
            }
        }
        ChecksumAlgorithm::Fletcher4 => {
            if byteswap {
                accel.fletcher4_byteswap(data)
            } else {
                accel.fletcher4_native(data)
            }
        }
        ChecksumAlgorithm::Sha256 | ChecksumAlgorithm::Label | ChecksumAlgorithm::GangHeader => {
            Ok(accel.zio_checksum_sha256(data))
        }
        ChecksumAlgorithm::Blake3 => {
            let salt = salt.ok_or(ZfsError::MissingChecksumSalt)?;
            if byteswap {
                Ok(accel.zio_checksum_blake3_byteswap(salt, data))
            } else {
                Ok(accel.zio_checksum_blake3_native(salt, data))
            }
        }
        other => Err(ZfsError::UnsupportedChecksum(other as u8)),
    }
}

/// Verify an OpenZFS `ZIO_CHECKSUM_LABEL` embedded tail (`zio_eck_t` + SHA-256).
///
/// Exact OpenZFS `zio_checksum_error_impl` semantics (`module/zfs/zio_checksum.c`):
/// 1. Parse the trailing 40-byte `zio_eck_t` and determine endianness from `zec_magic`.
/// 2. Substitute `zec_cksum` with the label verifier `[physical_offset, 0, 0, 0]`
///    encoded in the block's detected endianness.
/// 3. Compute `abd_checksum_sha256` over the entire block (payload + magic + verifier).
/// 4. Compare the resulting 256-bit `ZioCksum` against the stored `zec_cksum`
///    (decoded in the block's detected endianness).
///
/// Returns the detected on-disk [`Endianness`] and verified [`ZioEck`] on success.
pub fn verify_label_eck(
    block: &[u8],
    physical_offset: u64,
) -> Result<(ZioEck, Endianness), ZfsError> {
    if block.len() < ZIO_ECK_SIZE {
        return Err(ZfsError::InvalidBufferLength {
            expected: ZIO_ECK_SIZE,
            actual: block.len(),
        });
    }

    let eck_start = block.len() - ZIO_ECK_SIZE;
    let (eck, endian) = ZioEck::parse_auto(&block[eck_start..])?;
    let verifier = ZioCksum::new([physical_offset, 0, 0, 0]);
    let verifier_bytes = verifier.to_bytes(endian);

    let mut hasher = Sha256::new();
    // Hash payload + zec_magic (everything up to zec_cksum), then the verifier bytes.
    hasher.update(&block[..eck_start + 8]);
    hasher.update(&verifier_bytes);
    let actual = hasher.finalize_zio_cksum();

    if actual != eck.cksum {
        return Err(ZfsError::ChecksumMismatch {
            expected: eck.cksum.words,
            actual: actual.words,
        });
    }

    Ok((eck, endian))
}

/// Verify an embedded tail checksum (`zio_eck_t`) with an arbitrary algorithm
/// (`Sha256` or `Fletcher4`) and custom 256-bit external verifier.
///
/// Used for label verification, gang headers, and Fletcher-4 embedded tail checks.
pub fn verify_embedded_tail(
    block: &[u8],
    algo: ChecksumAlgorithm,
    verifier: ZioCksum,
) -> Result<(ZioEck, Endianness), ZfsError> {
    if block.len() < ZIO_ECK_SIZE {
        return Err(ZfsError::InvalidBufferLength {
            expected: ZIO_ECK_SIZE,
            actual: block.len(),
        });
    }

    let eck_start = block.len() - ZIO_ECK_SIZE;
    let (eck, endian) = ZioEck::parse_auto(&block[eck_start..])?;
    let verifier_bytes = verifier.to_bytes(endian);

    let actual = match algo {
        ChecksumAlgorithm::Sha256 | ChecksumAlgorithm::Label | ChecksumAlgorithm::GangHeader => {
            let mut hasher = Sha256::new();
            hasher.update(&block[..eck_start + 8]);
            hasher.update(&verifier_bytes);
            hasher.finalize_zio_cksum()
        }
        ChecksumAlgorithm::Fletcher4 | ChecksumAlgorithm::Zilog2 => {
            let mut hasher = if endian.needs_byteswap() {
                Fletcher4Hasher::new_byteswap()
            } else {
                Fletcher4Hasher::new_native()
            };
            hasher.update(&block[..eck_start + 8])?;
            hasher.update(&verifier_bytes)?;
            hasher.finalize()
        }
        other => return Err(ZfsError::UnsupportedChecksum(other as u8)),
    };

    if actual != eck.cksum {
        return Err(ZfsError::ChecksumMismatch {
            expected: eck.cksum.words,
            actual: actual.words,
        });
    }

    Ok((eck, endian))
}

/// Stamp a valid `ZIO_CHECKSUM_LABEL` (`zio_eck_t` + SHA-256) into the last 40 bytes of `block`.
pub fn stamp_label_eck(
    block: &mut [u8],
    physical_offset: u64,
    endian: Endianness,
) -> Result<ZioEck, ZfsError> {
    stamp_embedded_tail(
        block,
        ChecksumAlgorithm::Label,
        ZioCksum::new([physical_offset, 0, 0, 0]),
        endian,
    )
}

/// Stamp a valid embedded tail (`zio_eck_t`) into the last 40 bytes of `block`.
pub fn stamp_embedded_tail(
    block: &mut [u8],
    algo: ChecksumAlgorithm,
    verifier: ZioCksum,
    endian: Endianness,
) -> Result<ZioEck, ZfsError> {
    if block.len() < ZIO_ECK_SIZE {
        return Err(ZfsError::InvalidBufferLength {
            expected: ZIO_ECK_SIZE,
            actual: block.len(),
        });
    }

    let eck_start = block.len() - ZIO_ECK_SIZE;
    block[eck_start..eck_start + 8].copy_from_slice(&endian.write_u64(ZEC_MAGIC));
    block[eck_start + 8..].copy_from_slice(&verifier.to_bytes(endian));

    let cksum = match algo {
        ChecksumAlgorithm::Sha256 | ChecksumAlgorithm::Label | ChecksumAlgorithm::GangHeader => {
            zio_checksum_sha256(block)
        }
        ChecksumAlgorithm::Fletcher4 | ChecksumAlgorithm::Zilog2 => {
            if endian.needs_byteswap() {
                fletcher4_byteswap(block)?
            } else {
                fletcher4_native(block)?
            }
        }
        other => return Err(ZfsError::UnsupportedChecksum(other as u8)),
    };

    let eck = ZioEck {
        magic: ZEC_MAGIC,
        cksum,
    };
    block[eck_start..].copy_from_slice(&eck.to_bytes(endian));
    Ok(eck)
}
