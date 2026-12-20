//! Error types for `moss-zfs`.

use core::fmt;

/// Errors returned while decoding or validating OpenZFS on-disk structures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZfsError {
    /// Requested read range exceeds the underlying block device size or overflows `u64`.
    OutOfBounds {
        offset: u64,
        len: usize,
        device_size: u64,
    },
    /// Underlying block device I/O error (opaque status code).
    IoError(i32),
    /// Device is smaller than the minimum size required for four 256 KiB vdev labels.
    DeviceTooSmall { device_size: u64, min_size: u64 },
    /// Label index is outside `0..4`.
    InvalidLabelIndex(usize),
    /// Buffer length is too short or misaligned for the requested structure or checksum.
    InvalidBufferLength { expected: usize, actual: usize },
    /// `zio_eck_t` magic did not match `ZEC_MAGIC` in either byte order.
    BadEckMagic(u64),
    /// Checksum verification failed.
    ChecksumMismatch {
        expected: [u64; 4],
        actual: [u64; 4],
    },
    /// Unsupported checksum algorithm identifier.
    UnsupportedChecksum(u8),
    /// Missing 32-byte checksum salt for a salted checksum algorithm (such as BLAKE3).
    MissingChecksumSalt,
    /// Unsupported compression algorithm identifier.
    UnsupportedCompression(u8),
    /// Decompression failed due to corrupted, truncated, or out-of-bounds stream data.
    DecompressionFailed(&'static str),
    /// Gang block nesting exceeded the maximum allowed recursion depth.
    GangDepthExceeded { max_depth: usize },
    /// All valid DVAs in a block pointer failed to read or verify.
    AllDvasFailed,
    /// Block requires a decryption key that was not provided.
    MissingEncryptionKey,
    /// Unsupported OpenZFS encryption suite identifier.
    UnsupportedCryptoSuite(u64),
    /// Key or parameter slice had an invalid length.
    InvalidKeyLength { expected: usize, actual: usize },
    /// AES-GCM authentication tag or HMAC-SHA512 MAC verification failed (fail-closed).
    MacVerificationFailed,
    /// Invalid or unsupported DMU objset / dnode / ZAP structure.
    InvalidDmuObject(&'static str),
    /// Requested key was not found in a ZAP object.
    ZapKeyNotFound,
    /// XDR nvlist encoding header is unsupported or malformed.
    InvalidNvListHeader { encoding: u8, endian: u8 },
    /// XDR nvlist version is unsupported (OpenZFS expects version `0`).
    UnsupportedNvListVersion(i32),
    /// XDR nvlist input ended unexpectedly.
    UnexpectedEof,
    /// XDR nvlist exceeded maximum allowed recursion depth.
    RecursionLimitExceeded { max_depth: usize },
    /// XDR nvlist contained an unsupported or unknown `data_type_t` tag.
    UnsupportedNvDataType(i32),
    /// XDR nvlist contained invalid UTF-8 in a pair name or string value.
    InvalidUtf8,
    /// XDR nvlist pair length, element count, or padding was invalid or out of bounds.
    MalformedNvPair,
    /// Required label configuration key was missing or had an unexpected type.
    MissingConfigField(&'static str),
    /// Invalid `ashift` value (OpenZFS allows `9..=16`).
    InvalidAshift(u64),
    /// Uberblock magic did not match `UBERBLOCK_MAGIC` (`0x00bab10c`).
    BadUberblockMagic(u64),
    /// Uberblock SPA version is invalid or unsupported.
    UnsupportedSpaVersion(u64),
    /// Uberblock has `ub_txg == 0` (unused slot).
    EmptyUberblock,
    /// No valid vdev label could be decoded from any of L0..L3.
    NoValidLabel,
    /// No valid active uberblock could be elected from any label ring.
    NoValidUberblock,
    /// Requested dataset path was not found in the pool MOS.
    DatasetNotFound,
    /// Requested snapshot name was not found on the dataset.
    SnapshotNotFound,
    /// Requested POSIX path or directory entry was not found in the ZPL dataset.
    PathNotFound,
    /// Expected a ZPL directory inode.
    NotADirectory,
    /// Expected a ZPL regular file inode.
    NotARegularFile,
    /// Expected a ZPL symbolic link inode.
    NotASymlink,
    /// Symbolic link traversal exceeded the loop recursion limit.
    SymlinkLoop,
    /// Malformed OpenZFS System Attributes (`sa_hdr_phys_t`) buffer.
    InvalidSaHeader(&'static str),
    /// Referenced SA layout number was not present in the dataset's `LAYOUTS` ZAP.
    UnknownSaLayout(u16),
    /// No free space remaining in the pool's metaslabs for the requested allocation.
    NoSpace,
    /// Attempted to mutate a read-only dataset (such as a snapshot) or unsupported feature set.
    ReadOnlyDataset,
    /// Target directory entry already exists.
    AlreadyExists,
    /// Attempted to remove a non-empty directory.
    DirectoryNotEmpty,
    /// Malformed or inconsistent OpenZFS space map (`space_map_phys_t` or entry stream).
    InvalidSpaceMap(&'static str),
    /// Malformed or invalid OpenZFS ZIL header, chain block, or log record.
    InvalidZil(&'static str),
    /// Invalid RAIDZ geometry, parity level, or stripe buffer configuration.
    InvalidRaidz(&'static str),
    /// RAIDZ erasure count exceeds parity tolerance (`1` for RAIDZ1, `2` for RAIDZ2).
    RaidzReconstructionFailed,
    /// Invalid mirror vdev topology, child GUID layout, or configuration.
    InvalidMirror(&'static str),
    /// No healthy mirror child vdev remains available to satisfy the operation.
    MirrorUnavailable,
    /// Concurrent TXG/ARC/ZIO/metaslab coordinator state rejected the transition.
    InvalidConcurrencyState(&'static str),
}

impl fmt::Display for ZfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfBounds {
                offset,
                len,
                device_size,
            } => write!(
                f,
                "read out of bounds: offset={offset:#x}, len={len}, device_size={device_size:#x}"
            ),
            Self::IoError(code) => write!(f, "block device I/O error: {code}"),
            Self::DeviceTooSmall {
                device_size,
                min_size,
            } => write!(
                f,
                "device too small for ZFS vdev labels: {device_size} bytes < {min_size} bytes"
            ),
            Self::InvalidLabelIndex(idx) => {
                write!(f, "invalid vdev label index {idx} (expected 0..4)")
            }
            Self::InvalidBufferLength { expected, actual } => {
                write!(
                    f,
                    "invalid buffer length: expected {expected}, got {actual}"
                )
            }
            Self::BadEckMagic(magic) => write!(f, "invalid zio_eck_t magic: {magic:#018x}"),
            Self::ChecksumMismatch { expected, actual } => write!(
                f,
                "checksum mismatch: expected {:016x}:{:016x}:{:016x}:{:016x}, got {:016x}:{:016x}:{:016x}:{:016x}",
                expected[0],
                expected[1],
                expected[2],
                expected[3],
                actual[0],
                actual[1],
                actual[2],
                actual[3]
            ),
            Self::UnsupportedChecksum(id) => write!(f, "unsupported checksum algorithm id: {id}"),
            Self::MissingChecksumSalt => {
                write!(
                    f,
                    "missing 32-byte checksum salt for salted checksum algorithm"
                )
            }
            Self::UnsupportedCompression(id) => {
                write!(f, "unsupported compression algorithm id: {id}")
            }
            Self::DecompressionFailed(msg) => write!(f, "decompression failed: {msg}"),
            Self::GangDepthExceeded { max_depth } => {
                write!(f, "gang block recursion exceeded limit of {max_depth}")
            }
            Self::AllDvasFailed => write!(f, "all valid DVAs failed checksum or I/O verification"),
            Self::MissingEncryptionKey => {
                write!(f, "encrypted block requires an unwrapped ZioCryptKey")
            }
            Self::UnsupportedCryptoSuite(id) => write!(f, "unsupported ZFS crypto suite: {id}"),
            Self::InvalidKeyLength { expected, actual } => {
                write!(f, "invalid key length: expected {expected}, got {actual}")
            }
            Self::MacVerificationFailed => write!(f, "cryptographic MAC verification failed"),
            Self::InvalidDmuObject(msg) => write!(f, "invalid DMU object: {msg}"),
            Self::ZapKeyNotFound => write!(f, "ZAP key not found"),
            Self::InvalidNvListHeader { encoding, endian } => write!(
                f,
                "invalid nvlist stream header: encoding={encoding}, endian={endian}"
            ),
            Self::UnsupportedNvListVersion(v) => write!(f, "unsupported nvlist version: {v}"),
            Self::UnexpectedEof => write!(f, "unexpected end of XDR nvlist buffer"),
            Self::RecursionLimitExceeded { max_depth } => {
                write!(f, "nvlist recursion depth exceeded limit of {max_depth}")
            }
            Self::UnsupportedNvDataType(tag) => write!(f, "unsupported nvpair data type: {tag}"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in XDR nvlist string"),
            Self::MalformedNvPair => write!(f, "malformed XDR nvpair framing or element count"),
            Self::MissingConfigField(name) => {
                write!(f, "missing or mistyped vdev label config field: {name}")
            }
            Self::InvalidAshift(ashift) => {
                write!(f, "invalid ashift {ashift} (OpenZFS supports 9..=16)")
            }
            Self::BadUberblockMagic(magic) => write!(f, "invalid uberblock magic: {magic:#018x}"),
            Self::UnsupportedSpaVersion(ver) => write!(f, "unsupported SPA version: {ver}"),
            Self::EmptyUberblock => write!(f, "uberblock slot is empty (txg == 0)"),
            Self::NoValidLabel => write!(f, "no valid vdev label found in L0..L3"),
            Self::NoValidUberblock => write!(f, "no valid uberblock found across L0..L3"),
            Self::DatasetNotFound => write!(f, "dataset not found in pool MOS"),
            Self::SnapshotNotFound => write!(f, "snapshot not found on dataset"),
            Self::PathNotFound => write!(f, "path not found in ZPL dataset"),
            Self::NotADirectory => write!(f, "ZPL object is not a directory"),
            Self::NotARegularFile => write!(f, "ZPL object is not a regular file"),
            Self::NotASymlink => write!(f, "ZPL object is not a symbolic link"),
            Self::SymlinkLoop => write!(f, "too many levels of symbolic links"),
            Self::InvalidSaHeader(msg) => write!(f, "invalid System Attributes header: {msg}"),
            Self::UnknownSaLayout(id) => write!(f, "unknown System Attributes layout id: {id}"),
            Self::NoSpace => write!(f, "no free space remaining in pool metaslabs"),
            Self::ReadOnlyDataset => write!(f, "cannot mutate read-only dataset"),
            Self::AlreadyExists => write!(f, "directory entry already exists"),
            Self::DirectoryNotEmpty => write!(f, "directory is not empty"),
            Self::InvalidSpaceMap(msg) => write!(f, "invalid OpenZFS space map: {msg}"),
            Self::InvalidZil(msg) => write!(f, "invalid OpenZFS ZIL: {msg}"),
            Self::InvalidRaidz(msg) => write!(f, "invalid OpenZFS RAIDZ geometry: {msg}"),
            Self::RaidzReconstructionFailed => {
                write!(f, "RAIDZ failure count exceeds parity tolerance")
            }
            Self::InvalidMirror(msg) => write!(f, "invalid OpenZFS mirror topology: {msg}"),
            Self::MirrorUnavailable => {
                write!(f, "no healthy mirror child vdev available")
            }
            Self::InvalidConcurrencyState(msg) => {
                write!(f, "invalid ZFS concurrency state: {msg}")
            }
        }
    }
}

impl core::error::Error for ZfsError {}
