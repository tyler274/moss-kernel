//! LUKS2 binary header, JSON metadata area, and keyslot hygiene validator.
//!
//! Implements read-only validation of the LUKS2 On-Disk Format v1.0.x:
//! - Binary header (`LUKS\xba\xbe` primary / `SKUL\xba\xbe` secondary, version 2)
//! - Allowed header sizes (`16 KiB`..=`4 MiB` powers of two), `hdr_offset`,
//!   zeroed padding, NUL-terminated ASCII fields, and constant-time SHA-256 /
//!   SHA-512 checksum verification over the full `hdr_size` area.
//! - Primary/secondary header pair reconciliation (`seqid`, matching UUID and
//!   `csum_alg`, distinct `salt` per spec).
//! - Zero-alloc iterative RFC 8259 JSON metadata validator (bounded nesting
//!   depth, duplicate top-level key rejection, required `keyslots`/`tokens`/
//!   `segments`/`digests`/`config` objects, `config.json_size` &
//!   `config.keyslots_size` bounds, keyslot alignment & non-overlap, segment
//!   non-overlap with header/keyslots area).
//! - Fixed-size [`KeyslotTable`] with explicit zeroization on revoke/drop.

use core::fmt;

use crate::crypto::{SecretKey, Sha256, Sha512, ct_eq, is_all_zero};
use crate::xts::is_valid_sector_size;

/// Primary LUKS2 binary header magic (`LUKS\xba\xbe`).
pub const LUKS2_MAGIC_PRIMARY: [u8; 6] = [b'L', b'U', b'K', b'S', 0xba, 0xbe];

/// Secondary (backup) LUKS2 binary header magic (`SKUL\xba\xbe`).
pub const LUKS2_MAGIC_SECONDARY: [u8; 6] = [b'S', b'K', b'U', b'L', 0xba, 0xbe];

/// Required LUKS2 binary header version field.
pub const LUKS2_VERSION: u16 = 2;

/// Fixed size of the LUKS2 binary header (4096 bytes).
pub const LUKS2_BIN_HDR_SIZE: usize = 4096;

/// Minimum total LUKS2 header + JSON area size (16 KiB).
pub const LUKS2_MIN_HDR_SIZE: u64 = 16 * 1024;

/// Maximum total LUKS2 header + JSON area size (4 MiB).
pub const LUKS2_MAX_HDR_SIZE: u64 = 4 * 1024 * 1024;

/// Byte offset of the `csum` field within the binary header.
pub const LUKS2_CSUM_OFFSET: usize = 0x1C0;

/// Length of the `csum` field within the binary header.
pub const LUKS2_CSUM_LEN: usize = 64;

/// Maximum nesting depth permitted in the LUKS2 JSON metadata area.
pub const MAX_JSON_DEPTH: usize = 32;

/// Maximum number of keyslots tracked by [`KeyslotTable`].
pub const MAX_KEYSLOTS: usize = 32;

/// Required byte alignment for LUKS2 keyslot binary areas.
pub const KEYSLOT_AREA_ALIGN: u64 = 512;

/// Required byte alignment for `config.keyslots_size`.
pub const KEYSLOTS_SIZE_ALIGN: u64 = 4096;

/// Role of a LUKS2 binary header on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Luks2HeaderRole {
    /// Primary header at offset `0` with magic `LUKS\xba\xbe`.
    Primary,
    /// Secondary (backup) header at offset `hdr_size` with magic `SKUL\xba\xbe`.
    Secondary,
}

/// Supported LUKS2 header checksum algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Luks2ChecksumAlg {
    /// SHA-256 (32-byte digest).
    Sha256,
    /// SHA-512 (64-byte digest).
    Sha512,
}

impl Luks2ChecksumAlg {
    /// Digest length in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    fn parse(raw: &[u8]) -> Result<Self, Luks2Error> {
        let s = parse_nul_ascii(raw)?;
        match s {
            b"sha256" => Ok(Self::Sha256),
            b"sha512" => Ok(Self::Sha512),
            _ => Err(Luks2Error::UnsupportedChecksumAlg),
        }
    }
}

/// Errors returned by LUKS2 validation and keyslot operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Luks2Error {
    /// Input buffer is shorter than the binary header or declared `hdr_size`.
    BufferTooShort,
    /// Magic bytes match neither `LUKS\xba\xbe` nor `SKUL\xba\xbe`.
    InvalidMagic,
    /// Header version is not `2`.
    InvalidVersion,
    /// `hdr_size` is not a spec-allowed power of two in `16 KiB..=4 MiB`.
    InvalidHeaderSize,
    /// `seqid` is zero (invalid per LUKS2 spec).
    InvalidSeqId,
    /// `hdr_offset` does not match `0` (primary) or `hdr_size` (secondary).
    InvalidHeaderOffset,
    /// Non-zero bytes found inside required zero padding or after NUL terminator.
    NonZeroPadding,
    /// Text field contains non-ASCII/control bytes or lacks NUL termination.
    InvalidAsciiField,
    /// Checksum algorithm is not supported (`sha256` or `sha512`).
    UnsupportedChecksumAlg,
    /// Header checksum mismatch (computed over `hdr_size` with zeroed `csum`).
    ChecksumMismatch,
    /// Primary and secondary headers disagree on `uuid`, `hdr_size`, or
    /// `csum_alg`, or share the same `salt`.
    HeaderPairMismatch,
    /// Both primary and secondary headers failed validation.
    NoValidHeader,
    /// JSON metadata area is malformed or violates RFC 8259.
    MalformedJson,
    /// JSON metadata exceeds [`MAX_JSON_DEPTH`].
    JsonDepthExceeded,
    /// Required top-level LUKS2 JSON object is missing or duplicated.
    InvalidJsonStructure,
    /// `config.json_size` or `config.keyslots_size` is inconsistent or overflows.
    InvalidConfigBounds,
    /// Keyslot ID is invalid, out of range (`>= 32`), or duplicated.
    InvalidKeyslotId,
    /// Keyslot parameters (type, key_size, area alignment, bounds) are invalid.
    InvalidKeyslotParams,
    /// Two keyslot areas overlap on disk.
    KeyslotOverlap,
    /// Segment offset, sector size, or encryption metadata is invalid or
    /// overlaps the LUKS2 header/keyslots area.
    InvalidSegment,
    /// Referenced keyslot index is empty/inactive.
    KeyslotInactive,
    /// Arithmetic overflow during offset/size bounds checking.
    BoundsOverflow,
}

impl fmt::Display for Luks2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort => f.write_str("LUKS2 buffer shorter than header size"),
            Self::InvalidMagic => f.write_str("invalid LUKS2 magic bytes"),
            Self::InvalidVersion => f.write_str("unsupported LUKS2 version (expected 2)"),
            Self::InvalidHeaderSize => f.write_str("invalid LUKS2 hdr_size"),
            Self::InvalidSeqId => f.write_str("LUKS2 seqid must be non-zero"),
            Self::InvalidHeaderOffset => f.write_str("invalid LUKS2 hdr_offset for role"),
            Self::NonZeroPadding => f.write_str("non-zero bytes in LUKS2 reserved padding"),
            Self::InvalidAsciiField => f.write_str("invalid NUL-terminated ASCII field in LUKS2"),
            Self::UnsupportedChecksumAlg => f.write_str("unsupported LUKS2 checksum algorithm"),
            Self::ChecksumMismatch => f.write_str("LUKS2 header checksum mismatch"),
            Self::HeaderPairMismatch => f.write_str("LUKS2 primary/secondary header mismatch"),
            Self::NoValidHeader => f.write_str("no valid LUKS2 header found"),
            Self::MalformedJson => f.write_str("malformed LUKS2 JSON metadata"),
            Self::JsonDepthExceeded => f.write_str("LUKS2 JSON metadata nesting too deep"),
            Self::InvalidJsonStructure => f.write_str("missing or duplicate LUKS2 JSON object"),
            Self::InvalidConfigBounds => f.write_str("invalid LUKS2 config json/keyslots bounds"),
            Self::InvalidKeyslotId => f.write_str("invalid or duplicate LUKS2 keyslot ID"),
            Self::InvalidKeyslotParams => f.write_str("invalid LUKS2 keyslot parameters"),
            Self::KeyslotOverlap => f.write_str("overlapping LUKS2 keyslot areas"),
            Self::InvalidSegment => f.write_str("invalid LUKS2 segment bounds or sector size"),
            Self::KeyslotInactive => f.write_str("LUKS2 keyslot is not active"),
            Self::BoundsOverflow => f.write_str("LUKS2 offset/size arithmetic overflow"),
        }
    }
}

/// Returns `true` if `hdr_size` is a spec-allowed LUKS2 header size
/// (power of two in `16 KiB..=4 MiB`).
#[inline]
#[must_use]
pub const fn is_valid_hdr_size(hdr_size: u64) -> bool {
    hdr_size >= LUKS2_MIN_HDR_SIZE && hdr_size <= LUKS2_MAX_HDR_SIZE && hdr_size.is_power_of_two()
}

/// Parsed and checksum-verified LUKS2 binary header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks2BinaryHeader {
    /// Whether this is the primary or secondary header.
    pub role: Luks2HeaderRole,
    /// Declared total header size (`4096` + JSON metadata area).
    pub hdr_size: u64,
    /// Monotonically increasing sequence ID (`>= 1`).
    pub seqid: u64,
    /// Header offset on disk (`0` for primary, `hdr_size` for secondary).
    pub hdr_offset: u64,
    /// Checksum algorithm used for this header.
    pub csum_alg: Luks2ChecksumAlg,
    /// Raw 64-byte salt unique to this header copy.
    pub salt: [u8; 64],
    /// Raw 40-byte NUL-padded UUID field.
    pub uuid: [u8; 40],
    /// Length of the UUID ASCII text before the first NUL byte.
    pub uuid_len: usize,
    /// Raw 48-byte NUL-padded label field.
    pub label: [u8; 48],
    /// Length of the label ASCII text before the first NUL byte.
    pub label_len: usize,
    /// Raw 48-byte NUL-padded subsystem field.
    pub subsystem: [u8; 48],
    /// Length of the subsystem ASCII text before the first NUL byte.
    pub subsystem_len: usize,
    /// Raw 64-byte checksum field.
    pub csum: [u8; LUKS2_CSUM_LEN],
}

impl Luks2BinaryHeader {
    /// Parses and validates a single LUKS2 header area (binary header + JSON).
    ///
    /// Verifies magic, version, `hdr_size`, `seqid`, `hdr_offset`, zeroed
    /// padding, NUL-terminated ASCII fields, and the full SHA-256/SHA-512
    /// checksum over `buf[..hdr_size]`.
    pub fn parse_and_verify(buf: &[u8]) -> Result<Self, Luks2Error> {
        if buf.len() < LUKS2_BIN_HDR_SIZE {
            return Err(Luks2Error::BufferTooShort);
        }

        let magic: [u8; 6] = [buf[0], buf[1], buf[2], buf[3], buf[4], buf[5]];
        let role = if magic == LUKS2_MAGIC_PRIMARY {
            Luks2HeaderRole::Primary
        } else if magic == LUKS2_MAGIC_SECONDARY {
            Luks2HeaderRole::Secondary
        } else {
            return Err(Luks2Error::InvalidMagic);
        };

        let version = u16::from_be_bytes([buf[0x06], buf[0x07]]);
        if version != LUKS2_VERSION {
            return Err(Luks2Error::InvalidVersion);
        }

        let hdr_size = read_be_u64(buf, 0x08)?;
        if !is_valid_hdr_size(hdr_size) {
            return Err(Luks2Error::InvalidHeaderSize);
        }
        let hdr_size_usize = usize::try_from(hdr_size).map_err(|_| Luks2Error::BoundsOverflow)?;
        if buf.len() < hdr_size_usize {
            return Err(Luks2Error::BufferTooShort);
        }

        let seqid = read_be_u64(buf, 0x10)?;
        if seqid == 0 {
            return Err(Luks2Error::InvalidSeqId);
        }

        let label_slice = &buf[0x18..0x48];
        let label_len = parse_nul_ascii(label_slice)?.len();
        let mut label = [0u8; 48];
        label.copy_from_slice(label_slice);

        let csum_alg = Luks2ChecksumAlg::parse(&buf[0x48..0x68])?;

        let mut salt = [0u8; 64];
        salt.copy_from_slice(&buf[0x68..0xA8]);

        let uuid_slice = &buf[0xA8..0xD0];
        let uuid_len = parse_nul_ascii(uuid_slice)?.len();
        if uuid_len == 0 {
            return Err(Luks2Error::InvalidAsciiField);
        }
        let mut uuid = [0u8; 40];
        uuid.copy_from_slice(uuid_slice);

        let subsystem_slice = &buf[0xD0..0x100];
        let subsystem_len = parse_nul_ascii(subsystem_slice)?.len();
        let mut subsystem = [0u8; 48];
        subsystem.copy_from_slice(subsystem_slice);

        let hdr_offset = read_be_u64(buf, 0x100)?;
        let expected_offset = match role {
            Luks2HeaderRole::Primary => 0,
            Luks2HeaderRole::Secondary => hdr_size,
        };
        if hdr_offset != expected_offset {
            return Err(Luks2Error::InvalidHeaderOffset);
        }

        if !is_all_zero(&buf[0x108..LUKS2_CSUM_OFFSET]) {
            return Err(Luks2Error::NonZeroPadding);
        }
        if !is_all_zero(&buf[0x200..LUKS2_BIN_HDR_SIZE]) {
            return Err(Luks2Error::NonZeroPadding);
        }

        let mut csum = [0u8; LUKS2_CSUM_LEN];
        csum.copy_from_slice(&buf[LUKS2_CSUM_OFFSET..LUKS2_CSUM_OFFSET + LUKS2_CSUM_LEN]);
        let digest_len = csum_alg.digest_len();
        if !is_all_zero(&csum[digest_len..]) {
            return Err(Luks2Error::NonZeroPadding);
        }

        let mut computed = [0u8; LUKS2_CSUM_LEN];
        compute_header_checksum(&buf[..hdr_size_usize], csum_alg, &mut computed);
        if !ct_eq(&computed[..digest_len], &csum[..digest_len]) {
            return Err(Luks2Error::ChecksumMismatch);
        }

        Ok(Self {
            role,
            hdr_size,
            seqid,
            hdr_offset,
            csum_alg,
            salt,
            uuid,
            uuid_len,
            label,
            label_len,
            subsystem,
            subsystem_len,
            csum,
        })
    }

    /// Returns the UUID bytes without trailing NUL padding.
    #[must_use]
    pub fn uuid_bytes(&self) -> &[u8] {
        &self.uuid[..self.uuid_len]
    }
}

/// Computes the LUKS2 header checksum over `header_area` with the `csum` field
/// (`0x1C0..0x200`) treated as 64 zero bytes.
pub fn compute_header_checksum(
    header_area: &[u8],
    alg: Luks2ChecksumAlg,
    out: &mut [u8; LUKS2_CSUM_LEN],
) {
    out.fill(0);
    let zeros = [0u8; LUKS2_CSUM_LEN];
    let csum_end = LUKS2_CSUM_OFFSET + LUKS2_CSUM_LEN;
    match alg {
        Luks2ChecksumAlg::Sha256 => {
            let mut h = Sha256::new();
            h.update(&header_area[..LUKS2_CSUM_OFFSET]);
            h.update(&zeros);
            h.update(&header_area[csum_end..]);
            let d = h.finalize();
            out[..32].copy_from_slice(&d);
        }
        Luks2ChecksumAlg::Sha512 => {
            let mut h = Sha512::new();
            h.update(&header_area[..LUKS2_CSUM_OFFSET]);
            h.update(&zeros);
            h.update(&header_area[csum_end..]);
            let d = h.finalize();
            out.copy_from_slice(&d);
        }
    }
}

/// Validates a primary and secondary LUKS2 header pair.
///
/// If both validate, enforces matching `hdr_size`, `csum_alg`, and `uuid`,
/// distinct `salt` values, and returns the copy with the higher `seqid`. If
/// only one validates, falls back to the surviving header.
pub fn validate_header_pair(
    primary_buf: &[u8],
    secondary_buf: &[u8],
) -> Result<(Luks2BinaryHeader, Luks2HeaderRole), Luks2Error> {
    let p = Luks2BinaryHeader::parse_and_verify(primary_buf).and_then(|h| {
        if h.role == Luks2HeaderRole::Primary {
            Ok(h)
        } else {
            Err(Luks2Error::InvalidMagic)
        }
    });
    let s = Luks2BinaryHeader::parse_and_verify(secondary_buf).and_then(|h| {
        if h.role == Luks2HeaderRole::Secondary {
            Ok(h)
        } else {
            Err(Luks2Error::InvalidMagic)
        }
    });

    match (p, s) {
        (Ok(ph), Ok(sh)) => {
            if ph.hdr_size != sh.hdr_size
                || ph.csum_alg != sh.csum_alg
                || ph.uuid_bytes() != sh.uuid_bytes()
                || ct_eq(&ph.salt, &sh.salt)
            {
                return Err(Luks2Error::HeaderPairMismatch);
            }
            if sh.seqid > ph.seqid {
                Ok((sh, Luks2HeaderRole::Secondary))
            } else {
                Ok((ph, Luks2HeaderRole::Primary))
            }
        }
        (Ok(ph), Err(_)) => Ok((ph, Luks2HeaderRole::Primary)),
        (Err(_), Ok(sh)) => Ok((sh, Luks2HeaderRole::Secondary)),
        (Err(_), Err(_)) => Err(Luks2Error::NoValidHeader),
    }
}

// ---------------------------------------------------------------------------
// Zero-alloc JSON metadata area validator
// ---------------------------------------------------------------------------

/// Byte range of an active keyslot area on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyslotArea {
    /// Byte offset from the start of the device.
    pub offset: u64,
    /// Size of the keyslot binary area in bytes.
    pub size: u64,
}

impl KeyslotArea {
    /// Returns `true` if `self` and `other` overlap on disk (overflow-safe).
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        let self_end = match self.offset.checked_add(self.size) {
            Some(v) => v,
            None => return true,
        };
        let other_end = match other.offset.checked_add(other.size) {
            Some(v) => v,
            None => return true,
        };
        self.offset < other_end && other.offset < self_end
    }
}

/// Summary extracted by [`validate_json_metadata`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Luks2MetadataSummary {
    /// `config.json_size` value (bytes).
    pub json_size: u64,
    /// `config.keyslots_size` value (bytes).
    pub keyslots_size: u64,
    /// Number of valid keyslots declared in `keyslots`.
    pub keyslot_count: usize,
    /// Number of valid segments declared in `segments`.
    pub segment_count: usize,
    /// Number of entries declared in `digests`.
    pub digest_count: usize,
    /// Number of entries declared in `tokens`.
    pub token_count: usize,
    /// First data byte offset after `2 * hdr_size + keyslots_size`.
    pub keyslots_area_end: u64,
}

/// Validates a LUKS2 JSON metadata area (`buf[4096..hdr_size]`) without heap
/// allocation or recursion.
pub fn validate_json_metadata(
    json_area: &[u8],
    hdr_size: u64,
) -> Result<Luks2MetadataSummary, Luks2Error> {
    if !is_valid_hdr_size(hdr_size) {
        return Err(Luks2Error::InvalidHeaderSize);
    }
    let expected_json_len = hdr_size
        .checked_sub(LUKS2_BIN_HDR_SIZE as u64)
        .ok_or(Luks2Error::BoundsOverflow)?;
    if (json_area.len() as u64) != expected_json_len {
        return Err(Luks2Error::BufferTooShort);
    }

    // Must be NUL-terminated with only NUL padding after the first zero byte.
    let nul_pos = json_area
        .iter()
        .position(|&b| b == 0)
        .ok_or(Luks2Error::MalformedJson)?;
    if !is_all_zero(&json_area[nul_pos..]) {
        return Err(Luks2Error::NonZeroPadding);
    }
    let json = &json_area[..nul_pos];
    if json.is_empty() {
        return Err(Luks2Error::MalformedJson);
    }

    // Pass 1: strict iterative RFC 8259 syntax & depth check.
    validate_json_syntax(json)?;

    // Pass 2: structural extraction of required LUKS2 top-level objects.
    let mut p = JsonCursor::new(json);
    p.skip_ws();
    p.expect_byte(b'{')?;
    p.skip_ws();
    if p.peek() == Some(b'}') {
        return Err(Luks2Error::InvalidJsonStructure);
    }

    let mut seen_sections = 0u8; // bit 0..4: keyslots, tokens, segments, digests, config
    let mut json_size: Option<u64> = None;
    let mut keyslots_size: Option<u64> = None;
    let mut keyslot_areas: [Option<KeyslotArea>; MAX_KEYSLOTS] = [None; MAX_KEYSLOTS];
    let mut keyslot_count = 0usize;
    let mut segment_offsets: [Option<(u64, usize)>; MAX_KEYSLOTS] = [None; MAX_KEYSLOTS];
    let mut segment_count = 0usize;
    let mut digest_count = 0usize;
    let mut token_count = 0usize;

    loop {
        p.skip_ws();
        let key = p.parse_string_slice()?;
        p.skip_ws();
        p.expect_byte(b':')?;
        p.skip_ws();

        match key {
            b"keyslots" => {
                set_unique_bit(&mut seen_sections, 0)?;
                keyslot_count = parse_keyslots_object(&mut p, &mut keyslot_areas)?;
            }
            b"tokens" => {
                set_unique_bit(&mut seen_sections, 1)?;
                token_count = count_object_entries(&mut p)?;
            }
            b"segments" => {
                set_unique_bit(&mut seen_sections, 2)?;
                segment_count = parse_segments_object(&mut p, &mut segment_offsets)?;
            }
            b"digests" => {
                set_unique_bit(&mut seen_sections, 3)?;
                digest_count = count_object_entries(&mut p)?;
            }
            b"config" => {
                set_unique_bit(&mut seen_sections, 4)?;
                let (js, ks) = parse_config_object(&mut p)?;
                json_size = Some(js);
                keyslots_size = Some(ks);
            }
            _ => {
                p.skip_value()?;
            }
        }

        p.skip_ws();
        match p.next_byte() {
            Some(b',') => continue,
            Some(b'}') => break,
            _ => return Err(Luks2Error::MalformedJson),
        }
    }

    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(Luks2Error::MalformedJson);
    }

    if seen_sections != 0b1_1111 {
        return Err(Luks2Error::InvalidJsonStructure);
    }

    let js = json_size.ok_or(Luks2Error::InvalidConfigBounds)?;
    let ks = keyslots_size.ok_or(Luks2Error::InvalidConfigBounds)?;
    if js != expected_json_len {
        return Err(Luks2Error::InvalidConfigBounds);
    }
    if ks == 0 || ks % KEYSLOTS_SIZE_ALIGN != 0 {
        return Err(Luks2Error::InvalidConfigBounds);
    }

    let two_hdrs = hdr_size.checked_mul(2).ok_or(Luks2Error::BoundsOverflow)?;
    let keyslots_area_end = two_hdrs.checked_add(ks).ok_or(Luks2Error::BoundsOverflow)?;

    // Validate all keyslot binary areas lie inside [2*hdr_size, keyslots_area_end)
    // and never overlap each other.
    for (i, slot_i) in keyslot_areas.iter().enumerate() {
        let Some(a) = slot_i else { continue };
        if a.size == 0 || a.offset % KEYSLOT_AREA_ALIGN != 0 || a.size % KEYSLOT_AREA_ALIGN != 0 {
            return Err(Luks2Error::InvalidKeyslotParams);
        }
        let end_a = a
            .offset
            .checked_add(a.size)
            .ok_or(Luks2Error::BoundsOverflow)?;
        if a.offset < two_hdrs || end_a > keyslots_area_end {
            return Err(Luks2Error::InvalidKeyslotParams);
        }
        for slot_j in &keyslot_areas[i + 1..] {
            if let Some(b) = slot_j
                && a.overlaps(b)
            {
                return Err(Luks2Error::KeyslotOverlap);
            }
        }
    }

    // Validate segments start past the LUKS2 metadata + keyslots area.
    for seg in segment_offsets.iter().flatten() {
        let (off, sector_size) = *seg;
        if !is_valid_sector_size(sector_size) || off < keyslots_area_end {
            return Err(Luks2Error::InvalidSegment);
        }
    }

    Ok(Luks2MetadataSummary {
        json_size: js,
        keyslots_size: ks,
        keyslot_count,
        segment_count,
        digest_count,
        token_count,
        keyslots_area_end,
    })
}

fn set_unique_bit(mask: &mut u8, bit: u8) -> Result<(), Luks2Error> {
    let flag = 1u8 << bit;
    if (*mask & flag) != 0 {
        return Err(Luks2Error::InvalidJsonStructure);
    }
    *mask |= flag;
    Ok(())
}

fn parse_config_object(p: &mut JsonCursor<'_>) -> Result<(u64, u64), Luks2Error> {
    p.expect_byte(b'{')?;
    p.skip_ws();
    if p.peek() == Some(b'}') {
        return Err(Luks2Error::InvalidConfigBounds);
    }
    let mut json_size = None;
    let mut keyslots_size = None;
    loop {
        p.skip_ws();
        let k = p.parse_string_slice()?;
        p.skip_ws();
        p.expect_byte(b':')?;
        p.skip_ws();
        match k {
            b"json_size" => {
                if json_size.is_some() {
                    return Err(Luks2Error::InvalidConfigBounds);
                }
                let s = p.parse_string_slice()?;
                json_size = Some(parse_decimal_u64(s)?);
            }
            b"keyslots_size" => {
                if keyslots_size.is_some() {
                    return Err(Luks2Error::InvalidConfigBounds);
                }
                let s = p.parse_string_slice()?;
                keyslots_size = Some(parse_decimal_u64(s)?);
            }
            _ => p.skip_value()?,
        }
        p.skip_ws();
        match p.next_byte() {
            Some(b',') => continue,
            Some(b'}') => break,
            _ => return Err(Luks2Error::MalformedJson),
        }
    }
    match (json_size, keyslots_size) {
        (Some(j), Some(k)) => Ok((j, k)),
        _ => Err(Luks2Error::InvalidConfigBounds),
    }
}

fn parse_keyslots_object(
    p: &mut JsonCursor<'_>,
    areas: &mut [Option<KeyslotArea>; MAX_KEYSLOTS],
) -> Result<usize, Luks2Error> {
    p.expect_byte(b'{')?;
    p.skip_ws();
    if p.peek() == Some(b'}') {
        p.next_byte();
        return Ok(0);
    }
    let mut count = 0usize;
    loop {
        p.skip_ws();
        let id_bytes = p.parse_string_slice()?;
        let id = parse_decimal_u64(id_bytes)?;
        if id >= MAX_KEYSLOTS as u64 {
            return Err(Luks2Error::InvalidKeyslotId);
        }
        let slot_idx = id as usize;
        if areas[slot_idx].is_some() {
            return Err(Luks2Error::InvalidKeyslotId);
        }
        p.skip_ws();
        p.expect_byte(b':')?;
        p.skip_ws();
        let area = parse_single_keyslot(p)?;
        areas[slot_idx] = Some(area);
        count += 1;

        p.skip_ws();
        match p.next_byte() {
            Some(b',') => continue,
            Some(b'}') => break,
            _ => return Err(Luks2Error::MalformedJson),
        }
    }
    Ok(count)
}

fn parse_single_keyslot(p: &mut JsonCursor<'_>) -> Result<KeyslotArea, Luks2Error> {
    p.expect_byte(b'{')?;
    p.skip_ws();
    let mut has_type = false;
    let mut key_size = None;
    let mut area = None;
    loop {
        p.skip_ws();
        let k = p.parse_string_slice()?;
        p.skip_ws();
        p.expect_byte(b':')?;
        p.skip_ws();
        match k {
            b"type" => {
                let t = p.parse_string_slice()?;
                if t != b"luks2" && t != b"reencrypt" {
                    return Err(Luks2Error::InvalidKeyslotParams);
                }
                has_type = true;
            }
            b"key_size" => {
                let v = p.parse_u64_number()?;
                if v == 0 || v > 512 {
                    return Err(Luks2Error::InvalidKeyslotParams);
                }
                key_size = Some(v);
            }
            b"area" => {
                area = Some(parse_keyslot_area(p)?);
            }
            _ => p.skip_value()?,
        }
        p.skip_ws();
        match p.next_byte() {
            Some(b',') => continue,
            Some(b'}') => break,
            _ => return Err(Luks2Error::MalformedJson),
        }
    }
    if !has_type || key_size.is_none() {
        return Err(Luks2Error::InvalidKeyslotParams);
    }
    area.ok_or(Luks2Error::InvalidKeyslotParams)
}

fn parse_keyslot_area(p: &mut JsonCursor<'_>) -> Result<KeyslotArea, Luks2Error> {
    p.expect_byte(b'{')?;
    p.skip_ws();
    let mut offset = None;
    let mut size = None;
    loop {
        p.skip_ws();
        let k = p.parse_string_slice()?;
        p.skip_ws();
        p.expect_byte(b':')?;
        p.skip_ws();
        match k {
            b"offset" => {
                let s = p.parse_string_slice()?;
                offset = Some(parse_decimal_u64(s)?);
            }
            b"size" => {
                let s = p.parse_string_slice()?;
                size = Some(parse_decimal_u64(s)?);
            }
            _ => p.skip_value()?,
        }
        p.skip_ws();
        match p.next_byte() {
            Some(b',') => continue,
            Some(b'}') => break,
            _ => return Err(Luks2Error::MalformedJson),
        }
    }
    match (offset, size) {
        (Some(o), Some(s)) => Ok(KeyslotArea { offset: o, size: s }),
        _ => Err(Luks2Error::InvalidKeyslotParams),
    }
}

fn parse_segments_object(
    p: &mut JsonCursor<'_>,
    segments: &mut [Option<(u64, usize)>; MAX_KEYSLOTS],
) -> Result<usize, Luks2Error> {
    p.expect_byte(b'{')?;
    p.skip_ws();
    if p.peek() == Some(b'}') {
        p.next_byte();
        return Ok(0);
    }
    let mut count = 0usize;
    loop {
        p.skip_ws();
        let _id = p.parse_string_slice()?;
        p.skip_ws();
        p.expect_byte(b':')?;
        p.skip_ws();
        let seg = parse_single_segment(p)?;
        if count >= MAX_KEYSLOTS {
            return Err(Luks2Error::InvalidSegment);
        }
        segments[count] = Some(seg);
        count += 1;

        p.skip_ws();
        match p.next_byte() {
            Some(b',') => continue,
            Some(b'}') => break,
            _ => return Err(Luks2Error::MalformedJson),
        }
    }
    Ok(count)
}

fn parse_single_segment(p: &mut JsonCursor<'_>) -> Result<(u64, usize), Luks2Error> {
    p.expect_byte(b'{')?;
    p.skip_ws();
    let mut offset = None;
    let mut sector_size = None;
    let mut has_encryption = false;
    loop {
        p.skip_ws();
        let k = p.parse_string_slice()?;
        p.skip_ws();
        p.expect_byte(b':')?;
        p.skip_ws();
        match k {
            b"offset" => {
                let s = p.parse_string_slice()?;
                offset = Some(parse_decimal_u64(s)?);
            }
            b"sector_size" => {
                let v = p.parse_u64_number()?;
                sector_size = usize::try_from(v).ok();
            }
            b"encryption" => {
                let enc = p.parse_string_slice()?;
                if enc.is_empty() {
                    return Err(Luks2Error::InvalidSegment);
                }
                has_encryption = true;
            }
            _ => p.skip_value()?,
        }
        p.skip_ws();
        match p.next_byte() {
            Some(b',') => continue,
            Some(b'}') => break,
            _ => return Err(Luks2Error::MalformedJson),
        }
    }
    if !has_encryption {
        return Err(Luks2Error::InvalidSegment);
    }
    match (offset, sector_size) {
        (Some(o), Some(ss)) => Ok((o, ss)),
        _ => Err(Luks2Error::InvalidSegment),
    }
}

fn count_object_entries(p: &mut JsonCursor<'_>) -> Result<usize, Luks2Error> {
    p.expect_byte(b'{')?;
    p.skip_ws();
    if p.peek() == Some(b'}') {
        p.next_byte();
        return Ok(0);
    }
    let mut count = 0usize;
    loop {
        p.skip_ws();
        let _k = p.parse_string_slice()?;
        p.skip_ws();
        p.expect_byte(b':')?;
        p.skip_ws();
        p.skip_value()?;
        count += 1;
        p.skip_ws();
        match p.next_byte() {
            Some(b',') => continue,
            Some(b'}') => break,
            _ => return Err(Luks2Error::MalformedJson),
        }
    }
    Ok(count)
}

/// Iterative (non-recursive) strict RFC 8259 JSON syntax validator bounded by
/// [`MAX_JSON_DEPTH`].
pub(crate) fn validate_json_syntax(input: &[u8]) -> Result<(), Luks2Error> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Container {
        Object,
        Array,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Expect {
        Value,
        ObjectKeyOrEnd,
        ObjectKey,
        Colon,
        CommaOrEnd,
    }

    let mut stack = [Container::Object; MAX_JSON_DEPTH];
    let mut depth = 0usize;
    let mut expect = Expect::Value;
    let mut p = JsonCursor::new(input);

    loop {
        p.skip_ws();
        match expect {
            Expect::ObjectKeyOrEnd => match p.peek() {
                Some(b'}') => {
                    p.next_byte();
                    if depth == 0 {
                        return Err(Luks2Error::MalformedJson);
                    }
                    depth -= 1;
                    expect = Expect::CommaOrEnd;
                }
                Some(b'"') => {
                    p.parse_string_slice()?;
                    expect = Expect::Colon;
                }
                _ => return Err(Luks2Error::MalformedJson),
            },
            Expect::ObjectKey => {
                p.parse_string_slice()?;
                expect = Expect::Colon;
            }
            Expect::Colon => {
                p.expect_byte(b':')?;
                expect = Expect::Value;
            }
            Expect::CommaOrEnd => {
                if depth == 0 {
                    break;
                }
                let top = stack[depth - 1];
                match (top, p.next_byte()) {
                    (Container::Object, Some(b',')) => expect = Expect::ObjectKey,
                    (Container::Array, Some(b',')) => expect = Expect::Value,
                    (Container::Object, Some(b'}')) | (Container::Array, Some(b']')) => {
                        depth -= 1;
                        expect = Expect::CommaOrEnd;
                    }
                    _ => return Err(Luks2Error::MalformedJson),
                }
            }
            Expect::Value => match p.peek() {
                Some(b'{') => {
                    p.next_byte();
                    if depth >= MAX_JSON_DEPTH {
                        return Err(Luks2Error::JsonDepthExceeded);
                    }
                    stack[depth] = Container::Object;
                    depth += 1;
                    expect = Expect::ObjectKeyOrEnd;
                }
                Some(b'[') => {
                    p.next_byte();
                    if depth >= MAX_JSON_DEPTH {
                        return Err(Luks2Error::JsonDepthExceeded);
                    }
                    stack[depth] = Container::Array;
                    depth += 1;
                    p.skip_ws();
                    if p.peek() == Some(b']') {
                        p.next_byte();
                        depth -= 1;
                        expect = Expect::CommaOrEnd;
                    } else {
                        expect = Expect::Value;
                    }
                }
                Some(b'"') => {
                    p.parse_string_slice()?;
                    expect = Expect::CommaOrEnd;
                }
                Some(b't') => {
                    p.expect_literal(b"true")?;
                    expect = Expect::CommaOrEnd;
                }
                Some(b'f') => {
                    p.expect_literal(b"false")?;
                    expect = Expect::CommaOrEnd;
                }
                Some(b'n') => {
                    p.expect_literal(b"null")?;
                    expect = Expect::CommaOrEnd;
                }
                Some(b'-') | Some(b'0'..=b'9') => {
                    p.skip_number()?;
                    expect = Expect::CommaOrEnd;
                }
                _ => return Err(Luks2Error::MalformedJson),
            },
        }
    }

    p.skip_ws();
    if p.pos != p.bytes.len() || depth != 0 {
        return Err(Luks2Error::MalformedJson);
    }
    Ok(())
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), Luks2Error> {
        match self.next_byte() {
            Some(b) if b == expected => Ok(()),
            _ => Err(Luks2Error::MalformedJson),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), Luks2Error> {
        let end = self
            .pos
            .checked_add(lit.len())
            .ok_or(Luks2Error::MalformedJson)?;
        if end > self.bytes.len() || &self.bytes[self.pos..end] != lit {
            return Err(Luks2Error::MalformedJson);
        }
        self.pos = end;
        Ok(())
    }

    fn parse_string_slice(&mut self) -> Result<&'a [u8], Luks2Error> {
        self.expect_byte(b'"')?;
        let start = self.pos;
        while let Some(b) = self.next_byte() {
            match b {
                b'"' => return Ok(&self.bytes[start..self.pos - 1]),
                b'\\' => {
                    let esc = self.next_byte().ok_or(Luks2Error::MalformedJson)?;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            for _ in 0..4 {
                                let h = self.next_byte().ok_or(Luks2Error::MalformedJson)?;
                                if !h.is_ascii_hexdigit() {
                                    return Err(Luks2Error::MalformedJson);
                                }
                            }
                        }
                        _ => return Err(Luks2Error::MalformedJson),
                    }
                }
                0x00..=0x1F => return Err(Luks2Error::MalformedJson),
                _ => {}
            }
        }
        Err(Luks2Error::MalformedJson)
    }

    fn skip_number(&mut self) -> Result<(), Luks2Error> {
        if self.peek() == Some(b'-') {
            self.next_byte();
        }
        match self.next_byte() {
            Some(b'0') => {}
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.next_byte();
                }
            }
            _ => return Err(Luks2Error::MalformedJson),
        }
        if self.peek() == Some(b'.') {
            self.next_byte();
            let mut saw_digit = false;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.next_byte();
                saw_digit = true;
            }
            if !saw_digit {
                return Err(Luks2Error::MalformedJson);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.next_byte();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.next_byte();
            }
            let mut saw_digit = false;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.next_byte();
                saw_digit = true;
            }
            if !saw_digit {
                return Err(Luks2Error::MalformedJson);
            }
        }
        Ok(())
    }

    fn parse_u64_number(&mut self) -> Result<u64, Luks2Error> {
        let start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.next_byte();
                return Ok(0);
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.next_byte();
                }
            }
            _ => return Err(Luks2Error::MalformedJson),
        }
        parse_decimal_u64(&self.bytes[start..self.pos])
    }

    fn skip_value(&mut self) -> Result<(), Luks2Error> {
        let mut depth = 0usize;
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'{') | Some(b'[') => {
                    if depth >= MAX_JSON_DEPTH {
                        return Err(Luks2Error::JsonDepthExceeded);
                    }
                    depth += 1;
                    self.next_byte();
                    continue;
                }
                Some(b'"') => {
                    self.parse_string_slice()?;
                }
                Some(b't') => self.expect_literal(b"true")?,
                Some(b'f') => self.expect_literal(b"false")?,
                Some(b'n') => self.expect_literal(b"null")?,
                Some(b'-') | Some(b'0'..=b'9') => self.skip_number()?,
                Some(b'}') | Some(b']') => {
                    if depth == 0 {
                        return Err(Luks2Error::MalformedJson);
                    }
                    depth -= 1;
                    self.next_byte();
                }
                Some(b',') | Some(b':') if depth > 0 => {
                    self.next_byte();
                    continue;
                }
                _ => return Err(Luks2Error::MalformedJson),
            }
            if depth == 0 {
                return Ok(());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Keyslot hygiene table with explicit zeroization on drop/revoke
// ---------------------------------------------------------------------------

/// Entry in a fixed-size [`KeyslotTable`].
pub struct KeyslotEntry {
    /// On-disk keyslot binary area bounds.
    pub area: KeyslotArea,
    /// Key length in bytes (`32` for XTS-AES-128, `64` for XTS-AES-256).
    pub key_len: usize,
    /// Key material zeroized deterministically on revoke or drop.
    pub key: SecretKey<64>,
}

impl KeyslotEntry {
    /// Explicitly wipes the stored key material.
    pub fn zeroize(&mut self) {
        self.key.zeroize();
    }
}

impl Drop for KeyslotEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for KeyslotEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyslotEntry")
            .field("area", &self.area)
            .field("key_len", &self.key_len)
            .field("key", &self.key)
            .finish()
    }
}

/// Fixed-capacity LUKS2 keyslot manager enforcing non-overlapping binary areas
/// and deterministic zeroization on revoke or drop.
pub struct KeyslotTable {
    slots: [Option<KeyslotEntry>; MAX_KEYSLOTS],
}

impl KeyslotTable {
    /// Creates an empty keyslot table.
    #[must_use]
    pub const fn new() -> Self {
        const EMPTY: Option<KeyslotEntry> = None;
        Self {
            slots: [EMPTY; MAX_KEYSLOTS],
        }
    }

    /// Inserts or replaces a keyslot after validating ID, key length, area
    /// alignment, and non-overlap with all other active slots.
    pub fn install(
        &mut self,
        id: usize,
        area: KeyslotArea,
        key_bytes: &[u8],
    ) -> Result<(), Luks2Error> {
        if id >= MAX_KEYSLOTS {
            return Err(Luks2Error::InvalidKeyslotId);
        }
        if key_bytes.len() != 32 && key_bytes.len() != 64 {
            return Err(Luks2Error::InvalidKeyslotParams);
        }
        if area.size == 0
            || !area.offset.is_multiple_of(KEYSLOT_AREA_ALIGN)
            || !area.size.is_multiple_of(KEYSLOT_AREA_ALIGN)
            || area.offset.checked_add(area.size).is_none()
        {
            return Err(Luks2Error::InvalidKeyslotParams);
        }
        for (idx, existing) in self.slots.iter().enumerate() {
            if idx != id
                && let Some(entry) = existing
                && area.overlaps(&entry.area)
            {
                return Err(Luks2Error::KeyslotOverlap);
            }
        }
        let mut key = SecretKey::zeroed();
        key.expose_bytes_mut()[..key_bytes.len()].copy_from_slice(key_bytes);
        if let Some(mut old) = self.slots[id].take() {
            old.zeroize();
        }
        self.slots[id] = Some(KeyslotEntry {
            area,
            key_len: key_bytes.len(),
            key,
        });
        Ok(())
    }

    /// Returns a reference to an active keyslot entry.
    #[must_use]
    pub fn get(&self, id: usize) -> Option<&KeyslotEntry> {
        self.slots.get(id)?.as_ref()
    }

    /// Counts active keyslots.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Revokes a keyslot and explicitly zeroizes its key material.
    pub fn revoke(&mut self, id: usize) -> Result<(), Luks2Error> {
        if id >= MAX_KEYSLOTS {
            return Err(Luks2Error::InvalidKeyslotId);
        }
        let mut entry = self.slots[id].take().ok_or(Luks2Error::KeyslotInactive)?;
        entry.zeroize();
        Ok(())
    }

    /// Revokes and zeroizes every active keyslot.
    pub fn zeroize_all(&mut self) {
        for slot in &mut self.slots {
            if let Some(mut entry) = slot.take() {
                entry.zeroize();
            }
        }
    }
}

impl Default for KeyslotTable {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for KeyslotTable {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn read_be_u64(buf: &[u8], off: usize) -> Result<u64, Luks2Error> {
    let end = off.checked_add(8).ok_or(Luks2Error::BoundsOverflow)?;
    if end > buf.len() {
        return Err(Luks2Error::BufferTooShort);
    }
    Ok(u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ]))
}

pub(crate) fn parse_nul_ascii(field: &[u8]) -> Result<&[u8], Luks2Error> {
    let mut nul = None;
    let mut i = 0;
    while i < field.len() {
        if field[i] == 0 {
            nul = Some(i);
            break;
        }
        i += 1;
    }
    let nul = nul.ok_or(Luks2Error::InvalidAsciiField)?;
    if !is_all_zero(&field[nul..]) {
        return Err(Luks2Error::NonZeroPadding);
    }
    let mut j = 0;
    while j < nul {
        if !(0x20..=0x7E).contains(&field[j]) {
            return Err(Luks2Error::InvalidAsciiField);
        }
        j += 1;
    }
    Ok(&field[..nul])
}

pub(crate) fn parse_decimal_u64(bytes: &[u8]) -> Result<u64, Luks2Error> {
    if bytes.is_empty() {
        return Err(Luks2Error::MalformedJson);
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return Err(Luks2Error::MalformedJson);
    }
    let mut acc = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(Luks2Error::MalformedJson);
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or(Luks2Error::BoundsOverflow)?;
    }
    Ok(acc)
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn build_valid_luks2_image(
        role: Luks2HeaderRole,
        hdr_size: usize,
        seqid: u64,
        salt_byte: u8,
        csum_alg: Luks2ChecksumAlg,
        json: &[u8],
    ) -> Vec<u8> {
        let mut img = vec![0u8; hdr_size];
        let magic = match role {
            Luks2HeaderRole::Primary => LUKS2_MAGIC_PRIMARY,
            Luks2HeaderRole::Secondary => LUKS2_MAGIC_SECONDARY,
        };
        img[0..6].copy_from_slice(&magic);
        img[6..8].copy_from_slice(&2u16.to_be_bytes());
        img[8..16].copy_from_slice(&(hdr_size as u64).to_be_bytes());
        img[16..24].copy_from_slice(&seqid.to_be_bytes());
        img[0x18..0x18 + 6].copy_from_slice(b"cyrene");
        let alg = match csum_alg {
            Luks2ChecksumAlg::Sha256 => b"sha256".as_slice(),
            Luks2ChecksumAlg::Sha512 => b"sha512".as_slice(),
        };
        img[0x48..0x48 + alg.len()].copy_from_slice(alg);
        img[0x68..0xA8].fill(salt_byte);
        let uuid = b"11111111-2222-3333-4444-555555555555";
        img[0xA8..0xA8 + uuid.len()].copy_from_slice(uuid);
        let off = match role {
            Luks2HeaderRole::Primary => 0u64,
            Luks2HeaderRole::Secondary => hdr_size as u64,
        };
        img[0x100..0x108].copy_from_slice(&off.to_be_bytes());
        img[LUKS2_BIN_HDR_SIZE..LUKS2_BIN_HDR_SIZE + json.len()].copy_from_slice(json);

        let mut csum = [0u8; LUKS2_CSUM_LEN];
        compute_header_checksum(&img, csum_alg, &mut csum);
        img[LUKS2_CSUM_OFFSET..LUKS2_CSUM_OFFSET + LUKS2_CSUM_LEN].copy_from_slice(&csum);
        img
    }

    const SAMPLE_JSON: &[u8] = br#"{"keyslots":{"0":{"type":"luks2","key_size":64,"area":{"type":"raw","offset":"32768","size":"131072"}}},"tokens":{},"segments":{"0":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096}},"digests":{"0":{"type":"pbkdf2"}},"config":{"json_size":"12288","keyslots_size":"16744448"}}"#;

    #[test]
    fn validates_luks2_primary_secondary_and_json_metadata() {
        let p = build_valid_luks2_image(
            Luks2HeaderRole::Primary,
            16384,
            1,
            0x11,
            Luks2ChecksumAlg::Sha256,
            SAMPLE_JSON,
        );
        let s = build_valid_luks2_image(
            Luks2HeaderRole::Secondary,
            16384,
            2,
            0x22,
            Luks2ChecksumAlg::Sha256,
            SAMPLE_JSON,
        );

        let hdr = Luks2BinaryHeader::parse_and_verify(&p).unwrap();
        assert_eq!(hdr.role, Luks2HeaderRole::Primary);
        assert_eq!(hdr.seqid, 1);

        let (best, role) = validate_header_pair(&p, &s).unwrap();
        assert_eq!(role, Luks2HeaderRole::Secondary);
        assert_eq!(best.seqid, 2);

        let summary = validate_json_metadata(&p[LUKS2_BIN_HDR_SIZE..], hdr.hdr_size).unwrap();
        assert_eq!(summary.keyslot_count, 1);
        assert_eq!(summary.segment_count, 1);
        assert_eq!(summary.digest_count, 1);
        assert_eq!(summary.json_size, 12288);
        assert_eq!(summary.keyslots_area_end, 16777216);

        // SHA-512 checksum variant
        let p512 = build_valid_luks2_image(
            Luks2HeaderRole::Primary,
            16384,
            3,
            0x33,
            Luks2ChecksumAlg::Sha512,
            SAMPLE_JSON,
        );
        let h512 = Luks2BinaryHeader::parse_and_verify(&p512).unwrap();
        assert_eq!(h512.csum_alg, Luks2ChecksumAlg::Sha512);

        // Single-bit corruption is caught by header checksum.
        let mut corrupt = p.clone();
        corrupt[LUKS2_BIN_HDR_SIZE + 5] ^= 0x01;
        assert_eq!(
            Luks2BinaryHeader::parse_and_verify(&corrupt).unwrap_err(),
            Luks2Error::ChecksumMismatch
        );
        // Pair falls back to valid secondary header.
        let (fallback, fb_role) = validate_header_pair(&corrupt, &s).unwrap();
        assert_eq!(fb_role, Luks2HeaderRole::Secondary);
        assert_eq!(fallback.seqid, 2);
    }

    #[test]
    fn rejects_invalid_luks2_headers_and_overlapping_keyslots() {
        let p = build_valid_luks2_image(
            Luks2HeaderRole::Primary,
            16384,
            1,
            0x11,
            Luks2ChecksumAlg::Sha256,
            SAMPLE_JSON,
        );
        let mut bad_salt = build_valid_luks2_image(
            Luks2HeaderRole::Secondary,
            16384,
            2,
            0x11, // duplicate salt!
            Luks2ChecksumAlg::Sha256,
            SAMPLE_JSON,
        );
        assert_eq!(
            validate_header_pair(&p, &bad_salt).unwrap_err(),
            Luks2Error::HeaderPairMismatch
        );
        bad_salt[0x200] = 0xFF;
        assert_eq!(
            Luks2BinaryHeader::parse_and_verify(&bad_salt).unwrap_err(),
            Luks2Error::NonZeroPadding
        );

        let mut table = KeyslotTable::new();
        let a0 = KeyslotArea {
            offset: 32768,
            size: 4096,
        };
        let a_overlap = KeyslotArea {
            offset: 34816,
            size: 4096,
        };
        table.install(0, a0, &[0xAA; 64]).unwrap();
        assert_eq!(table.active_count(), 1);
        assert_eq!(
            table.install(1, a_overlap, &[0xBB; 64]).unwrap_err(),
            Luks2Error::KeyslotOverlap
        );
        table.revoke(0).unwrap();
        assert_eq!(table.active_count(), 0);
        assert_eq!(table.revoke(0).unwrap_err(), Luks2Error::KeyslotInactive);
    }

    #[test]
    fn rejects_overlapping_json_keyslots_and_deep_nesting() {
        let overlap_json = br#"{"keyslots":{"0":{"type":"luks2","key_size":64,"area":{"offset":"32768","size":"8192"}},"1":{"type":"luks2","key_size":64,"area":{"offset":"36864","size":"8192"}}},"tokens":{},"segments":{"0":{"offset":"16777216","encryption":"aes-xts-plain64","sector_size":4096}},"digests":{},"config":{"json_size":"12288","keyslots_size":"16744448"}}"#;
        let mut area = vec![0u8; 12288];
        area[..overlap_json.len()].copy_from_slice(overlap_json);
        assert_eq!(
            validate_json_metadata(&area, 16384).unwrap_err(),
            Luks2Error::KeyslotOverlap
        );

        let mut deep = vec![0u8; 12288];
        for i in 0..40 {
            deep[i] = b'[';
            deep[79 - i] = b']';
        }
        assert_eq!(
            validate_json_metadata(&deep, 16384).unwrap_err(),
            Luks2Error::JsonDepthExceeded
        );
    }
}
