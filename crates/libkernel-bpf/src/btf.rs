//! Zero-copy `#![no_std]` BTF parser and immutable Linux 7.0 O(log N) binary-search type index.

use alloc::vec::Vec;
use core::fmt;

/// Magic value identifying a little-endian BTF section (`0xEB9F`).
pub const BTF_MAGIC: u16 = 0xEB9F;
/// Supported BTF format version.
pub const BTF_VERSION: u8 = 1;
/// Minimum valid BTF header byte length.
pub const BTF_HEADER_MIN_LEN: usize = 24;
/// Byte size of a fixed `btf_type` record header.
pub const BTF_TYPE_SIZE: usize = 12;
/// Byte size of a Linux v7.4 `struct btf_loc` entry inside `BTF_KIND_LOCSEC`.
pub const BTF_LOC_ENTRY_SIZE: usize = 12;

/// Linux v7.4 `BTF_LOC_PARAM_SIGNED` flag (`0x01`).
pub const BTF_LOC_PARAM_SIGNED: u32 = 0x1;
/// Linux v7.4 `BTF_LOC_PARAM_CONST` flag (`0x02`).
pub const BTF_LOC_PARAM_CONST: u32 = 0x2;
/// Linux v7.4 `BTF_LOC_PARAM_ADDR` flag (`0x04`).
pub const BTF_LOC_PARAM_ADDR: u32 = 0x4;
/// Linux v7.4 `BTF_LOC_PARAM_REG` flag (`0x08`).
pub const BTF_LOC_PARAM_REG: u32 = 0x8;
/// Linux v7.4 `BTF_LOC_PARAM_DEREF` flag (`0x10`).
pub const BTF_LOC_PARAM_DEREF: u32 = 0x10;
/// Linux v7.4 `BTF_LOC_PARAM_OFFSET` flag (`0x20`).
pub const BTF_LOC_PARAM_OFFSET: u32 = 0x20;
/// Linux v7.4 `BTF_LOC_PARAM_FBREG` sentinel frame-base register number.
pub const BTF_LOC_PARAM_FBREG: u32 = 0xffff_ffff;

/// Decoded Linux v7.4 `struct btf_loc` location-site provenance entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtfLocEntry {
    /// Function BTF type ID.
    pub func: u32,
    /// Associated `BTF_KIND_LOC_PROTO` type ID.
    pub loc_proto: u32,
    /// Byte offset relative to the runtime base address of the section.
    pub offset: u32,
}

impl BtfLocEntry {
    /// Decode a 12-byte little-endian `struct btf_loc` entry.
    pub fn decode_le(raw: &[u8]) -> Option<Self> {
        if raw.len() < BTF_LOC_ENTRY_SIZE {
            return None;
        }
        Some(Self {
            func: u32::from_le_bytes(raw[0..4].try_into().ok()?),
            loc_proto: u32::from_le_bytes(raw[4..8].try_into().ok()?),
            offset: u32::from_le_bytes(raw[8..12].try_into().ok()?),
        })
    }
}

/// Parsed BTF section header (`struct btf_header`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtfHeader {
    /// Magic value (`0xEB9F`).
    pub magic: u16,
    /// Format version (`1`).
    pub version: u8,
    /// Header flags.
    pub flags: u8,
    /// Byte length of header.
    pub hdr_len: u32,
    /// Type section offset relative to end of header.
    pub type_off: u32,
    /// Type section byte length.
    pub type_len: u32,
    /// String section offset relative to end of header.
    pub str_off: u32,
    /// String section byte length.
    pub str_len: u32,
}

/// BTF type kind discriminant (bits 24..=28 of `btf_type.info`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtfKind {
    /// Integer scalar (`BTF_KIND_INT`).
    Int = 1,
    /// Pointer (`BTF_KIND_PTR`).
    Ptr = 2,
    /// Array (`BTF_KIND_ARRAY`).
    Array = 3,
    /// Structure (`BTF_KIND_STRUCT`).
    Struct = 4,
    /// Union (`BTF_KIND_UNION`).
    Union = 5,
    /// 32-bit enum (`BTF_KIND_ENUM`).
    Enum = 6,
    /// Forward declaration (`BTF_KIND_FWD`).
    Fwd = 7,
    /// Typedef alias (`BTF_KIND_TYPEDEF`).
    Typedef = 8,
    /// Volatile qualifier (`BTF_KIND_VOLATILE`).
    Volatile = 9,
    /// Const qualifier (`BTF_KIND_CONST`).
    Const = 10,
    /// Restrict qualifier (`BTF_KIND_RESTRICT`).
    Restrict = 11,
    /// Function declaration (`BTF_KIND_FUNC`).
    Func = 12,
    /// Function prototype (`BTF_KIND_FUNC_PROTO`).
    FuncProto = 13,
    /// Global/per-CPU variable (`BTF_KIND_VAR`).
    Var = 14,
    /// ELF data section (`BTF_KIND_DATASEC`).
    Datasec = 15,
    /// Floating-point scalar (`BTF_KIND_FLOAT`).
    Float = 16,
    /// Declaration tag (`BTF_KIND_DECL_TAG`).
    DeclTag = 17,
    /// Type tag such as `__arena` or `__nullable` (`BTF_KIND_TYPE_TAG`).
    TypeTag = 18,
    /// 64-bit enum (`BTF_KIND_ENUM64`).
    Enum64 = 19,
    /// Linux v7.4 location parameter information (`BTF_KIND_LOC_PARAM`).
    LocParam = 20,
    /// Linux v7.4 location prototype for a site (`BTF_KIND_LOC_PROTO`).
    LocProto = 21,
    /// Linux v7.4 location section (`BTF_KIND_LOCSEC`).
    LocSec = 22,
}

impl BtfKind {
    /// Decode a raw 5-bit kind discriminant.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::Int),
            2 => Some(Self::Ptr),
            3 => Some(Self::Array),
            4 => Some(Self::Struct),
            5 => Some(Self::Union),
            6 => Some(Self::Enum),
            7 => Some(Self::Fwd),
            8 => Some(Self::Typedef),
            9 => Some(Self::Volatile),
            10 => Some(Self::Const),
            11 => Some(Self::Restrict),
            12 => Some(Self::Func),
            13 => Some(Self::FuncProto),
            14 => Some(Self::Var),
            15 => Some(Self::Datasec),
            16 => Some(Self::Float),
            17 => Some(Self::DeclTag),
            18 => Some(Self::TypeTag),
            19 => Some(Self::Enum64),
            20 => Some(Self::LocParam),
            21 => Some(Self::LocProto),
            22 => Some(Self::LocSec),
            _ => None,
        }
    }

    /// Compute the byte size of the trailing payload for a record of this kind and `vlen`.
    pub const fn payload_len(self, vlen: u16) -> Option<usize> {
        let v = vlen as usize;
        match self {
            Self::Int | Self::Var | Self::DeclTag => Some(4),
            Self::Array => Some(12),
            Self::Struct | Self::Union | Self::Datasec | Self::Enum64 | Self::LocSec => {
                v.checked_mul(12)
            }
            Self::Enum | Self::FuncProto => v.checked_mul(8),
            Self::LocProto => v.checked_mul(4),
            Self::LocParam => match v.checked_mul(4) {
                Some(n) => n.checked_add(4),
                None => None,
            },
            Self::Ptr
            | Self::Fwd
            | Self::Typedef
            | Self::Volatile
            | Self::Const
            | Self::Restrict
            | Self::Func
            | Self::Float
            | Self::TypeTag => Some(0),
        }
    }
}

/// Errors encountered while parsing a BTF section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtfError {
    /// Input buffer is shorter than the fixed BTF header.
    TruncatedHeader,
    /// Header magic is not `0xEB9F`.
    BadMagic(u16),
    /// Header version is unsupported.
    UnsupportedVersion(u8),
    /// Header length is invalid or exceeds input buffer.
    InvalidHeaderLen(u32),
    /// Type or string section range overflows or exceeds input buffer.
    SectionOutOfBounds,
    /// Type section is not 4-byte aligned.
    UnalignedTypeSection,
    /// Type record header or trailing payload is truncated.
    TruncatedType {
        /// Byte offset inside the type section.
        offset: usize,
    },
    /// Unknown or reserved BTF kind value.
    UnknownKind {
        /// Byte offset inside the type section.
        offset: usize,
        /// Raw kind number.
        kind: u32,
    },
    /// String offset is out of bounds, missing NUL terminator, or invalid UTF-8.
    InvalidStringOffset(u32),
}

impl fmt::Display for BtfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => write!(f, "BTF header truncated"),
            Self::BadMagic(m) => write!(f, "bad BTF magic {m:#06x}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported BTF version {v}"),
            Self::InvalidHeaderLen(l) => write!(f, "invalid BTF header length {l}"),
            Self::SectionOutOfBounds => write!(f, "BTF section out of bounds"),
            Self::UnalignedTypeSection => write!(f, "BTF type section not 4-byte aligned"),
            Self::TruncatedType { offset } => write!(f, "truncated BTF type at {offset}"),
            Self::UnknownKind { offset, kind } => write!(f, "unknown BTF kind {kind} at {offset}"),
            Self::InvalidStringOffset(off) => write!(f, "invalid BTF string offset {off}"),
        }
    }
}

/// Zero-copy view over a single parsed BTF type record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtfTypeRef<'a> {
    /// 1-based BTF type ID.
    pub id: u32,
    /// Offset of the type name inside the string section.
    pub name_off: u32,
    /// Resolved UTF-8 type name (empty string if `name_off == 0`).
    pub name: &'a str,
    /// BTF kind.
    pub kind: BtfKind,
    /// Number of trailing elements (or kind-specific flag payload).
    pub vlen: u16,
    /// `kflag` bit from `btf_type.info`.
    pub kflag: bool,
    /// `size` or referenced `type` ID field from `btf_type`.
    pub size_or_type: u32,
    /// Zero-copy slice covering the trailing kind-specific payload.
    pub payload: &'a [u8],
}

/// Zero-copy `#![no_std]` parser over a raw BTF byte slice.
#[derive(Clone, Copy, Debug)]
pub struct Btf<'a> {
    header: BtfHeader,
    types: &'a [u8],
    strings: &'a [u8],
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

impl<'a> Btf<'a> {
    /// Parse and bounds-check a BTF section without copying type or string bytes.
    pub fn parse(data: &'a [u8]) -> Result<Self, BtfError> {
        if data.len() < BTF_HEADER_MIN_LEN {
            return Err(BtfError::TruncatedHeader);
        }
        let magic = read_u16_le(data, 0).ok_or(BtfError::TruncatedHeader)?;
        if magic != BTF_MAGIC {
            return Err(BtfError::BadMagic(magic));
        }
        let version = data[2];
        if version != BTF_VERSION {
            return Err(BtfError::UnsupportedVersion(version));
        }
        let flags = data[3];
        let hdr_len = read_u32_le(data, 4).ok_or(BtfError::TruncatedHeader)?;
        let hdr_len_usize = hdr_len as usize;
        if hdr_len_usize < BTF_HEADER_MIN_LEN || hdr_len_usize > data.len() {
            return Err(BtfError::InvalidHeaderLen(hdr_len));
        }

        let type_off = read_u32_le(data, 8).ok_or(BtfError::TruncatedHeader)?;
        let type_len = read_u32_le(data, 12).ok_or(BtfError::TruncatedHeader)?;
        let str_off = read_u32_le(data, 16).ok_or(BtfError::TruncatedHeader)?;
        let str_len = read_u32_le(data, 20).ok_or(BtfError::TruncatedHeader)?;

        if !(type_off as usize).is_multiple_of(4) || !(type_len as usize).is_multiple_of(4) {
            return Err(BtfError::UnalignedTypeSection);
        }

        let type_start = hdr_len_usize
            .checked_add(type_off as usize)
            .ok_or(BtfError::SectionOutOfBounds)?;
        let type_end = type_start
            .checked_add(type_len as usize)
            .ok_or(BtfError::SectionOutOfBounds)?;
        let str_start = hdr_len_usize
            .checked_add(str_off as usize)
            .ok_or(BtfError::SectionOutOfBounds)?;
        let str_end = str_start
            .checked_add(str_len as usize)
            .ok_or(BtfError::SectionOutOfBounds)?;

        let types = data
            .get(type_start..type_end)
            .ok_or(BtfError::SectionOutOfBounds)?;
        let strings = data
            .get(str_start..str_end)
            .ok_or(BtfError::SectionOutOfBounds)?;

        Ok(Self {
            header: BtfHeader {
                magic,
                version,
                flags,
                hdr_len,
                type_off,
                type_len,
                str_off,
                str_len,
            },
            types,
            strings,
        })
    }

    /// Return the parsed BTF header.
    #[inline]
    pub const fn header(&self) -> &BtfHeader {
        &self.header
    }

    /// Return the raw zero-copy type section slice.
    #[inline]
    pub const fn type_section(&self) -> &'a [u8] {
        self.types
    }

    /// Return the raw zero-copy string section slice.
    #[inline]
    pub const fn str_section(&self) -> &'a [u8] {
        self.strings
    }

    /// Resolve a NUL-terminated UTF-8 string by byte offset in the string section.
    pub fn get_str(&self, off: u32) -> Result<&'a str, BtfError> {
        let start = off as usize;
        let tail = self
            .strings
            .get(start..)
            .ok_or(BtfError::InvalidStringOffset(off))?;
        let end = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or(BtfError::InvalidStringOffset(off))?;
        core::str::from_utf8(&tail[..end]).map_err(|_| BtfError::InvalidStringOffset(off))
    }

    /// Parse a single type record starting at `byte_off` inside the type section.
    fn parse_type_at(&self, id: u32, byte_off: usize) -> Result<(BtfTypeRef<'a>, usize), BtfError> {
        let end_hdr = byte_off
            .checked_add(BTF_TYPE_SIZE)
            .ok_or(BtfError::TruncatedType { offset: byte_off })?;
        if end_hdr > self.types.len() {
            return Err(BtfError::TruncatedType { offset: byte_off });
        }
        let name_off = read_u32_le(self.types, byte_off)
            .ok_or(BtfError::TruncatedType { offset: byte_off })?;
        let info = read_u32_le(self.types, byte_off + 4)
            .ok_or(BtfError::TruncatedType { offset: byte_off })?;
        let size_or_type = read_u32_le(self.types, byte_off + 8)
            .ok_or(BtfError::TruncatedType { offset: byte_off })?;

        let vlen = (info & 0xFFFF) as u16;
        let kind_raw = (info >> 24) & 0x1F;
        let kflag = (info >> 31) != 0;
        let kind = BtfKind::from_raw(kind_raw).ok_or(BtfError::UnknownKind {
            offset: byte_off,
            kind: kind_raw,
        })?;
        let payload_len = kind
            .payload_len(vlen)
            .ok_or(BtfError::TruncatedType { offset: byte_off })?;
        let payload_end = end_hdr
            .checked_add(payload_len)
            .ok_or(BtfError::TruncatedType { offset: byte_off })?;
        let payload = self
            .types
            .get(end_hdr..payload_end)
            .ok_or(BtfError::TruncatedType { offset: byte_off })?;
        let name = if name_off == 0 {
            ""
        } else {
            self.get_str(name_off)?
        };
        Ok((
            BtfTypeRef {
                id,
                name_off,
                name,
                kind,
                vlen,
                kflag,
                size_or_type,
                payload,
            },
            payload_end,
        ))
    }

    /// Return a streaming iterator over all type records in ID order.
    pub fn iter_types(&self) -> BtfIter<'a> {
        BtfIter {
            btf: *self,
            next_id: 1,
            offset: 0,
            failed: false,
        }
    }

    /// Build an immutable O(log N) binary-search index over this BTF section.
    pub fn build_index(&self) -> Result<BtfIndex<'a>, BtfError> {
        BtfIndex::from_btf(*self)
    }
}

/// Zero-copy streaming iterator over BTF type records.
pub struct BtfIter<'a> {
    btf: Btf<'a>,
    next_id: u32,
    offset: usize,
    failed: bool,
}

impl<'a> Iterator for BtfIter<'a> {
    type Item = Result<BtfTypeRef<'a>, BtfError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.offset >= self.btf.types.len() {
            return None;
        }
        match self.btf.parse_type_at(self.next_id, self.offset) {
            Ok((ty, next_off)) => {
                self.next_id = self.next_id.saturating_add(1);
                self.offset = next_off;
                Some(Ok(ty))
            }
            Err(err) => {
                self.failed = true;
                Some(Err(err))
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct IdIndexEntry {
    id: u32,
    byte_off: usize,
}

#[derive(Clone, Copy, Debug)]
struct NameIndexEntry<'a> {
    name: &'a str,
    id: u32,
    byte_off: usize,
}

/// Immutable Linux 7.0-style O(log N) binary-search index over a zero-copy [`Btf`] section.
#[derive(Clone, Debug)]
pub struct BtfIndex<'a> {
    btf: Btf<'a>,
    by_id: Vec<IdIndexEntry>,
    by_name: Vec<NameIndexEntry<'a>>,
}

impl<'a> BtfIndex<'a> {
    /// Parse a raw BTF byte slice and construct an immutable O(log N) index.
    pub fn parse(data: &'a [u8]) -> Result<Self, BtfError> {
        let btf = Btf::parse(data)?;
        Self::from_btf(btf)
    }

    /// Construct an immutable O(log N) index from an already validated [`Btf`] view.
    pub fn from_btf(btf: Btf<'a>) -> Result<Self, BtfError> {
        let mut by_id = Vec::new();
        let mut by_name = Vec::new();
        let mut id = 1u32;
        let mut offset = 0usize;
        while offset < btf.types.len() {
            let (ty, next_off) = btf.parse_type_at(id, offset)?;
            by_id.push(IdIndexEntry {
                id: ty.id,
                byte_off: offset,
            });
            if !ty.name.is_empty() {
                by_name.push(NameIndexEntry {
                    name: ty.name,
                    id: ty.id,
                    byte_off: offset,
                });
            }
            offset = next_off;
            id = id.saturating_add(1);
        }
        // `by_id` is strictly increasing by construction; sort `by_name` for binary search.
        by_name.sort_unstable_by(|a, b| a.name.cmp(b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(Self {
            btf,
            by_id,
            by_name,
        })
    }

    /// Number of indexed BTF types (excluding implicit void type ID 0).
    #[inline]
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// True if the BTF section contains zero type records.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Number of named BTF types in the sorted name index.
    #[inline]
    pub fn named_len(&self) -> usize {
        self.by_name.len()
    }

    /// Access the underlying zero-copy [`Btf`] view.
    #[inline]
    pub const fn btf(&self) -> &Btf<'a> {
        &self.btf
    }

    /// O(log N) binary-search lookup by BTF type ID.
    pub fn lookup_by_id(&self, id: u32) -> Option<BtfTypeRef<'a>> {
        let idx = self.by_id.binary_search_by_key(&id, |e| e.id).ok()?;
        let entry = self.by_id[idx];
        self.btf
            .parse_type_at(entry.id, entry.byte_off)
            .ok()
            .map(|(ty, _)| ty)
    }

    /// O(log N) binary-search lookup returning the lowest-ID type with the given name.
    pub fn lookup_by_name(&self, name: &str) -> Option<BtfTypeRef<'a>> {
        let pos = self.by_name.partition_point(|e| e.name < name);
        let entry = self.by_name.get(pos)?;
        if entry.name != name {
            return None;
        }
        self.btf
            .parse_type_at(entry.id, entry.byte_off)
            .ok()
            .map(|(ty, _)| ty)
    }

    /// O(log N + k) lookup returning all types sharing `name` in ascending type-ID order.
    pub fn lookup_all_by_name(&self, name: &str) -> Vec<BtfTypeRef<'a>> {
        let mut out = Vec::new();
        let mut pos = self.by_name.partition_point(|e| e.name < name);
        while let Some(entry) = self.by_name.get(pos) {
            if entry.name != name {
                break;
            }
            if let Ok((ty, _)) = self.btf.parse_type_at(entry.id, entry.byte_off) {
                out.push(ty);
            }
            pos += 1;
        }
        out
    }

    /// Walk `TypeTag`/qualifier/typedef chains to detect a given `BTF_KIND_TYPE_TAG` annotation
    /// (e.g., `"arena"` or `"nullable"`).
    pub fn has_type_tag(&self, mut id: u32, tag: &str) -> bool {
        let mut steps = 0usize;
        while id != 0 && steps < 32 {
            let Some(ty) = self.lookup_by_id(id) else {
                return false;
            };
            if ty.kind == BtfKind::TypeTag && ty.name == tag {
                return true;
            }
            match ty.kind {
                BtfKind::TypeTag
                | BtfKind::Ptr
                | BtfKind::Typedef
                | BtfKind::Const
                | BtfKind::Volatile
                | BtfKind::Restrict => {
                    id = ty.size_or_type;
                }
                _ => return false,
            }
            steps += 1;
        }
        false
    }

    /// True if `id` carries an `"arena"` type tag.
    pub fn is_arena_type(&self, id: u32) -> bool {
        self.has_type_tag(id, "arena")
    }

    /// True if `id` carries a `"nullable"` type tag.
    pub fn is_nullable_type(&self, id: u32) -> bool {
        self.has_type_tag(id, "nullable")
    }
}
