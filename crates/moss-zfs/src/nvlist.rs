//! Pure `no_std` + `alloc` OpenZFS XDR `nvlist` decoder, encoder, and vdev label
//! configuration extractor.
//!
//! Wire format matches OpenZFS `module/nvpair/nvpair.c` (`NV_ENCODE_XDR = 1`).
//! All reads are strictly bounds-checked, overflow-checked, and recursion-bounded
//! (`MAX_RECURSION_DEPTH = 16`, matching OpenZFS `nvpair_max_recursion`) so
//! arbitrary untrusted bytes can never panic or trigger unbounded allocation.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::ZfsError;

/// `NV_ENCODE_XDR` wire encoding tag (`include/sys/nvpair.h`).
pub const NV_ENCODE_XDR: u8 = 1;
/// `NV_VERSION` (`include/sys/nvpair.h`).
pub const NV_VERSION: i32 = 0;
/// `NV_UNIQUE_NAME` flag (`include/sys/nvpair.h`).
pub const NV_UNIQUE_NAME: u32 = 0x1;
/// Maximum nested `nvlist` recursion depth (matches OpenZFS `nvpair_max_recursion`).
pub const MAX_RECURSION_DEPTH: usize = 16;

/// OpenZFS `data_type_t` discriminant values (`include/sys/nvpair.h`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvDataType {
    Boolean = 1,
    Byte = 2,
    Int16 = 3,
    Uint16 = 4,
    Int32 = 5,
    Uint32 = 6,
    Int64 = 7,
    Uint64 = 8,
    String = 9,
    ByteArray = 10,
    Int16Array = 11,
    Uint16Array = 12,
    Int32Array = 13,
    Uint32Array = 14,
    Int64Array = 15,
    Uint64Array = 16,
    StringArray = 17,
    HrTime = 18,
    NvList = 19,
    NvListArray = 20,
    BooleanValue = 21,
    Int8 = 22,
    Uint8 = 23,
    BooleanArray = 24,
    Int8Array = 25,
    Uint8Array = 26,
    Double = 27,
}

impl NvDataType {
    /// Convert a raw XDR `i32` type tag into an [`NvDataType`].
    #[must_use]
    pub const fn from_i32(tag: i32) -> Option<Self> {
        match tag {
            1 => Some(Self::Boolean),
            2 => Some(Self::Byte),
            3 => Some(Self::Int16),
            4 => Some(Self::Uint16),
            5 => Some(Self::Int32),
            6 => Some(Self::Uint32),
            7 => Some(Self::Int64),
            8 => Some(Self::Uint64),
            9 => Some(Self::String),
            10 => Some(Self::ByteArray),
            11 => Some(Self::Int16Array),
            12 => Some(Self::Uint16Array),
            13 => Some(Self::Int32Array),
            14 => Some(Self::Uint32Array),
            15 => Some(Self::Int64Array),
            16 => Some(Self::Uint64Array),
            17 => Some(Self::StringArray),
            18 => Some(Self::HrTime),
            19 => Some(Self::NvList),
            20 => Some(Self::NvListArray),
            21 => Some(Self::BooleanValue),
            22 => Some(Self::Int8),
            23 => Some(Self::Uint8),
            24 => Some(Self::BooleanArray),
            25 => Some(Self::Int8Array),
            26 => Some(Self::Uint8Array),
            27 => Some(Self::Double),
            _ => None,
        }
    }
}

/// Decoded value of a single OpenZFS `nvpair_t`.
#[derive(Debug, Clone, PartialEq)]
pub enum NvValue {
    /// Presence-only boolean flag (`DATA_TYPE_BOOLEAN`).
    Boolean,
    /// Explicit boolean value (`DATA_TYPE_BOOLEAN_VALUE`).
    BooleanValue(bool),
    Byte(u8),
    Int8(i8),
    Uint8(u8),
    Int16(i16),
    Uint16(u16),
    Int32(i32),
    Uint32(u32),
    Int64(i64),
    Uint64(u64),
    HrTime(i64),
    Double(f64),
    String(String),
    ByteArray(Vec<u8>),
    BooleanArray(Vec<bool>),
    Int8Array(Vec<i8>),
    Uint8Array(Vec<u8>),
    Int16Array(Vec<i16>),
    Uint16Array(Vec<u16>),
    Int32Array(Vec<i32>),
    Uint32Array(Vec<u32>),
    Int64Array(Vec<i64>),
    Uint64Array(Vec<u64>),
    StringArray(Vec<String>),
    NvList(NvList),
    NvListArray(Vec<NvList>),
}

/// A single decoded key-value pair in an [`NvList`].
#[derive(Debug, Clone, PartialEq)]
pub struct NvPair {
    pub name: String,
    pub value: NvValue,
}

/// A decoded OpenZFS `nvlist_t`.
#[derive(Debug, Clone, PartialEq)]
pub struct NvList {
    pub version: i32,
    pub flags: u32,
    pub pairs: Vec<NvPair>,
}

impl Default for NvList {
    fn default() -> Self {
        Self::new()
    }
}

impl NvList {
    /// Create an empty `NvList` with `NV_VERSION` and `NV_UNIQUE_NAME`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            version: NV_VERSION,
            flags: NV_UNIQUE_NAME,
            pairs: Vec::new(),
        }
    }

    /// Insert a key-value pair (replacing an existing pair with the same name if `NV_UNIQUE_NAME` is set).
    pub fn insert(&mut self, name: impl Into<String>, value: NvValue) {
        let name = name.into();
        if (self.flags & NV_UNIQUE_NAME) != 0
            && let Some(existing) = self.pairs.iter_mut().find(|p| p.name == name)
        {
            existing.value = value;
            return;
        }
        self.pairs.push(NvPair { name, value });
    }

    /// Look up the first pair with the given `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&NvValue> {
        self.pairs.iter().find(|p| p.name == name).map(|p| &p.value)
    }

    /// Look up a `u64` value (`DATA_TYPE_UINT64`).
    #[must_use]
    pub fn get_u64(&self, name: &str) -> Option<u64> {
        match self.get(name)? {
            NvValue::Uint64(v) => Some(*v),
            _ => None,
        }
    }

    /// Look up an `i64` value (`DATA_TYPE_INT64`).
    #[must_use]
    pub fn get_i64(&self, name: &str) -> Option<i64> {
        match self.get(name)? {
            NvValue::Int64(v) => Some(*v),
            _ => None,
        }
    }

    /// Look up a `u32` value (`DATA_TYPE_UINT32`).
    #[must_use]
    pub fn get_u32(&self, name: &str) -> Option<u32> {
        match self.get(name)? {
            NvValue::Uint32(v) => Some(*v),
            _ => None,
        }
    }

    /// Look up a string value (`DATA_TYPE_STRING`).
    #[must_use]
    pub fn get_str(&self, name: &str) -> Option<&str> {
        match self.get(name)? {
            NvValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Look up a boolean flag or boolean value (`DATA_TYPE_BOOLEAN` or `DATA_TYPE_BOOLEAN_VALUE`).
    #[must_use]
    pub fn get_bool(&self, name: &str) -> Option<bool> {
        match self.get(name)? {
            NvValue::Boolean => Some(true),
            NvValue::BooleanValue(v) => Some(*v),
            _ => None,
        }
    }

    /// Look up a nested `NvList` (`DATA_TYPE_NVLIST`).
    #[must_use]
    pub fn get_nvlist(&self, name: &str) -> Option<&NvList> {
        match self.get(name)? {
            NvValue::NvList(nvl) => Some(nvl),
            _ => None,
        }
    }

    /// Look up an array of nested `NvList`s (`DATA_TYPE_NVLIST_ARRAY`).
    #[must_use]
    pub fn get_nvlist_array(&self, name: &str) -> Option<&[NvList]> {
        match self.get(name)? {
            NvValue::NvListArray(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    /// Number of key-value pairs in this list.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.pairs.len()
    }

    /// Returns `true` if this list contains no pairs.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }
}

/// Bounds-checked XDR big-endian cursor.
struct XdrReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> XdrReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], ZfsError> {
        let end = self.pos.checked_add(n).ok_or(ZfsError::UnexpectedEof)?;
        if end > self.data.len() {
            return Err(ZfsError::UnexpectedEof);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u32(&mut self) -> Result<u32, ZfsError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32(&mut self) -> Result<i32, ZfsError> {
        let b = self.read_bytes(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, ZfsError> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_i64(&mut self) -> Result<i64, ZfsError> {
        let b = self.read_bytes(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_str_bytes(&mut self) -> Result<&'a [u8], ZfsError> {
        let len = self.read_u32()? as usize;
        let padded = align4(len).ok_or(ZfsError::MalformedNvPair)?;
        if padded > self.remaining() {
            return Err(ZfsError::UnexpectedEof);
        }
        let raw = self.read_bytes(padded)?;
        Ok(&raw[..len])
    }

    fn read_string(&mut self) -> Result<String, ZfsError> {
        let raw = self.read_str_bytes()?;
        let s = core::str::from_utf8(raw).map_err(|_| ZfsError::InvalidUtf8)?;
        let mut out = String::new();
        out.push_str(s);
        Ok(out)
    }

    /// Read an XDR array count word and validate it matches `expected_nelem` and
    /// that at least `expected_nelem * elem_wire_size` bytes remain in the stream.
    fn read_xdr_array_count(
        &mut self,
        expected_nelem: usize,
        elem_wire_size: usize,
    ) -> Result<(), ZfsError> {
        let count = self.read_u32()? as usize;
        if count != expected_nelem {
            return Err(ZfsError::MalformedNvPair);
        }
        let needed = expected_nelem
            .checked_mul(elem_wire_size)
            .ok_or(ZfsError::MalformedNvPair)?;
        if needed > self.remaining() {
            return Err(ZfsError::UnexpectedEof);
        }
        Ok(())
    }
}

#[inline]
const fn align4(len: usize) -> Option<usize> {
    match len.checked_add(3) {
        Some(v) => Some(v & !3),
        None => None,
    }
}

/// Zero-allocation parsed XDR `nvpair` header (used by `decode_nvlist_body` and Kani proofs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NvPairHeader<'a> {
    pub name_bytes: &'a [u8],
    pub data_type: NvDataType,
    pub nelem: usize,
    pub next_pos: usize,
}

/// Validate the 4-byte `nvs_header_t` + 8-byte `nvlist` `(version, flags)` prefix without heap allocation.
pub(crate) fn parse_nvlist_stream_header(input: &[u8]) -> Result<(i32, u32, usize), ZfsError> {
    if input.len() < 4 {
        return Err(ZfsError::UnexpectedEof);
    }
    let encoding = input[0];
    let endian = input[1];
    if encoding != NV_ENCODE_XDR || endian > 1 {
        return Err(ZfsError::InvalidNvListHeader { encoding, endian });
    }
    let mut reader = XdrReader::new(&input[4..]);
    let version = reader.read_i32()?;
    if version != NV_VERSION {
        return Err(ZfsError::UnsupportedNvListVersion(version));
    }
    let flags = reader.read_u32()?;
    Ok((version, flags, 4 + reader.pos))
}

/// Parse one XDR `nvpair` framing header (`encoded_size`, `decoded_size`, `name_bytes`,
/// `data_type`, `nelem`) without heap allocation, recursion, or SWAR loops.
/// Returns `Ok(None)` on the `(0, 0)` list terminator.
pub(crate) fn parse_nvpair_header(buf: &[u8]) -> Result<Option<NvPairHeader<'_>>, ZfsError> {
    let mut reader = XdrReader::new(buf);
    let encoded_size = reader.read_i32()?;
    let decoded_size = reader.read_i32()?;

    if encoded_size == 0 && decoded_size == 0 {
        return Ok(None);
    }
    if encoded_size <= 0 || decoded_size <= 0 {
        return Err(ZfsError::MalformedNvPair);
    }

    let name_bytes = reader.read_str_bytes()?;
    let raw_type = reader.read_i32()?;
    let raw_nelem = reader.read_i32()?;

    let data_type =
        NvDataType::from_i32(raw_type).ok_or(ZfsError::UnsupportedNvDataType(raw_type))?;
    if raw_nelem < 0 {
        return Err(ZfsError::MalformedNvPair);
    }
    let nelem = raw_nelem as usize;
    Ok(Some(NvPairHeader {
        name_bytes,
        data_type,
        nelem,
        next_pos: reader.pos,
    }))
}

/// Decode a packed OpenZFS XDR `nvlist` (starting with the 4-byte `nvs_header_t`).
///
/// Returns the decoded [`NvList`] and the number of bytes consumed from `input`.
/// Never panics on arbitrary input bytes.
pub fn decode_xdr_nvlist(input: &[u8]) -> Result<(NvList, usize), ZfsError> {
    let _ = parse_nvlist_stream_header(input)?;
    let mut reader = XdrReader::new(&input[4..]);
    let nvl = decode_nvlist_body(&mut reader, 0)?;
    Ok((nvl, 4 + reader.pos))
}

fn decode_nvlist_body(reader: &mut XdrReader<'_>, depth: usize) -> Result<NvList, ZfsError> {
    if depth > MAX_RECURSION_DEPTH {
        return Err(ZfsError::RecursionLimitExceeded {
            max_depth: MAX_RECURSION_DEPTH,
        });
    }

    let version = reader.read_i32()?;
    if version != NV_VERSION {
        return Err(ZfsError::UnsupportedNvListVersion(version));
    }
    let flags = reader.read_u32()?;

    let mut pairs = Vec::new();

    loop {
        let Some(hdr) = parse_nvpair_header(&reader.data[reader.pos..])? else {
            // Advance past the 8-byte `(0, 0)` terminator.
            reader.pos += 8;
            break;
        };
        let name_str = core::str::from_utf8(hdr.name_bytes).map_err(|_| ZfsError::InvalidUtf8)?;
        let mut name = String::new();
        name.push_str(name_str);
        reader.pos += hdr.next_pos;

        let value = decode_nvpair_value(reader, hdr.data_type, hdr.nelem, depth)?;
        pairs.push(NvPair { name, value });
    }

    Ok(NvList {
        version,
        flags,
        pairs,
    })
}

fn decode_nvpair_value(
    reader: &mut XdrReader<'_>,
    data_type: NvDataType,
    nelem: usize,
    depth: usize,
) -> Result<NvValue, ZfsError> {
    match data_type {
        NvDataType::Boolean => {
            if nelem != 0 {
                return Err(ZfsError::MalformedNvPair);
            }
            Ok(NvValue::Boolean)
        }
        NvDataType::BooleanValue => {
            require_scalar_nelem(nelem)?;
            let v = reader.read_i32()?;
            Ok(NvValue::BooleanValue(v != 0))
        }
        NvDataType::Byte => {
            require_scalar_nelem(nelem)?;
            let v = reader.read_u32()?;
            Ok(NvValue::Byte((v & 0xff) as u8))
        }
        NvDataType::Int8 => {
            require_scalar_nelem(nelem)?;
            let v = reader.read_i32()?;
            Ok(NvValue::Int8(v as i8))
        }
        NvDataType::Uint8 => {
            require_scalar_nelem(nelem)?;
            let v = reader.read_u32()?;
            Ok(NvValue::Uint8((v & 0xff) as u8))
        }
        NvDataType::Int16 => {
            require_scalar_nelem(nelem)?;
            let v = reader.read_i32()?;
            Ok(NvValue::Int16(v as i16))
        }
        NvDataType::Uint16 => {
            require_scalar_nelem(nelem)?;
            let v = reader.read_u32()?;
            Ok(NvValue::Uint16((v & 0xffff) as u16))
        }
        NvDataType::Int32 => {
            require_scalar_nelem(nelem)?;
            Ok(NvValue::Int32(reader.read_i32()?))
        }
        NvDataType::Uint32 => {
            require_scalar_nelem(nelem)?;
            Ok(NvValue::Uint32(reader.read_u32()?))
        }
        NvDataType::Int64 => {
            require_scalar_nelem(nelem)?;
            Ok(NvValue::Int64(reader.read_i64()?))
        }
        NvDataType::Uint64 => {
            require_scalar_nelem(nelem)?;
            Ok(NvValue::Uint64(reader.read_u64()?))
        }
        NvDataType::HrTime => {
            require_scalar_nelem(nelem)?;
            Ok(NvValue::HrTime(reader.read_i64()?))
        }
        NvDataType::Double => {
            require_scalar_nelem(nelem)?;
            Ok(NvValue::Double(f64::from_bits(reader.read_u64()?)))
        }
        NvDataType::String => {
            require_scalar_nelem(nelem)?;
            Ok(NvValue::String(reader.read_string()?))
        }
        NvDataType::ByteArray => {
            if nelem == 0 {
                return Ok(NvValue::ByteArray(Vec::new()));
            }
            let padded = align4(nelem).ok_or(ZfsError::MalformedNvPair)?;
            if padded > reader.remaining() {
                return Err(ZfsError::UnexpectedEof);
            }
            let raw = reader.read_bytes(padded)?;
            Ok(NvValue::ByteArray(raw[..nelem].to_vec()))
        }
        NvDataType::BooleanArray => {
            if nelem == 0 {
                return Ok(NvValue::BooleanArray(Vec::new()));
            }
            reader.read_xdr_array_count(nelem, 4)?;
            let mut out = Vec::with_capacity(nelem);
            for _ in 0..nelem {
                out.push(reader.read_i32()? != 0);
            }
            Ok(NvValue::BooleanArray(out))
        }
        NvDataType::Int8Array => {
            if nelem == 0 {
                return Ok(NvValue::Int8Array(Vec::new()));
            }
            reader.read_xdr_array_count(nelem, 4)?;
            let mut out = Vec::with_capacity(nelem);
            for _ in 0..nelem {
                out.push(reader.read_i32()? as i8);
            }
            Ok(NvValue::Int8Array(out))
        }
        NvDataType::Uint8Array => {
            if nelem == 0 {
                return Ok(NvValue::Uint8Array(Vec::new()));
            }
            reader.read_xdr_array_count(nelem, 4)?;
            let mut out = Vec::with_capacity(nelem);
            for _ in 0..nelem {
                out.push((reader.read_u32()? & 0xff) as u8);
            }
            Ok(NvValue::Uint8Array(out))
        }
        NvDataType::Int16Array => {
            if nelem == 0 {
                return Ok(NvValue::Int16Array(Vec::new()));
            }
            reader.read_xdr_array_count(nelem, 4)?;
            let mut out = Vec::with_capacity(nelem);
            for _ in 0..nelem {
                out.push(reader.read_i32()? as i16);
            }
            Ok(NvValue::Int16Array(out))
        }
        NvDataType::Uint16Array => {
            if nelem == 0 {
                return Ok(NvValue::Uint16Array(Vec::new()));
            }
            reader.read_xdr_array_count(nelem, 4)?;
            let mut out = Vec::with_capacity(nelem);
            for _ in 0..nelem {
                out.push((reader.read_u32()? & 0xffff) as u16);
            }
            Ok(NvValue::Uint16Array(out))
        }
        NvDataType::Int32Array => {
            if nelem == 0 {
                return Ok(NvValue::Int32Array(Vec::new()));
            }
            reader.read_xdr_array_count(nelem, 4)?;
            let mut out = Vec::with_capacity(nelem);
            for _ in 0..nelem {
                out.push(reader.read_i32()?);
            }
            Ok(NvValue::Int32Array(out))
        }
        NvDataType::Uint32Array => {
            if nelem == 0 {
                return Ok(NvValue::Uint32Array(Vec::new()));
            }
            reader.read_xdr_array_count(nelem, 4)?;
            let mut out = Vec::with_capacity(nelem);
            for _ in 0..nelem {
                out.push(reader.read_u32()?);
            }
            Ok(NvValue::Uint32Array(out))
        }
        NvDataType::Int64Array => {
            if nelem == 0 {
                return Ok(NvValue::Int64Array(Vec::new()));
            }
            reader.read_xdr_array_count(nelem, 8)?;
            let mut out = Vec::with_capacity(nelem);
            for _ in 0..nelem {
                out.push(reader.read_i64()?);
            }
            Ok(NvValue::Int64Array(out))
        }
        NvDataType::Uint64Array => {
            if nelem == 0 {
                return Ok(NvValue::Uint64Array(Vec::new()));
            }
            reader.read_xdr_array_count(nelem, 8)?;
            let mut out = Vec::with_capacity(nelem);
            for _ in 0..nelem {
                out.push(reader.read_u64()?);
            }
            Ok(NvValue::Uint64Array(out))
        }
        NvDataType::StringArray => {
            if nelem == 0 {
                return Ok(NvValue::StringArray(Vec::new()));
            }
            // Each XDR string needs at least a 4-byte length word.
            let min_bytes = nelem.checked_mul(4).ok_or(ZfsError::MalformedNvPair)?;
            if min_bytes > reader.remaining() {
                return Err(ZfsError::UnexpectedEof);
            }
            let mut out = Vec::with_capacity(nelem);
            for _ in 0..nelem {
                out.push(reader.read_string()?);
            }
            Ok(NvValue::StringArray(out))
        }
        NvDataType::NvList => {
            require_scalar_nelem(nelem)?;
            let nested = decode_nvlist_body(reader, depth + 1)?;
            Ok(NvValue::NvList(nested))
        }
        NvDataType::NvListArray => {
            if nelem == 0 {
                return Ok(NvValue::NvListArray(Vec::new()));
            }
            // Each embedded nvlist needs at least 16 bytes (version + flags + 2x zero terminator).
            let min_bytes = nelem.checked_mul(16).ok_or(ZfsError::MalformedNvPair)?;
            if min_bytes > reader.remaining() {
                return Err(ZfsError::UnexpectedEof);
            }
            let mut out = Vec::with_capacity(nelem);
            for _ in 0..nelem {
                out.push(decode_nvlist_body(reader, depth + 1)?);
            }
            Ok(NvValue::NvListArray(out))
        }
    }
}

#[inline]
const fn require_scalar_nelem(nelem: usize) -> Result<(), ZfsError> {
    if nelem == 1 {
        Ok(())
    } else {
        Err(ZfsError::MalformedNvPair)
    }
}

/// Encode an [`NvList`] into OpenZFS XDR format (including the 4-byte `nvs_header_t`).
#[must_use]
pub fn encode_xdr_nvlist(nvl: &NvList) -> Vec<u8> {
    let mut out = Vec::new();
    // nvs_header_t: encoding=NV_ENCODE_XDR (1), endian=host (1 for LE, 0 for BE), reserved=0, 0
    #[cfg(target_endian = "little")]
    let endian_byte: u8 = 1;
    #[cfg(target_endian = "big")]
    let endian_byte: u8 = 0;
    out.extend_from_slice(&[NV_ENCODE_XDR, endian_byte, 0, 0]);
    encode_nvlist_body(nvl, &mut out);
    out
}

fn encode_xdr_string(s: &str, out: &mut Vec<u8>) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    let pad = (4 - (bytes.len() % 4)) % 4;
    for _ in 0..pad {
        out.push(0);
    }
}

fn nv_align8(n: usize) -> usize {
    (n + 7) & !7
}

/// Compute OpenZFS `nvpair_t` decoded in-memory size (`NVP_SIZE_CALC`, always 8-byte aligned).
///
/// OpenZFS `libnvpair` (`nvs_xdr_nvpair`) validates that `decode_size` is 8-byte aligned and
/// large enough for `sizeof(nvpair_t) (16) + NV_ALIGN(name_len + 1) + NV_ALIGN(value_size)`.
fn nvpair_decoded_size(name: &str, value: &NvValue) -> i32 {
    const NVPAIR_HDR_SIZE: usize = 16;
    const NVLIST_STRUCT_SIZE: usize = 24;
    let name_sz = nv_align8(name.len() + 1);
    let val_sz = match value {
        NvValue::Boolean => 0,
        NvValue::Byte(_) | NvValue::Int8(_) | NvValue::Uint8(_) => 8,
        NvValue::Int16(_) | NvValue::Uint16(_) => 8,
        NvValue::BooleanValue(_) | NvValue::Int32(_) | NvValue::Uint32(_) => 8,
        NvValue::Int64(_) | NvValue::Uint64(_) | NvValue::HrTime(_) | NvValue::Double(_) => 8,
        NvValue::String(s) => nv_align8(s.len() + 1),
        NvValue::ByteArray(b) => nv_align8(b.len()),
        NvValue::BooleanArray(a) => nv_align8(a.len() * 4),
        NvValue::Int8Array(a) => nv_align8(a.len()),
        NvValue::Uint8Array(a) => nv_align8(a.len()),
        NvValue::Int16Array(a) => nv_align8(a.len() * 2),
        NvValue::Uint16Array(a) => nv_align8(a.len() * 2),
        NvValue::Int32Array(a) => nv_align8(a.len() * 4),
        NvValue::Uint32Array(a) => nv_align8(a.len() * 4),
        NvValue::Int64Array(a) => nv_align8(a.len() * 8),
        NvValue::Uint64Array(a) => nv_align8(a.len() * 8),
        NvValue::StringArray(a) => {
            let mut sum = a.len() * 8;
            for s in a {
                sum += s.len() + 1;
            }
            nv_align8(sum)
        }
        NvValue::NvList(_) => NVLIST_STRUCT_SIZE,
        NvValue::NvListArray(a) => nv_align8(a.len() * (8 + NVLIST_STRUCT_SIZE)),
    };
    (NVPAIR_HDR_SIZE + name_sz + val_sz) as i32
}

fn encode_nvlist_body(nvl: &NvList, out: &mut Vec<u8>) {
    out.extend_from_slice(&nvl.version.to_be_bytes());
    out.extend_from_slice(&nvl.flags.to_be_bytes());

    for pair in &nvl.pairs {
        let mut body = Vec::new();
        encode_xdr_string(&pair.name, &mut body);
        let name_end = body.len();
        let (dtype, nelem) = encode_nvvalue(&pair.value, &mut body);
        // encoded_size = encode_size(4) + decode_size(4) + name + type(4) + nelem(4) + value
        let encoded_size = (16 + body.len()) as i32;
        let decoded_size = nvpair_decoded_size(&pair.name, &pair.value);
        out.extend_from_slice(&encoded_size.to_be_bytes());
        out.extend_from_slice(&decoded_size.to_be_bytes());
        out.extend_from_slice(&body[..name_end]);
        out.extend_from_slice(&(dtype as i32).to_be_bytes());
        out.extend_from_slice(&(nelem as i32).to_be_bytes());
        out.extend_from_slice(&body[name_end..]);
    }

    // End-of-nvlist sentinel: two 32-bit zero words.
    out.extend_from_slice(&0i32.to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes());
}

fn encode_nvvalue(value: &NvValue, out: &mut Vec<u8>) -> (NvDataType, usize) {
    match value {
        NvValue::Boolean => (NvDataType::Boolean, 0),
        NvValue::BooleanValue(v) => {
            out.extend_from_slice(&(if *v { 1i32 } else { 0i32 }).to_be_bytes());
            (NvDataType::BooleanValue, 1)
        }
        NvValue::Byte(v) => {
            out.extend_from_slice(&u32::from(*v).to_be_bytes());
            (NvDataType::Byte, 1)
        }
        NvValue::Int8(v) => {
            out.extend_from_slice(&i32::from(*v).to_be_bytes());
            (NvDataType::Int8, 1)
        }
        NvValue::Uint8(v) => {
            out.extend_from_slice(&u32::from(*v).to_be_bytes());
            (NvDataType::Uint8, 1)
        }
        NvValue::Int16(v) => {
            out.extend_from_slice(&i32::from(*v).to_be_bytes());
            (NvDataType::Int16, 1)
        }
        NvValue::Uint16(v) => {
            out.extend_from_slice(&u32::from(*v).to_be_bytes());
            (NvDataType::Uint16, 1)
        }
        NvValue::Int32(v) => {
            out.extend_from_slice(&v.to_be_bytes());
            (NvDataType::Int32, 1)
        }
        NvValue::Uint32(v) => {
            out.extend_from_slice(&v.to_be_bytes());
            (NvDataType::Uint32, 1)
        }
        NvValue::Int64(v) => {
            out.extend_from_slice(&v.to_be_bytes());
            (NvDataType::Int64, 1)
        }
        NvValue::Uint64(v) => {
            out.extend_from_slice(&v.to_be_bytes());
            (NvDataType::Uint64, 1)
        }
        NvValue::HrTime(v) => {
            out.extend_from_slice(&v.to_be_bytes());
            (NvDataType::HrTime, 1)
        }
        NvValue::Double(v) => {
            out.extend_from_slice(&v.to_bits().to_be_bytes());
            (NvDataType::Double, 1)
        }
        NvValue::String(s) => {
            encode_xdr_string(s, out);
            (NvDataType::String, 1)
        }
        NvValue::ByteArray(bytes) => {
            if !bytes.is_empty() {
                out.extend_from_slice(bytes);
                let pad = (4 - (bytes.len() % 4)) % 4;
                for _ in 0..pad {
                    out.push(0);
                }
            }
            (NvDataType::ByteArray, bytes.len())
        }
        NvValue::BooleanArray(arr) => {
            if !arr.is_empty() {
                out.extend_from_slice(&(arr.len() as u32).to_be_bytes());
                for &v in arr {
                    out.extend_from_slice(&(if v { 1i32 } else { 0i32 }).to_be_bytes());
                }
            }
            (NvDataType::BooleanArray, arr.len())
        }
        NvValue::Int8Array(arr) => {
            if !arr.is_empty() {
                out.extend_from_slice(&(arr.len() as u32).to_be_bytes());
                for &v in arr {
                    out.extend_from_slice(&i32::from(v).to_be_bytes());
                }
            }
            (NvDataType::Int8Array, arr.len())
        }
        NvValue::Uint8Array(arr) => {
            if !arr.is_empty() {
                out.extend_from_slice(&(arr.len() as u32).to_be_bytes());
                for &v in arr {
                    out.extend_from_slice(&u32::from(v).to_be_bytes());
                }
            }
            (NvDataType::Uint8Array, arr.len())
        }
        NvValue::Int16Array(arr) => {
            if !arr.is_empty() {
                out.extend_from_slice(&(arr.len() as u32).to_be_bytes());
                for &v in arr {
                    out.extend_from_slice(&i32::from(v).to_be_bytes());
                }
            }
            (NvDataType::Int16Array, arr.len())
        }
        NvValue::Uint16Array(arr) => {
            if !arr.is_empty() {
                out.extend_from_slice(&(arr.len() as u32).to_be_bytes());
                for &v in arr {
                    out.extend_from_slice(&u32::from(v).to_be_bytes());
                }
            }
            (NvDataType::Uint16Array, arr.len())
        }
        NvValue::Int32Array(arr) => {
            if !arr.is_empty() {
                out.extend_from_slice(&(arr.len() as u32).to_be_bytes());
                for &v in arr {
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            (NvDataType::Int32Array, arr.len())
        }
        NvValue::Uint32Array(arr) => {
            if !arr.is_empty() {
                out.extend_from_slice(&(arr.len() as u32).to_be_bytes());
                for &v in arr {
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            (NvDataType::Uint32Array, arr.len())
        }
        NvValue::Int64Array(arr) => {
            if !arr.is_empty() {
                out.extend_from_slice(&(arr.len() as u32).to_be_bytes());
                for &v in arr {
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            (NvDataType::Int64Array, arr.len())
        }
        NvValue::Uint64Array(arr) => {
            if !arr.is_empty() {
                out.extend_from_slice(&(arr.len() as u32).to_be_bytes());
                for &v in arr {
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            (NvDataType::Uint64Array, arr.len())
        }
        NvValue::StringArray(arr) => {
            for s in arr {
                encode_xdr_string(s, out);
            }
            (NvDataType::StringArray, arr.len())
        }
        NvValue::NvList(nested) => {
            encode_nvlist_body(nested, out);
            (NvDataType::NvList, 1)
        }
        NvValue::NvListArray(arr) => {
            for nested in arr {
                encode_nvlist_body(nested, out);
            }
            (NvDataType::NvListArray, arr.len())
        }
    }
}

/// Structured view of a `vdev_tree` node extracted from a vdev label `nvlist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VdevTreeConfig {
    pub vdev_type: String,
    pub id: u64,
    pub guid: u64,
    pub path: Option<String>,
    pub ashift: Option<u64>,
    pub asize: Option<u64>,
    pub nparity: Option<u64>,
    pub metaslab_array: Option<u64>,
    pub metaslab_shift: Option<u64>,
    pub is_log: bool,
    pub whole_disk: Option<u64>,
    pub children: Vec<VdevTreeConfig>,
}

impl VdevTreeConfig {
    /// Parse a `vdev_tree` [`NvList`] into a [`VdevTreeConfig`].
    pub fn from_nvlist(nvl: &NvList) -> Result<Self, ZfsError> {
        let vdev_type = nvl
            .get_str("type")
            .ok_or(ZfsError::MissingConfigField("vdev_tree.type"))?;
        let id = nvl
            .get_u64("id")
            .ok_or(ZfsError::MissingConfigField("vdev_tree.id"))?;
        let guid = nvl
            .get_u64("guid")
            .ok_or(ZfsError::MissingConfigField("vdev_tree.guid"))?;

        let ashift = nvl.get_u64("ashift");
        if let Some(a) = ashift
            && !(9..=16).contains(&a)
        {
            return Err(ZfsError::InvalidAshift(a));
        }

        let mut children = Vec::new();
        if let Some(child_nvls) = nvl.get_nvlist_array("children") {
            for child in child_nvls {
                children.push(Self::from_nvlist(child)?);
            }
        }

        Ok(Self {
            vdev_type: String::from(vdev_type),
            id,
            guid,
            path: nvl.get_str("path").map(String::from),
            ashift,
            asize: nvl.get_u64("asize"),
            nparity: nvl.get_u64("nparity"),
            metaslab_array: nvl.get_u64("metaslab_array"),
            metaslab_shift: nvl.get_u64("metaslab_shift"),
            is_log: nvl.get_u64("is_log").unwrap_or(0) != 0,
            whole_disk: nvl.get_u64("whole_disk"),
            children,
        })
    }
}

/// Structured OpenZFS vdev label configuration extracted from `vl_vdev_phys.vp_nvlist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VdevLabelConfig {
    pub version: u64,
    pub name: String,
    pub state: u64,
    pub txg: u64,
    pub pool_guid: u64,
    pub top_guid: u64,
    pub guid: u64,
    pub hostid: Option<u64>,
    pub hostname: Option<String>,
    pub vdev_children: Option<u64>,
    pub errata: Option<u64>,
    pub vdev_tree: VdevTreeConfig,
    /// Names of active/enabled features listed in `features_for_read`.
    pub features_for_read: Vec<String>,
}

impl VdevLabelConfig {
    /// Parse a decoded vdev label [`NvList`] into a [`VdevLabelConfig`].
    pub fn from_nvlist(nvl: &NvList) -> Result<Self, ZfsError> {
        let version = nvl
            .get_u64("version")
            .ok_or(ZfsError::MissingConfigField("version"))?;
        let name = nvl
            .get_str("name")
            .ok_or(ZfsError::MissingConfigField("name"))?;
        let state = nvl
            .get_u64("state")
            .ok_or(ZfsError::MissingConfigField("state"))?;
        let txg = nvl
            .get_u64("txg")
            .ok_or(ZfsError::MissingConfigField("txg"))?;
        let pool_guid = nvl
            .get_u64("pool_guid")
            .ok_or(ZfsError::MissingConfigField("pool_guid"))?;
        let top_guid = nvl
            .get_u64("top_guid")
            .ok_or(ZfsError::MissingConfigField("top_guid"))?;
        let guid = nvl
            .get_u64("guid")
            .ok_or(ZfsError::MissingConfigField("guid"))?;

        let vdev_tree_nvl = nvl
            .get_nvlist("vdev_tree")
            .ok_or(ZfsError::MissingConfigField("vdev_tree"))?;
        let vdev_tree = VdevTreeConfig::from_nvlist(vdev_tree_nvl)?;

        let mut features_for_read = Vec::new();
        if let Some(features_nvl) = nvl.get_nvlist("features_for_read") {
            for pair in &features_nvl.pairs {
                features_for_read.push(pair.name.clone());
            }
        }

        Ok(Self {
            version,
            name: String::from(name),
            state,
            txg,
            pool_guid,
            top_guid,
            guid,
            hostid: nvl.get_u64("hostid"),
            hostname: nvl.get_str("hostname").map(String::from),
            vdev_children: nvl.get_u64("vdev_children"),
            errata: nvl.get_u64("errata"),
            vdev_tree,
            features_for_read,
        })
    }

    /// Return the top-level vdev `ashift` if present.
    #[must_use]
    pub const fn ashift(&self) -> Option<u64> {
        self.vdev_tree.ashift
    }
}
