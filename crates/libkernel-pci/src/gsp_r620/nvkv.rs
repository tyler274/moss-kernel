//! NVKV, the tagged 64-bit word stream GMCAPI uses for `GSP_INIT` system
//! information and static configuration (`inc/libraries/nvkv/nvkv.h`).
//!
//! Each record starts with an instruction word:
//!
//! | bits  | field                       |
//! |-------|-----------------------------|
//! | 15:0  | key                         |
//! | 27:16 | index                       |
//! | 31:28 | opcode                      |
//! | 63:32 | count, or the `IMM32` value |
//!
//! Data words follow, packed little-endian and zero-padded to 8 bytes.
//! `SEQ32`/`SEQ64` carry one value per consecutive key, starting at `key`.

/// `NVKV_OPCODE_IMM32`: the value is in bits 63:32 of the instruction.
pub const OP_IMM32: u8 = 0x0;
/// `NVKV_OPCODE_SEQ32`: `count` `u32` values for keys `key..key + count`.
pub const OP_SEQ32: u8 = 0x1;
/// `NVKV_OPCODE_SEQ64`: `count` `u64` values for keys `key..key + count`.
pub const OP_SEQ64: u8 = 0x2;
/// `NVKV_OPCODE_ARRAY8`: `count` bytes for one key.
pub const OP_ARRAY8: u8 = 0x3;
/// `NVKV_OPCODE_ARRAY32`: `count` `u32` values for one key.
pub const OP_ARRAY32: u8 = 0x4;
/// `NVKV_OPCODE_ARRAY64`: `count` `u64` values for one key.
pub const OP_ARRAY64: u8 = 0x5;

/// Largest index the 12-bit field holds.
pub const IDX_MAX: u16 = 0x0fff;

/// Why an NVKV stream could not be written or read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvkvError {
    /// The output buffer has no room for the record.
    NoSpace,
    /// A record's data runs past the end of the stream.
    Truncated {
        /// Word index of the instruction.
        at: usize,
    },
    /// An instruction carries an opcode this decoder does not know.
    BadOpcode {
        /// Word index of the instruction.
        at: usize,
        /// The opcode.
        opcode: u8,
    },
    /// An index above [`IDX_MAX`], an empty sequence, or a string with a NUL.
    BadRecord,
}

/// Builds an instruction word.
pub const fn instruction(opcode: u8, idx: u16, key: u16, count_or_imm: u32) -> u64 {
    key as u64
        | ((idx & IDX_MAX) as u64) << 16
        | ((opcode & 0xf) as u64) << 28
        | (count_or_imm as u64) << 32
}

/// Data words needed for `bytes` bytes.
const fn words_for(bytes: u64) -> u64 {
    bytes.div_ceil(8)
}

/// Appends NVKV records to a byte buffer, one record at a time. A record
/// that does not fit leaves the buffer untouched.
pub struct NvkvWriter<'a> {
    buf: &'a mut [u8],
    words: usize,
}

impl<'a> NvkvWriter<'a> {
    /// Starts an empty stream in `buf`.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, words: 0 }
    }

    /// Bytes written so far (a multiple of 8).
    pub fn len_bytes(&self) -> usize {
        self.words * 8
    }

    fn record(
        &mut self,
        opcode: u8,
        idx: u16,
        key: u16,
        count: u32,
        data: &[u8],
    ) -> Result<(), NvkvError> {
        self.record_sized(opcode, idx, key, count, data, data.len())
    }

    /// Writes a record whose body is `data` zero-extended to `body_len`.
    fn record_sized(
        &mut self,
        opcode: u8,
        idx: u16,
        key: u16,
        count: u32,
        data: &[u8],
        body_len: usize,
    ) -> Result<(), NvkvError> {
        if idx > IDX_MAX {
            return Err(NvkvError::BadRecord);
        }
        let start = self.words * 8;
        let data_words = words_for(body_len as u64) as usize;
        let end = (self.words + 1 + data_words) * 8;
        if end > self.buf.len() {
            return Err(NvkvError::NoSpace);
        }
        self.buf[start..start + 8]
            .copy_from_slice(&instruction(opcode, idx, key, count).to_le_bytes());
        let body = &mut self.buf[start + 8..end];
        body[..data.len()].copy_from_slice(data);
        body[data.len()..].fill(0);
        self.words += 1 + data_words;
        Ok(())
    }

    /// `NVKV_SET_SEQ32_1U`: one `u32` in the instruction word.
    pub fn imm32(&mut self, idx: u16, key: u16, value: u32) -> Result<(), NvkvError> {
        self.record(OP_IMM32, idx, key, value, &[])
    }

    /// `SEQ32`: `values[i]` for key `key + i`.
    pub fn seq32(&mut self, idx: u16, key: u16, values: &[u32]) -> Result<(), NvkvError> {
        self.u32s(OP_SEQ32, idx, key, values)
    }

    /// `SEQ64`: `values[i]` for key `key + i`.
    pub fn seq64(&mut self, idx: u16, key: u16, values: &[u64]) -> Result<(), NvkvError> {
        self.u64s(OP_SEQ64, idx, key, values)
    }

    /// `ARRAY8`: raw bytes for one key.
    pub fn array8(&mut self, idx: u16, key: u16, bytes: &[u8]) -> Result<(), NvkvError> {
        let count = u32::try_from(bytes.len()).map_err(|_| NvkvError::BadRecord)?;
        self.record(OP_ARRAY8, idx, key, count, bytes)
    }

    /// `nvkvSetString8`: `ARRAY8` of the string and its NUL, which `count`
    /// includes.
    pub fn string8(&mut self, idx: u16, key: u16, s: &str) -> Result<(), NvkvError> {
        if s.as_bytes().contains(&0) {
            return Err(NvkvError::BadRecord);
        }
        let count = u32::try_from(s.len() + 1).map_err(|_| NvkvError::BadRecord)?;
        // The zero fill supplies the NUL.
        self.record_sized(OP_ARRAY8, idx, key, count, s.as_bytes(), s.len() + 1)
    }

    /// `ARRAY32`: `u32` values for one key.
    pub fn array32(&mut self, idx: u16, key: u16, values: &[u32]) -> Result<(), NvkvError> {
        self.u32s(OP_ARRAY32, idx, key, values)
    }

    /// `ARRAY64`: `u64` values for one key.
    pub fn array64(&mut self, idx: u16, key: u16, values: &[u64]) -> Result<(), NvkvError> {
        self.u64s(OP_ARRAY64, idx, key, values)
    }

    fn u32s(&mut self, opcode: u8, idx: u16, key: u16, values: &[u32]) -> Result<(), NvkvError> {
        if values.is_empty() && opcode == OP_SEQ32 {
            return Err(NvkvError::BadRecord);
        }
        let count = u32::try_from(values.len()).map_err(|_| NvkvError::BadRecord)?;
        let mut tmp = [0u8; 8 * 32];
        let bytes = values.len() * 4;
        if bytes > tmp.len() {
            return Err(NvkvError::BadRecord);
        }
        for (dst, v) in tmp.as_chunks_mut::<4>().0.iter_mut().zip(values) {
            *dst = v.to_le_bytes();
        }
        self.record(opcode, idx, key, count, &tmp[..bytes])
    }

    fn u64s(&mut self, opcode: u8, idx: u16, key: u16, values: &[u64]) -> Result<(), NvkvError> {
        if values.is_empty() && opcode == OP_SEQ64 {
            return Err(NvkvError::BadRecord);
        }
        let count = u32::try_from(values.len()).map_err(|_| NvkvError::BadRecord)?;
        let mut tmp = [0u8; 8 * 32];
        let bytes = values.len() * 8;
        if bytes > tmp.len() {
            return Err(NvkvError::BadRecord);
        }
        for (dst, v) in tmp.as_chunks_mut::<8>().0.iter_mut().zip(values) {
            *dst = v.to_le_bytes();
        }
        self.record(opcode, idx, key, count, &tmp[..bytes])
    }
}

/// One decoded value. Sequences are split into one entry per key, as
/// `nvkvDecode` hands them to its key handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvkvValue<'a> {
    /// From `IMM32` or `SEQ32`.
    U32(u32),
    /// From `SEQ64`.
    U64(u64),
    /// `ARRAY8` bytes (exactly `count` of them).
    Bytes(&'a [u8]),
    /// `ARRAY32` values, little-endian, `count * 4` bytes.
    U32s(&'a [u8]),
    /// `ARRAY64` values, little-endian, `count * 8` bytes.
    U64s(&'a [u8]),
}

impl NvkvValue<'_> {
    /// The value as a `u64` when it is a scalar.
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::U32(v) => Some(u64::from(v)),
            Self::U64(v) => Some(v),
            _ => None,
        }
    }

    /// The value as a `u32` when it is a scalar that fits.
    pub fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|v| u32::try_from(v).ok())
    }
}

/// One decoded key/value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvkvEntry<'a> {
    /// 12-bit index (e.g. which FB region).
    pub idx: u16,
    /// Key; may pass `0xffff` inside a long sequence, as in `nvkvDecode`.
    pub key: u32,
    /// Value.
    pub value: NvkvValue<'a>,
}

#[derive(Clone, Copy)]
struct Pending<'a> {
    wide: bool,
    idx: u16,
    key: u32,
    data: &'a [u8],
}

/// Iterates the entries of an NVKV stream. Trailing bytes short of a word
/// are ignored, as `nvkvDecode` only sees whole words. Stops after the
/// first error.
pub struct NvkvReader<'a> {
    buf: &'a [u8],
    words: usize,
    pos: usize,
    pending: Option<Pending<'a>>,
}

impl<'a> NvkvReader<'a> {
    /// Reads the stream in `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            words: buf.len() / 8,
            pos: 0,
            pending: None,
        }
    }

    fn word(&self, i: usize) -> u64 {
        u64::from_le_bytes(
            *self.buf[i * 8..]
                .first_chunk()
                .expect("index below word count"),
        )
    }

    fn fail(&mut self, e: NvkvError) -> Option<Result<NvkvEntry<'a>, NvkvError>> {
        self.pos = self.words;
        self.pending = None;
        Some(Err(e))
    }
}

impl<'a> Iterator for NvkvReader<'a> {
    type Item = Result<NvkvEntry<'a>, NvkvError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(p) = self.pending.as_mut() {
            let width = if p.wide { 8 } else { 4 };
            let (head, rest) = p.data.split_at(width);
            let value = if p.wide {
                NvkvValue::U64(u64::from_le_bytes(*head.first_chunk().expect("8 bytes")))
            } else {
                NvkvValue::U32(u32::from_le_bytes(*head.first_chunk().expect("4 bytes")))
            };
            let entry = NvkvEntry {
                idx: p.idx,
                key: p.key,
                value,
            };
            p.key += 1;
            p.data = rest;
            if rest.is_empty() {
                self.pending = None;
            }
            return Some(Ok(entry));
        }
        if self.pos >= self.words {
            return None;
        }
        let at = self.pos;
        let w = self.word(at);
        self.pos += 1;
        let key = (w & 0xffff) as u32;
        let idx = ((w >> 16) & u64::from(IDX_MAX)) as u16;
        let opcode = ((w >> 28) & 0xf) as u8;
        let count = w >> 32;
        let (elem, wide) = match opcode {
            OP_IMM32 => {
                return Some(Ok(NvkvEntry {
                    idx,
                    key,
                    value: NvkvValue::U32(count as u32),
                }));
            }
            OP_SEQ32 | OP_ARRAY32 => (4, false),
            OP_SEQ64 | OP_ARRAY64 => (8, true),
            OP_ARRAY8 => (1, false),
            _ => return self.fail(NvkvError::BadOpcode { at, opcode }),
        };
        let bytes = count * elem;
        let data_words = words_for(bytes);
        if data_words > (self.words - self.pos) as u64 {
            return self.fail(NvkvError::Truncated { at });
        }
        let start = self.pos * 8;
        let data = &self.buf[start..start + bytes as usize];
        self.pos += data_words as usize;
        match opcode {
            OP_SEQ32 | OP_SEQ64 => {
                if data.is_empty() {
                    return self.next();
                }
                self.pending = Some(Pending {
                    wide,
                    idx,
                    key,
                    data,
                });
                self.next()
            }
            OP_ARRAY8 => Some(Ok(NvkvEntry {
                idx,
                key,
                value: NvkvValue::Bytes(data),
            })),
            OP_ARRAY32 => Some(Ok(NvkvEntry {
                idx,
                key,
                value: NvkvValue::U32s(data),
            })),
            _ => Some(Ok(NvkvEntry {
                idx,
                key,
                value: NvkvValue::U64s(data),
            })),
        }
    }
}
