//! Generic bounds-checked, overflow-free byte cursor for firmware tables.

/// Errors returned by bounds-checked firmware table parsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableError {
    /// Requested bytes extend past the end of the buffer.
    Truncated,
    /// Table signature or magic value does not match what the parser expects.
    BadMagic,
    /// Table checksum failed validation.
    BadChecksum,
    /// Declared table or record length is smaller than its minimum header,
    /// exceeds the enclosing buffer, or would cause non-progressing iteration.
    InvalidLength,
    /// Unsupported table version or revision.
    UnsupportedVersion,
    /// Offset or size arithmetic overflowed.
    Overflow,
    /// Required NUL terminator was not found within the bounded slice.
    UnterminatedString,
    /// Offset violates the specification's required alignment.
    Misaligned,
    /// Firmware field value is malformed or internally inconsistent.
    InvalidField,
}

/// Bounds-checked forward cursor over an immutable byte slice.
///
/// All reads advance the cursor only after validating bounds without integer
/// overflow. No method panics on arbitrary input bytes or lengths.
#[derive(Clone, Copy, Debug)]
pub struct TableCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> TableCursor<'a> {
    /// Creates a new cursor positioned at byte offset `0` of `data`.
    #[inline]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Returns the full underlying byte slice.
    #[inline]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Returns the current byte offset from the start of the slice.
    #[inline]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Returns the number of unread bytes remaining.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    /// Returns `true` if no unread bytes remain.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Returns the unread tail of the underlying slice.
    #[inline]
    pub fn remaining_slice(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    /// Moves the cursor to an absolute byte offset within `0..=self.data.len()`.
    #[inline]
    pub fn seek(&mut self, offset: usize) -> Result<(), TableError> {
        if offset > self.data.len() {
            return Err(TableError::Truncated);
        }
        self.pos = offset;
        Ok(())
    }

    /// Advances the cursor by `count` bytes, rejecting overflow or truncation.
    #[inline]
    pub fn skip(&mut self, count: usize) -> Result<(), TableError> {
        let next = self.pos.checked_add(count).ok_or(TableError::Overflow)?;
        if next > self.data.len() {
            return Err(TableError::Truncated);
        }
        self.pos = next;
        Ok(())
    }

    /// Advances the cursor up to the next multiple of `align` (must be a non-zero power of two).
    #[inline]
    pub fn align_up(&mut self, align: usize) -> Result<(), TableError> {
        if align == 0 || !align.is_power_of_two() {
            return Err(TableError::Misaligned);
        }
        let mask = align - 1;
        let aligned = self.pos.checked_add(mask).ok_or(TableError::Overflow)? & !mask;
        if aligned > self.data.len() {
            return Err(TableError::Truncated);
        }
        self.pos = aligned;
        Ok(())
    }

    /// Peeks `len` bytes at the current offset without advancing the cursor.
    #[inline]
    pub fn peek_bytes(&self, len: usize) -> Result<&'a [u8], TableError> {
        let end = self.pos.checked_add(len).ok_or(TableError::Overflow)?;
        self.data.get(self.pos..end).ok_or(TableError::Truncated)
    }

    /// Reads and returns `len` bytes, advancing the cursor.
    #[inline]
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], TableError> {
        let end = self.pos.checked_add(len).ok_or(TableError::Overflow)?;
        let slice = self.data.get(self.pos..end).ok_or(TableError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    /// Reads a fixed-size byte array `[u8; N]`, advancing the cursor.
    #[inline]
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], TableError> {
        let bytes = self.read_bytes(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    /// Splits off the next `len` bytes into a bounded child cursor.
    #[inline]
    pub fn read_subcursor(&mut self, len: usize) -> Result<TableCursor<'a>, TableError> {
        Ok(TableCursor::new(self.read_bytes(len)?))
    }

    /// Reads a single `u8`.
    #[inline]
    pub fn read_u8(&mut self) -> Result<u8, TableError> {
        Ok(self.read_array::<1>()?[0])
    }

    /// Reads a little-endian `u16`.
    #[inline]
    pub fn read_u16_le(&mut self) -> Result<u16, TableError> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    /// Reads a little-endian `u32`.
    #[inline]
    pub fn read_u32_le(&mut self) -> Result<u32, TableError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    /// Reads a little-endian `u64`.
    #[inline]
    pub fn read_u64_le(&mut self) -> Result<u64, TableError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    /// Reads a big-endian `u16`.
    #[inline]
    pub fn read_u16_be(&mut self) -> Result<u16, TableError> {
        Ok(u16::from_be_bytes(self.read_array::<2>()?))
    }

    /// Reads a big-endian `u32`.
    #[inline]
    pub fn read_u32_be(&mut self) -> Result<u32, TableError> {
        Ok(u32::from_be_bytes(self.read_array::<4>()?))
    }

    /// Reads a big-endian `u64`.
    #[inline]
    pub fn read_u64_be(&mut self) -> Result<u64, TableError> {
        Ok(u64::from_be_bytes(self.read_array::<8>()?))
    }

    /// Reads a NUL-terminated byte string (excluding the trailing NUL) and
    /// advances the cursor past the NUL byte.
    pub fn read_cstr(&mut self) -> Result<&'a [u8], TableError> {
        let tail = self.remaining_slice();
        let nul_rel = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or(TableError::UnterminatedString)?;
        let out = self.read_bytes(nul_rel)?;
        self.skip(1)?;
        Ok(out)
    }

    /// Reads a NUL-terminated byte string starting at `offset` in `data`.
    pub fn read_cstr_at(data: &'a [u8], offset: usize) -> Result<&'a [u8], TableError> {
        let mut cursor = TableCursor::new(data);
        cursor.seek(offset)?;
        cursor.read_cstr()
    }
}
