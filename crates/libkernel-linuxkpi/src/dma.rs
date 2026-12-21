//! DMA address alignment and bounded scatter-gather (`sg_table`) validation.

use crate::errno::{EBUSY, EINVAL, ENOSPC, LinuxErrno};

/// Standard 4 KiB page size used for DMA page alignment checks.
pub const DMA_PAGE_SIZE: u64 = 4096;

/// Direction of a DMA mapping (`enum dma_data_direction`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaDirection {
    /// Host and device may both read and write.
    Bidirectional,
    /// Host writes, device reads.
    ToDevice,
    /// Device writes, host reads.
    FromDevice,
    /// No data transfer direction.
    None,
}

/// One validated scatter-gather segment (`struct scatterlist`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SgEntry {
    /// Starting physical / DMA bus address.
    pub dma_addr: u64,
    /// Length in bytes.
    pub length: u64,
}

impl SgEntry {
    /// Validates a single segment: non-zero length, no address overflow,
    /// optional page alignment.
    pub const fn validate(self, require_page_aligned: bool) -> Result<Self, LinuxErrno> {
        if self.length == 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if self.dma_addr.checked_add(self.length).is_none() {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if require_page_aligned
            && (self.dma_addr & (DMA_PAGE_SIZE - 1) != 0 || self.length & (DMA_PAGE_SIZE - 1) != 0)
        {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        Ok(self)
    }

    /// Exclusive end address of this segment (checked).
    #[must_use]
    pub const fn end(self) -> Option<u64> {
        self.dma_addr.checked_add(self.length)
    }
}

/// Bounded scatter-gather table model (`struct sg_table`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SgTable<const N: usize> {
    entries: [SgEntry; N],
    len: usize,
    total_bytes: u64,
    mapped_dir: Option<DmaDirection>,
}

impl<const N: usize> Default for SgTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> SgTable<N> {
    /// Creates an empty unmapped scatter-gather table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [SgEntry {
                dma_addr: 0,
                length: 0,
            }; N],
            len: 0,
            total_bytes: 0,
            mapped_dir: None,
        }
    }

    /// Number of segments stored in this table.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no segments are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total mapped byte count across all segments.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Current DMA mapping direction, if mapped.
    #[must_use]
    pub const fn mapped_direction(&self) -> Option<DmaDirection> {
        self.mapped_dir
    }

    /// Appends a validated segment while unmapped.
    pub fn push(&mut self, entry: SgEntry, require_page_aligned: bool) -> Result<(), LinuxErrno> {
        if self.mapped_dir.is_some() {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        let valid = entry.validate(require_page_aligned)?;
        if self.len >= N {
            return Err(LinuxErrno::new(ENOSPC).unwrap());
        }
        let new_total = self
            .total_bytes
            .checked_add(valid.length)
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        self.entries[self.len] = valid;
        self.len += 1;
        self.total_bytes = new_total;
        Ok(())
    }

    /// Marks the non-empty table as mapped for `dir` (`dma_map_sgtable`).
    pub fn map(&mut self, dir: DmaDirection) -> Result<usize, LinuxErrno> {
        if self.len == 0 || dir == DmaDirection::None {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if self.mapped_dir.is_some() {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        self.mapped_dir = Some(dir);
        Ok(self.len)
    }

    /// Unmaps a previously mapped table (`dma_unmap_sgtable`).
    pub fn unmap(&mut self, dir: DmaDirection) -> Result<(), LinuxErrno> {
        match self.mapped_dir {
            Some(cur) if cur == dir => {
                self.mapped_dir = None;
                Ok(())
            }
            _ => Err(LinuxErrno::new(EINVAL).unwrap()),
        }
    }

    /// Returns a slice of stored segments.
    #[must_use]
    pub fn as_slice(&self) -> &[SgEntry] {
        &self.entries[..self.len]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sg_table_validation_and_map_lifecycle() {
        let mut sg: SgTable<4> = SgTable::new();
        assert_eq!(
            sg.map(DmaDirection::ToDevice),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
        assert_eq!(
            sg.push(
                SgEntry {
                    dma_addr: 0x1000,
                    length: 0
                },
                true
            ),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
        assert_eq!(
            sg.push(
                SgEntry {
                    dma_addr: 0x1001,
                    length: 4096
                },
                true
            ),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
        assert_eq!(
            sg.push(
                SgEntry {
                    dma_addr: u64::MAX - 2047,
                    length: 4096
                },
                false
            ),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
        assert_eq!(
            sg.push(
                SgEntry {
                    dma_addr: 0x2000,
                    length: 8192
                },
                true
            ),
            Ok(())
        );
        assert_eq!(sg.total_bytes(), 8192);
        assert_eq!(sg.map(DmaDirection::Bidirectional), Ok(1));
        assert_eq!(
            sg.push(
                SgEntry {
                    dma_addr: 0x4000,
                    length: 4096
                },
                true
            ),
            Err(LinuxErrno::new(EBUSY).unwrap())
        );
        assert_eq!(
            sg.unmap(DmaDirection::ToDevice),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
        assert_eq!(sg.unmap(DmaDirection::Bidirectional), Ok(()));
    }
}
