//! Sparse file-backed `BPF_MAP_TYPE_ARENA` with up to 4 GiB virtual address span and
//! `RT-M3` `ArenaQuota`-capped physical page backing (`#![no_std]`, `#![forbid(unsafe_code)]`).

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::maps::QuotaAccount;
use crate::uapi::BpfError;

/// Page size used for sparse physical backing of `BPF_MAP_TYPE_ARENA` (4 KiB).
pub const ARENA_PAGE_SIZE: usize = 4096;
/// Maximum virtual address span of a single `BPF_MAP_TYPE_ARENA` (4 GiB).
pub const ARENA_MAX_VIRTUAL_SIZE: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum page count corresponding to [`ARENA_MAX_VIRTUAL_SIZE`].
pub const ARENA_MAX_PAGES: u64 = ARENA_MAX_VIRTUAL_SIZE / (ARENA_PAGE_SIZE as u64);

/// Validates an arena access `[offset, offset + len)` against `virtual_size` (<= 4 GiB).
///
/// Returns `(offset, end)` on success, or [`BpfError::Overflow`] / [`BpfError::Fault`]
/// if the access overflows `u64` or escapes `[0, virtual_size)`.
#[inline]
pub const fn validate_arena_access(
    virtual_size: u64,
    offset: u64,
    len: u64,
) -> Result<(u64, u64), BpfError> {
    if virtual_size > ARENA_MAX_VIRTUAL_SIZE {
        return Err(BpfError::InvalidArg);
    }
    let Some(end) = offset.checked_add(len) else {
        return Err(BpfError::Overflow);
    };
    if end > virtual_size {
        return Err(BpfError::Fault);
    }
    Ok((offset, end))
}

/// Computes the half-open page index range `[first_page, end_page)` covering `[offset, offset + len)`.
///
/// For `len == 0`, returns `(0, 0)`. Rejects overflow or ranges past [`ARENA_MAX_VIRTUAL_SIZE`].
#[inline]
pub const fn arena_page_range(
    virtual_size: u64,
    offset: u64,
    len: u64,
) -> Result<(u64, u64), BpfError> {
    let (start, end) = match validate_arena_access(virtual_size, offset, len) {
        Ok(pair) => pair,
        Err(e) => return Err(e),
    };
    if len == 0 {
        return Ok((0, 0));
    }
    let page_sz = ARENA_PAGE_SIZE as u64;
    let first = start / page_sz;
    let last_inclusive = (end - 1) / page_sz;
    Ok((first, last_inclusive + 1))
}

/// Validates a `MAP_SHARED` `mmap` window `[offset, offset + len)` against an arena's
/// `virtual_size` and `max_physical_pages` ceiling.
///
/// Rejects zero-length mappings, unaligned offsets, `u64` overflow, out-of-bounds spans,
/// and mappings whose page count exceeds `max_physical_pages`. Returns the half-open page
/// index range `[first_page, end_page)` on success.
#[inline]
pub const fn validate_arena_mmap_range(
    virtual_size: u64,
    max_physical_pages: usize,
    offset: u64,
    len: u64,
) -> Result<(u64, u64), BpfError> {
    if len == 0 {
        return Err(BpfError::InvalidArg);
    }
    let page_sz = ARENA_PAGE_SIZE as u64;
    if !offset.is_multiple_of(page_sz) {
        return Err(BpfError::InvalidArg);
    }
    let (first_page, end_page) = match arena_page_range(virtual_size, offset, len) {
        Ok(pair) => pair,
        Err(e) => return Err(e),
    };
    let page_count = end_page - first_page;
    if page_count > max_physical_pages as u64 {
        return Err(BpfError::NoMem);
    }
    Ok((first_page, end_page))
}

/// Snapshot of sparse `BPF_MAP_TYPE_ARENA` backing and quota usage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaStats {
    /// Virtual address span in bytes (`<= 4 GiB`).
    pub virtual_size: u64,
    /// Hard ceiling on faulted 4 KiB physical pages.
    pub max_physical_pages: usize,
    /// Currently faulted-in 4 KiB physical pages.
    pub faulted_pages: usize,
    /// Total physical bytes currently charged against the partition quota.
    pub backed_bytes: usize,
}

/// Sparse file-backed `BPF_MAP_TYPE_ARENA` instance.
///
/// Supports virtual address spans up to 4 GiB while allocating 4 KiB physical pages lazily
/// on write fault, capped both by `max_physical_pages` and the partition's [`QuotaAccount`].
/// Reads from unfaulted pages return zeros without charging physical quota.
pub struct ArenaMap<Q: QuotaAccount> {
    virtual_size: u64,
    max_physical_pages: usize,
    pages: BTreeMap<u64, Box<[u8; ARENA_PAGE_SIZE]>>,
    /// Pages reserved for external shared VM backing (`SharedAnon`), disjoint from `pages`.
    external_pages: BTreeSet<u64>,
    quota: Arc<Q>,
    charged_bytes: usize,
}

impl<Q: QuotaAccount> ArenaMap<Q> {
    /// Creates a new sparse arena with `virtual_size` (page-aligned, `1..=4 GiB`) and an
    /// optional hard physical page ceiling (`max_physical_pages`).
    pub fn new(
        virtual_size: u64,
        max_physical_pages: usize,
        quota: Arc<Q>,
    ) -> Result<Self, BpfError> {
        let page_sz = ARENA_PAGE_SIZE as u64;
        if virtual_size == 0
            || virtual_size > ARENA_MAX_VIRTUAL_SIZE
            || !virtual_size.is_multiple_of(page_sz)
        {
            return Err(BpfError::InvalidArg);
        }
        let max_vpages = (virtual_size / page_sz) as usize;
        if max_physical_pages == 0 || max_physical_pages > max_vpages {
            return Err(BpfError::InvalidArg);
        }
        Ok(Self {
            virtual_size,
            max_physical_pages,
            pages: BTreeMap::new(),
            external_pages: BTreeSet::new(),
            quota,
            charged_bytes: 0,
        })
    }

    /// Virtual address span exposed to BPF programs and sized `bpffs` files (in bytes).
    #[inline]
    pub const fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    /// Alias matching `bpffs` file-size reporting.
    #[inline]
    pub const fn file_size(&self) -> u64 {
        self.virtual_size
    }

    /// Configured physical page ceiling.
    #[inline]
    pub const fn max_physical_pages(&self) -> usize {
        self.max_physical_pages
    }

    /// Number of currently faulted-in or externally reserved 4 KiB physical pages.
    #[inline]
    pub fn faulted_pages(&self) -> usize {
        self.pages.len() + self.external_pages.len()
    }

    /// Total physical bytes currently charged against the partition quota.
    #[inline]
    pub const fn backed_bytes(&self) -> usize {
        self.charged_bytes
    }

    /// Returns a snapshot of this arena's virtual span, page ceiling, and backed quota usage.
    #[inline]
    pub fn stats(&self) -> ArenaStats {
        ArenaStats {
            virtual_size: self.virtual_size,
            max_physical_pages: self.max_physical_pages,
            faulted_pages: self.faulted_pages(),
            backed_bytes: self.charged_bytes,
        }
    }

    /// True if `page_idx` is currently backed by a physical page or reserved for `mmap`.
    #[inline]
    pub fn is_page_faulted(&self, page_idx: u64) -> bool {
        self.pages.contains_key(&page_idx) || self.external_pages.contains(&page_idx)
    }

    /// Sparse read from `[offset, offset + dst.len())`.
    ///
    /// Unfaulted pages read as zeros without allocating or charging quota.
    pub fn read(&self, offset: u64, dst: &mut [u8]) -> Result<(), BpfError> {
        let len = dst.len() as u64;
        validate_arena_access(self.virtual_size, offset, len)?;
        if dst.is_empty() {
            return Ok(());
        }

        let page_sz = ARENA_PAGE_SIZE as u64;
        let mut cur_off = offset;
        let mut dst_pos = 0usize;
        while dst_pos < dst.len() {
            let page_idx = cur_off / page_sz;
            let page_off = (cur_off % page_sz) as usize;
            let take = (ARENA_PAGE_SIZE - page_off).min(dst.len() - dst_pos);
            if let Some(page) = self.pages.get(&page_idx) {
                dst[dst_pos..dst_pos + take].copy_from_slice(&page[page_off..page_off + take]);
            } else {
                dst[dst_pos..dst_pos + take].fill(0);
            }
            cur_off += take as u64;
            dst_pos += take;
        }
        Ok(())
    }

    /// Sparse demand-paged write to `[offset, offset + src.len())`.
    ///
    /// Pre-validates bounds, physical page ceiling, and partition quota across all unfaulted
    /// pages **before** mutating state so quota exhaustion fails atomically with
    /// [`BpfError::NoMem`] and zero partial writes.
    pub fn write(&mut self, offset: u64, src: &[u8]) -> Result<(), BpfError> {
        let len = src.len() as u64;
        let (first_page, end_page) = arena_page_range(self.virtual_size, offset, len)?;
        if src.is_empty() {
            return Ok(());
        }

        let mut missing_pages: Vec<u64> = Vec::new();
        let mut to_charge_pages = 0usize;
        for p in first_page..end_page {
            if !self.pages.contains_key(&p) {
                if !self.external_pages.contains(&p) {
                    to_charge_pages = to_charge_pages.checked_add(1).ok_or(BpfError::Overflow)?;
                }
                missing_pages.push(p);
            }
        }

        if to_charge_pages > 0 {
            let total_pages = self
                .faulted_pages()
                .checked_add(to_charge_pages)
                .ok_or(BpfError::Overflow)?;
            if total_pages > self.max_physical_pages {
                return Err(BpfError::NoMem);
            }
            let charge_bytes = to_charge_pages
                .checked_mul(ARENA_PAGE_SIZE)
                .ok_or(BpfError::Overflow)?;
            if !self.quota.try_charge(charge_bytes) {
                return Err(BpfError::NoMem);
            }
            self.charged_bytes = self.charged_bytes.saturating_add(charge_bytes);
        }
        for p in missing_pages {
            self.external_pages.remove(&p);
            let page = vec![0u8; ARENA_PAGE_SIZE]
                .into_boxed_slice()
                .try_into()
                .expect("ARENA_PAGE_SIZE length guaranteed");
            self.pages.insert(p, page);
        }

        let page_sz = ARENA_PAGE_SIZE as u64;
        let mut cur_off = offset;
        let mut src_pos = 0usize;
        while src_pos < src.len() {
            let page_idx = cur_off / page_sz;
            let page_off = (cur_off % page_sz) as usize;
            let take = (ARENA_PAGE_SIZE - page_off).min(src.len() - src_pos);
            let page = self
                .pages
                .get_mut(&page_idx)
                .expect("missing pages pre-faulted above");
            page[page_off..page_off + take].copy_from_slice(&src[src_pos..src_pos + take]);
            cur_off += take as u64;
            src_pos += take;
        }
        Ok(())
    }

    /// Explicitly faults in a single page (`page_idx`), charging `ARENA_PAGE_SIZE` to quota.
    ///
    /// Returns `Ok(true)` if newly faulted, `Ok(false)` if already resident.
    pub fn fault_page(&mut self, page_idx: u64) -> Result<bool, BpfError> {
        let offset = page_idx
            .checked_mul(ARENA_PAGE_SIZE as u64)
            .ok_or(BpfError::Overflow)?;
        validate_arena_access(self.virtual_size, offset, ARENA_PAGE_SIZE as u64)?;
        if self.pages.contains_key(&page_idx) {
            return Ok(false);
        }
        let already_charged = self.external_pages.contains(&page_idx);
        if !already_charged {
            let total = self
                .faulted_pages()
                .checked_add(1)
                .ok_or(BpfError::Overflow)?;
            if total > self.max_physical_pages {
                return Err(BpfError::NoMem);
            }
            if !self.quota.try_charge(ARENA_PAGE_SIZE) {
                return Err(BpfError::NoMem);
            }
            self.charged_bytes = self.charged_bytes.saturating_add(ARENA_PAGE_SIZE);
        }
        self.external_pages.remove(&page_idx);
        let page = vec![0u8; ARENA_PAGE_SIZE]
            .into_boxed_slice()
            .try_into()
            .expect("ARENA_PAGE_SIZE length guaranteed");
        self.pages.insert(page_idx, page);
        Ok(!already_charged)
    }

    /// Reserves `[offset, offset + len)` for external `MAP_SHARED` backing (e.g. `SharedAnon`)
    /// without double-allocating 4 KiB page buffers inside [`ArenaMap`].
    ///
    /// Already-faulted or already-reserved pages are not double-charged. Fails atomically with
    /// [`BpfError::NoMem`] if the cumulative page count exceeds `max_physical_pages` or the
    /// partition [`QuotaAccount`] denies the charge. Returns the number of newly charged pages.
    pub fn reserve_external_range(&mut self, offset: u64, len: u64) -> Result<usize, BpfError> {
        let (first_page, end_page) =
            validate_arena_mmap_range(self.virtual_size, self.max_physical_pages, offset, len)?;
        let mut newly_reserved = Vec::new();
        for p in first_page..end_page {
            if !self.pages.contains_key(&p) && !self.external_pages.contains(&p) {
                newly_reserved.push(p);
            }
        }
        if newly_reserved.is_empty() {
            return Ok(0);
        }
        let needed_pages = newly_reserved.len();
        let total_pages = self
            .faulted_pages()
            .checked_add(needed_pages)
            .ok_or(BpfError::Overflow)?;
        if total_pages > self.max_physical_pages {
            return Err(BpfError::NoMem);
        }
        let charge_bytes = needed_pages
            .checked_mul(ARENA_PAGE_SIZE)
            .ok_or(BpfError::Overflow)?;
        if !self.quota.try_charge(charge_bytes) {
            return Err(BpfError::NoMem);
        }
        for p in newly_reserved {
            self.external_pages.insert(p);
        }
        self.charged_bytes = self.charged_bytes.saturating_add(charge_bytes);
        Ok(needed_pages)
    }

    /// Releases physical backing for all full pages covered by `[offset, offset + len)` and
    /// refunds their bytes to the partition quota. Returns the number of pages freed.
    pub fn punch_hole(&mut self, offset: u64, len: u64) -> Result<usize, BpfError> {
        let (first_page, end_page) = arena_page_range(self.virtual_size, offset, len)?;
        if len == 0 {
            return Ok(0);
        }
        let mut freed = 0usize;
        for p in first_page..end_page {
            if self.pages.remove(&p).is_some() || self.external_pages.remove(&p) {
                freed += 1;
            }
        }
        if freed > 0 {
            let bytes = freed.saturating_mul(ARENA_PAGE_SIZE);
            self.charged_bytes = self.charged_bytes.saturating_sub(bytes);
            self.quota.release(bytes);
        }
        Ok(freed)
    }
}

impl<Q: QuotaAccount> Drop for ArenaMap<Q> {
    fn drop(&mut self) {
        if self.charged_bytes > 0 {
            self.quota.release(self.charged_bytes);
            self.charged_bytes = 0;
        }
    }
}
