//! Randomized kernel virtual address (KVA) arena selector with mandatory
//! unmapped leading and trailing guard pages.
//!
//! Inspired by OpenBSD's `uvm_addr` / `uvm_km` virtual address randomization,
//! [`RandomizedKvaArena`] manages a contiguous page-aligned virtual address
//! window and selects non-overlapping reservations using a caller-seeded
//! CSPRNG ([`KvaCsprng`] or any [`KvaRng`] implementation).
//!
//! ## Isolation model
//!
//! Every live reservation consists of three contiguous, overflow-free,
//! page-aligned sub-regions:
//!
//! ```text
//! [ leading guard (>= 1 page) | usable region (>= 1 page) | trailing guard (>= 1 page) ]
//! ```
//!
//! Active reservations are stored strictly sorted and pairwise disjoint on
//! their **total** span (`[lead_guard.start, trail_guard.end)`). Guard pages
//! are **not** shared between adjacent reservations: every allocation owns its
//! own distinct unmapped leading and trailing guard pages so freeing or
//! inspecting one allocation never weakens a neighbor's guard boundary.
//!
//! Consequently, at least two unmapped guard pages separate any two live
//! usable regions (at least `prev.trail_guard.pages + next.lead_guard.pages`).
//!
//! ## Randomization
//!
//! On each allocation request, the arena enumerates all free gaps capable of
//! holding the requested guards, usable length, and alignment. It selects one
//! valid gap uniformly at random and then selects a valid aligned slot within
//! that gap uniformly at random using unbiased rejection sampling. It only
//! returns a deterministic offset when literally one gap and one slot exist.
//!
//! ## Pure-safe design
//!
//! This module forbids `unsafe` code entirely and operates only on virtual
//! address metadata; mapping usable frames and leaving guard pages unmapped in
//! hardware page tables is performed by the caller (e.g. `moss-ostd` /
//! `ElyMalloc`).

#![forbid(unsafe_code)]

use crate::{PAGE_SIZE, address::VA, region::VirtMemoryRegion};
use alloc::vec::Vec;

/// RFC 8439 ChaCha20 constant words ("expand 32-byte k").
const CHACHA20_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Randomness source used by [`RandomizedKvaArena`] to select free gaps and
/// aligned offsets.
///
/// Production callers must supply a CSPRNG seeded from hardware entropy
/// (for example [`KvaCsprng`] seeded from `RDSEED`/`RNDR`).
pub trait KvaRng {
    /// Returns the next uniformly distributed 64-bit value.
    fn next_u64(&mut self) -> u64;

    /// Returns a uniformly distributed value in `0..upper_exclusive` using
    /// unbiased rejection sampling.
    ///
    /// # Panics
    ///
    /// Panics if `upper_exclusive == 0`.
    fn gen_range(&mut self, upper_exclusive: usize) -> usize {
        assert!(upper_exclusive > 0, "upper_exclusive must be non-zero");
        if upper_exclusive == 1 {
            return 0;
        }
        let upper = upper_exclusive as u64;
        // Reject values in the incomplete top bucket so every remainder in
        // 0..upper occurs equally often.
        let threshold = upper.wrapping_neg() % upper;
        loop {
            let v = self.next_u64();
            if v >= threshold {
                return (v % upper) as usize;
            }
        }
    }
}

/// Pure-safe `no_std` RFC 8439 ChaCha20 stream generator seeded from 32 bytes.
///
/// Given a cryptographically strong 32-byte seed, the output stream is a
/// CSPRNG suitable for KVA placement randomization. Callers are responsible for
/// obtaining unpredictable seed material (and reseeding from hardware entropy
/// when available).
#[derive(Clone, Debug)]
pub struct KvaCsprng {
    key: [u32; 8],
    nonce: [u32; 3],
    counter: u32,
    buf: [u8; 64],
    pos: usize,
}

impl KvaCsprng {
    /// Creates a new generator from a 32-byte seed and an all-zero 12-byte nonce.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self::from_seed_and_nonce(seed, [0u8; 12])
    }

    /// Creates a new generator from a 32-byte seed and a domain-separating
    /// 12-byte nonce.
    #[must_use]
    pub fn from_seed_and_nonce(seed: [u8; 32], nonce: [u8; 12]) -> Self {
        Self {
            key: decode_key(&seed),
            nonce: decode_nonce(&nonce),
            counter: 0,
            buf: [0u8; 64],
            pos: 64,
        }
    }

    /// Reseeds the generator with fresh 32-byte entropy and resets the block
    /// counter and nonce to zero.
    pub fn reseed(&mut self, seed: [u8; 32]) {
        self.reseed_with_nonce(seed, [0u8; 12]);
    }

    /// Reseeds the generator with fresh 32-byte entropy and a 12-byte nonce.
    pub fn reseed_with_nonce(&mut self, seed: [u8; 32], nonce: [u8; 12]) {
        self.key = decode_key(&seed);
        self.nonce = decode_nonce(&nonce);
        self.counter = 0;
        self.buf = [0u8; 64];
        self.pos = 64;
    }

    /// Produces a single 64-byte RFC 8439 ChaCha20 keystream block for the
    /// current key, counter, and nonce.
    fn refill(&mut self) {
        self.buf = chacha20_block(&self.key, self.counter, &self.nonce);
        self.pos = 0;
        let (next_ctr, carry) = self.counter.overflowing_add(1);
        self.counter = next_ctr;
        if carry {
            // Extend effective period beyond 2^32 blocks (256 GiB) without panic.
            let (n0, c0) = self.nonce[0].overflowing_add(1);
            self.nonce[0] = n0;
            if c0 {
                let (n1, c1) = self.nonce[1].overflowing_add(1);
                self.nonce[1] = n1;
                if c1 {
                    self.nonce[2] = self.nonce[2].wrapping_add(1);
                }
            }
        }
    }
}

impl KvaRng for KvaCsprng {
    fn next_u64(&mut self) -> u64 {
        if self.pos + 8 > self.buf.len() {
            self.refill();
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
        self.pos += 8;
        u64::from_le_bytes(bytes)
    }
}

fn decode_key(seed: &[u8; 32]) -> [u32; 8] {
    let mut words = [0u32; 8];
    let mut i = 0;
    while i < 8 {
        let base = i * 4;
        words[i] = u32::from_le_bytes([seed[base], seed[base + 1], seed[base + 2], seed[base + 3]]);
        i += 1;
    }
    words
}

fn decode_nonce(nonce: &[u8; 12]) -> [u32; 3] {
    [
        u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
        u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
        u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]),
    ]
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_block(key: &[u32; 8], counter: u32, nonce: &[u32; 3]) -> [u8; 64] {
    let initial: [u32; 16] = [
        CHACHA20_CONSTANTS[0],
        CHACHA20_CONSTANTS[1],
        CHACHA20_CONSTANTS[2],
        CHACHA20_CONSTANTS[3],
        key[0],
        key[1],
        key[2],
        key[3],
        key[4],
        key[5],
        key[6],
        key[7],
        counter,
        nonce[0],
        nonce[1],
        nonce[2],
    ];
    let mut working = initial;

    let mut round = 0;
    while round < 10 {
        // Column rounds.
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds.
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
        round += 1;
    }

    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 16 {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        let base = i * 4;
        out[base..base + 4].copy_from_slice(&word);
        i += 1;
    }
    out
}

/// Typed classification of a randomized kernel virtual address reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KvaClass {
    /// Dynamic kernel heap backing mappings (`ElyMalloc` / vmalloc).
    Heap,
    /// Kernel task or interrupt stacks.
    KernelStack,
    /// Subsystem virtual mappings (MMIO windows, DMA bounce buffers, IPC rings).
    SubsystemMapping,
}

/// Mandatory unmapped guard-page policy attached to every reservation.
///
/// Zero leading or trailing guard pages cannot be constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GuardPolicy {
    leading_pages: usize,
    trailing_pages: usize,
}

impl GuardPolicy {
    /// Creates a guard policy with strictly positive leading and trailing page
    /// counts.
    ///
    /// Returns [`KvaError::ZeroGuardPages`] if either count is zero.
    pub const fn new(leading_pages: usize, trailing_pages: usize) -> Result<Self, KvaError> {
        if leading_pages == 0 || trailing_pages == 0 {
            return Err(KvaError::ZeroGuardPages);
        }
        Ok(Self {
            leading_pages,
            trailing_pages,
        })
    }

    /// Returns the default mandatory guard policy for `class`.
    ///
    /// All classes enforce at least 1 leading page and 1 trailing page.
    /// [`KvaClass::KernelStack`] defaults to 2 leading guard pages to provide
    /// extra headroom below downward-growing stacks.
    #[must_use]
    pub const fn default_for(class: KvaClass) -> Self {
        match class {
            KvaClass::Heap => Self {
                leading_pages: 1,
                trailing_pages: 1,
            },
            KvaClass::KernelStack => Self {
                leading_pages: 2,
                trailing_pages: 1,
            },
            KvaClass::SubsystemMapping => Self {
                leading_pages: 1,
                trailing_pages: 1,
            },
        }
    }

    /// Returns the number of mandatory unmapped leading guard pages (`>= 1`).
    #[must_use]
    pub const fn leading_pages(self) -> usize {
        self.leading_pages
    }

    /// Returns the number of mandatory unmapped trailing guard pages (`>= 1`).
    #[must_use]
    pub const fn trailing_pages(self) -> usize {
        self.trailing_pages
    }
}

/// Errors returned by [`RandomizedKvaArena`] and [`GuardPolicy`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvaError {
    /// Arena base is null or unaligned, size is zero or unaligned, or
    /// `base + size` overflows `usize`.
    InvalidArenaBounds,
    /// Requested usable length is zero or overflows when rounded up to pages.
    InvalidLength,
    /// Requested alignment is zero or not a power of two.
    InvalidAlignment,
    /// Guard policy requested zero leading or trailing guard pages.
    ZeroGuardPages,
    /// Address or size arithmetic overflowed `usize`.
    Overflow,
    /// No free gap in the arena can satisfy the request with its guards and alignment.
    OutOfVirtualSpace,
    /// Supplied address is not page-aligned.
    UnalignedAddress,
    /// Supplied address does not match the usable base of any live reservation
    /// (unknown, interior, guard-page, or already-freed address).
    InvalidFreeAddress,
}

/// A live virtual address reservation including its mandatory unmapped leading
/// and trailing guard pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvaReservation {
    class: KvaClass,
    lead_guard: VirtMemoryRegion,
    usable: VirtMemoryRegion,
    trail_guard: VirtMemoryRegion,
    align: usize,
}

impl KvaReservation {
    /// Returns the allocation class of this reservation.
    #[must_use]
    pub const fn class(self) -> KvaClass {
        self.class
    }

    /// Returns the unmapped leading guard region immediately before `usable`.
    #[must_use]
    pub const fn lead_guard(self) -> VirtMemoryRegion {
        self.lead_guard
    }

    /// Returns the usable virtual address region intended to be mapped.
    #[must_use]
    pub const fn usable(self) -> VirtMemoryRegion {
        self.usable
    }

    /// Returns the starting virtual address of the usable region.
    #[must_use]
    pub const fn usable_base(self) -> VA {
        self.usable.start_address()
    }

    /// Returns the unmapped trailing guard region immediately after `usable`.
    #[must_use]
    pub const fn trail_guard(self) -> VirtMemoryRegion {
        self.trail_guard
    }

    /// Returns the combined region spanning leading guard, usable area, and
    /// trailing guard.
    #[must_use]
    pub const fn total_region(self) -> VirtMemoryRegion {
        VirtMemoryRegion::new(
            self.lead_guard.start_address(),
            self.lead_guard.size() + self.usable.size() + self.trail_guard.size(),
        )
    }

    /// Returns the inclusive start address of the leading guard region.
    #[must_use]
    pub const fn total_start(self) -> usize {
        self.lead_guard.start_address().value()
    }

    /// Returns the exclusive end address of the trailing guard region.
    #[must_use]
    pub const fn total_end(self) -> usize {
        self.trail_guard.end_address().value()
    }

    /// Returns the effective alignment enforced on `usable_base` (`>= PAGE_SIZE`).
    #[must_use]
    pub const fn align(self) -> usize {
        self.align
    }
}

/// Candidate free gap that can fit at least one valid aligned reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GapCandidate {
    /// Insertion index into `reservations` that maintains sorted order.
    insert_idx: usize,
    /// First valid `effective_align`-aligned usable start address inside the gap.
    first_usable: usize,
    /// Number of valid `effective_align`-aligned positions inside the gap (`>= 1`).
    num_slots: usize,
}

/// Validated, overflow-free byte sizes and effective alignment for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedLayout {
    lead_bytes: usize,
    usable_bytes: usize,
    trail_bytes: usize,
    effective_align: usize,
}

/// Computes the page-aligned usable length and guard byte lengths, checking for
/// overflow and invalid parameters.
fn resolve_layout(
    len: usize,
    align: usize,
    policy: GuardPolicy,
) -> Result<ResolvedLayout, KvaError> {
    if len == 0 {
        return Err(KvaError::InvalidLength);
    }
    if align == 0 || !align.is_power_of_two() {
        return Err(KvaError::InvalidAlignment);
    }
    if policy.leading_pages == 0 || policy.trailing_pages == 0 {
        return Err(KvaError::ZeroGuardPages);
    }

    let page_mask = PAGE_SIZE - 1;
    let usable_bytes = len
        .checked_add(page_mask)
        .map(|v| v & !page_mask)
        .ok_or(KvaError::Overflow)?;
    if usable_bytes == 0 {
        return Err(KvaError::InvalidLength);
    }

    let lead_bytes = policy
        .leading_pages
        .checked_mul(PAGE_SIZE)
        .ok_or(KvaError::Overflow)?;
    let trail_bytes = policy
        .trailing_pages
        .checked_mul(PAGE_SIZE)
        .ok_or(KvaError::Overflow)?;

    // Ensure usable + trail + lead does not overflow `usize` even before inspecting gaps.
    let _ = usable_bytes
        .checked_add(trail_bytes)
        .and_then(|v| v.checked_add(lead_bytes))
        .ok_or(KvaError::Overflow)?;

    let effective_align = if align < PAGE_SIZE { PAGE_SIZE } else { align };

    Ok(ResolvedLayout {
        lead_bytes,
        usable_bytes,
        trail_bytes,
        effective_align,
    })
}

/// Binary-searches a strictly sorted reservation slice for an exact
/// `usable_base` match without `unsafe` slice intrinsics.
fn find_exact_idx(reservations: &[KvaReservation], target: usize) -> Option<usize> {
    let mut lo = 0usize;
    let mut hi = reservations.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let val = reservations[mid].usable_base().value();
        if val < target {
            lo = mid + 1;
        } else if val > target {
            hi = mid;
        } else {
            return Some(mid);
        }
    }
    None
}

/// Evaluates whether the free gap `[gap_start, gap_end)` can hold a reservation
/// described by `layout`.
///
/// Returns `(first_usable, num_slots)` where `num_slots >= 1` and every
/// `first_usable + k * effective_align` for `0 <= k < num_slots` is strictly
/// aligned, overflow-free, and keeps both guards completely within
/// `[gap_start, gap_end)`.
fn fit_gap(gap_start: usize, gap_end: usize, layout: ResolvedLayout) -> Option<(usize, usize)> {
    if gap_start >= gap_end
        || layout.lead_bytes < PAGE_SIZE
        || layout.usable_bytes < PAGE_SIZE
        || layout.trail_bytes < PAGE_SIZE
        || layout.effective_align < PAGE_SIZE
        || !layout.effective_align.is_power_of_two()
    {
        return None;
    }

    let min_usable = gap_start.checked_add(layout.lead_bytes)?;
    let rem = min_usable & (layout.effective_align - 1);
    let pad = if rem == 0 {
        0
    } else {
        layout.effective_align - rem
    };
    let first_usable = min_usable.checked_add(pad)?;
    let usable_plus_trail = layout.usable_bytes.checked_add(layout.trail_bytes)?;
    let first_end = first_usable.checked_add(usable_plus_trail)?;
    if first_end > gap_end {
        return None;
    }

    let slack = gap_end - first_end;
    let num_slots = (slack / layout.effective_align).checked_add(1)?;
    Some((first_usable, num_slots))
}

/// Builds a [`KvaReservation`] at slot `slot_idx` inside a validated gap.
///
/// Checks every intermediate sum and subtraction so invalid parameters cannot
/// wrap or panic.
fn build_reservation(
    class: KvaClass,
    first_usable: usize,
    num_slots: usize,
    slot_idx: usize,
    layout: ResolvedLayout,
) -> Option<KvaReservation> {
    if slot_idx >= num_slots
        || layout.lead_bytes < PAGE_SIZE
        || layout.usable_bytes < PAGE_SIZE
        || layout.trail_bytes < PAGE_SIZE
    {
        return None;
    }
    let offset = slot_idx.checked_mul(layout.effective_align)?;
    let usable_start = first_usable.checked_add(offset)?;
    let lead_start = usable_start.checked_sub(layout.lead_bytes)?;
    let usable_end = usable_start.checked_add(layout.usable_bytes)?;
    let _trail_end = usable_end.checked_add(layout.trail_bytes)?;

    Some(KvaReservation {
        class,
        lead_guard: VirtMemoryRegion::new(VA::from_value(lead_start), layout.lead_bytes),
        usable: VirtMemoryRegion::new(VA::from_value(usable_start), layout.usable_bytes),
        trail_guard: VirtMemoryRegion::new(VA::from_value(usable_end), layout.trail_bytes),
        align: layout.effective_align,
    })
}

/// Randomized virtual address arena with mandatory unmapped guard pages.
///
/// The arena maintains all active reservations sorted by total start address
/// and pairwise disjoint across their combined guard+usable spans.
#[derive(Debug, Clone)]
pub struct RandomizedKvaArena {
    arena_start: usize,
    arena_end: usize,
    reservations: Vec<KvaReservation>,
}

impl RandomizedKvaArena {
    /// Creates a new empty arena covering `[base, base + size)`.
    ///
    /// Rejects a null base, unaligned base or size, zero size, or overflowing
    /// `base + size`.
    pub fn new(base: VA, size: usize) -> Result<Self, KvaError> {
        let start = base.value();
        if start == 0 || size == 0 || !base.is_page_aligned() || (size & (PAGE_SIZE - 1)) != 0 {
            return Err(KvaError::InvalidArenaBounds);
        }
        let end = start
            .checked_add(size)
            .ok_or(KvaError::InvalidArenaBounds)?;
        Ok(Self {
            arena_start: start,
            arena_end: end,
            reservations: Vec::new(),
        })
    }

    /// Returns the total virtual address region managed by this arena.
    #[must_use]
    pub const fn arena_region(&self) -> VirtMemoryRegion {
        VirtMemoryRegion::new(
            VA::from_value(self.arena_start),
            self.arena_end - self.arena_start,
        )
    }

    /// Returns the number of live reservations currently tracked.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.reservations.len()
    }

    /// Returns the total number of leading and trailing guard pages enforced
    /// across all live reservations.
    #[must_use]
    pub fn active_guard_pages(&self) -> usize {
        self.reservations.iter().fold(0usize, |acc, r| {
            let lead = r.lead_guard.size() / PAGE_SIZE;
            let trail = r.trail_guard.size() / PAGE_SIZE;
            acc.saturating_add(lead).saturating_add(trail)
        })
    }

    /// Returns the total usable payload bytes held across all live reservations.
    #[must_use]
    pub fn active_payload_bytes(&self) -> usize {
        self.reservations
            .iter()
            .fold(0usize, |acc, r| acc.saturating_add(r.usable.size()))
    }

    /// Returns the sorted, non-overlapping slice of live reservations.
    #[must_use]
    pub fn reservations(&self) -> &[KvaReservation] {
        &self.reservations
    }

    /// Allocates a randomized virtual reservation using the default guard
    /// policy for `class`.
    ///
    /// `len` is rounded up to a multiple of `PAGE_SIZE`. `align` must be a
    /// power of two; values smaller than `PAGE_SIZE` are promoted to
    /// `PAGE_SIZE`.
    pub fn allocate<R: KvaRng + ?Sized>(
        &mut self,
        class: KvaClass,
        len: usize,
        align: usize,
        rng: &mut R,
    ) -> Result<KvaReservation, KvaError> {
        self.allocate_with_policy(class, len, align, GuardPolicy::default_for(class), rng)
    }

    /// Allocates a randomized virtual reservation using an explicit
    /// [`GuardPolicy`].
    ///
    /// Selects a valid free gap uniformly at random, then selects a valid
    /// aligned slot within that gap uniformly at random.
    pub fn allocate_with_policy<R: KvaRng + ?Sized>(
        &mut self,
        class: KvaClass,
        len: usize,
        align: usize,
        policy: GuardPolicy,
        rng: &mut R,
    ) -> Result<KvaReservation, KvaError> {
        let layout = resolve_layout(len, align, policy)?;

        let mut candidates = Vec::with_capacity(self.reservations.len() + 1);
        let mut cursor = self.arena_start;
        for (idx, res) in self.reservations.iter().enumerate() {
            let gap_end = res.total_start();
            if let Some((first_usable, num_slots)) = fit_gap(cursor, gap_end, layout) {
                candidates.push(GapCandidate {
                    insert_idx: idx,
                    first_usable,
                    num_slots,
                });
            }
            cursor = res.total_end();
        }
        if let Some((first_usable, num_slots)) = fit_gap(cursor, self.arena_end, layout) {
            candidates.push(GapCandidate {
                insert_idx: self.reservations.len(),
                first_usable,
                num_slots,
            });
        }

        if candidates.is_empty() {
            return Err(KvaError::OutOfVirtualSpace);
        }

        let gap = candidates[rng.gen_range(candidates.len())];
        let slot_idx = rng.gen_range(gap.num_slots);

        let reservation =
            build_reservation(class, gap.first_usable, gap.num_slots, slot_idx, layout)
                .ok_or(KvaError::Overflow)?;

        self.reservations.insert(gap.insert_idx, reservation);
        Ok(reservation)
    }

    /// Releases the live reservation whose usable region starts at
    /// `usable_base`.
    ///
    /// Returns [`KvaError::UnalignedAddress`] if `usable_base` is not
    /// page-aligned, or [`KvaError::InvalidFreeAddress`] if `usable_base` is
    /// unknown, already freed, inside a guard page, or points into the interior
    /// of a usable region.
    pub fn free(&mut self, usable_base: VA) -> Result<KvaReservation, KvaError> {
        if !usable_base.is_page_aligned() {
            return Err(KvaError::UnalignedAddress);
        }
        let target = usable_base.value();
        let idx = find_exact_idx(&self.reservations, target).ok_or(KvaError::InvalidFreeAddress)?;
        Ok(self.reservations.remove(idx))
    }

    /// Looks up a live reservation by its exact usable base address.
    #[must_use]
    pub fn find_by_usable_base(&self, usable_base: VA) -> Option<KvaReservation> {
        if !usable_base.is_page_aligned() {
            return None;
        }
        let target = usable_base.value();
        let idx = find_exact_idx(&self.reservations, target)?;
        Some(self.reservations[idx])
    }

    /// Returns `true` if `addr` lies inside any live reservation's usable region.
    #[must_use]
    pub fn is_mapped_usable(&self, addr: VA) -> bool {
        let a = addr.value();
        self.reservations
            .iter()
            .any(|r| a >= r.usable.start_address().value() && a < r.usable.end_address().value())
    }

    /// Returns `true` if `addr` lies inside any live reservation's leading or
    /// trailing guard region.
    #[must_use]
    pub fn is_guard_address(&self, addr: VA) -> bool {
        let a = addr.value();
        self.reservations.iter().any(|r| {
            let in_lead =
                a >= r.lead_guard.start_address().value() && a < r.lead_guard.end_address().value();
            let in_trail = a >= r.trail_guard.start_address().value()
                && a < r.trail_guard.end_address().value();
            in_lead || in_trail
        })
    }

    /// Verifies all structural invariants of the arena: bounds, page alignment,
    /// mandatory non-zero guards, contiguous sub-regions, strict sorting, and
    /// pairwise disjointness across total (guard + usable) spans.
    #[must_use]
    pub fn check_invariants(&self) -> bool {
        if self.arena_start == 0
            || self.arena_start >= self.arena_end
            || (self.arena_start & (PAGE_SIZE - 1)) != 0
            || (self.arena_end & (PAGE_SIZE - 1)) != 0
        {
            return false;
        }

        let mut prev_end = self.arena_start;
        for r in &self.reservations {
            let lead_start = r.lead_guard.start_address().value();
            let lead_size = r.lead_guard.size();
            let Some(lead_end) = lead_start.checked_add(lead_size) else {
                return false;
            };
            let usable_start = r.usable.start_address().value();
            let usable_size = r.usable.size();
            let Some(usable_end) = usable_start.checked_add(usable_size) else {
                return false;
            };
            let trail_start = r.trail_guard.start_address().value();
            let trail_size = r.trail_guard.size();
            let Some(trail_end) = trail_start.checked_add(trail_size) else {
                return false;
            };

            if lead_size < PAGE_SIZE || usable_size < PAGE_SIZE || trail_size < PAGE_SIZE {
                return false;
            }
            if (lead_start & (PAGE_SIZE - 1)) != 0
                || (lead_size & (PAGE_SIZE - 1)) != 0
                || (usable_start & (PAGE_SIZE - 1)) != 0
                || (usable_size & (PAGE_SIZE - 1)) != 0
                || (trail_start & (PAGE_SIZE - 1)) != 0
                || (trail_size & (PAGE_SIZE - 1)) != 0
            {
                return false;
            }
            if !r.align.is_power_of_two()
                || r.align < PAGE_SIZE
                || (usable_start & (r.align - 1)) != 0
            {
                return false;
            }
            if lead_end != usable_start || usable_end != trail_start {
                return false;
            }
            if lead_start < prev_end || trail_end > self.arena_end {
                return false;
            }
            prev_end = trail_end;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    struct FixedRng {
        values: Vec<u64>,
        idx: usize,
    }

    impl FixedRng {
        fn new(values: Vec<u64>) -> Self {
            Self { values, idx: 0 }
        }
    }

    impl KvaRng for FixedRng {
        fn next_u64(&mut self) -> u64 {
            let v = self.values[self.idx % self.values.len()];
            self.idx += 1;
            v
        }
    }

    const ARENA_BASE: usize = 0xffff_c000_0000_0000;

    #[test]
    fn chacha20_rfc8439_known_answer() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let block = chacha20_block(&decode_key(&key), 1, &decode_nonce(&nonce));
        assert_eq!(
            &block[0..16],
            &[
                0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
                0x71, 0xc4,
            ]
        );
        assert_eq!(
            &block[48..64],
            &[
                0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9, 0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50,
                0x3c, 0x4e,
            ]
        );
    }

    #[test]
    fn chacha20_stream_advances_without_repeating() {
        let mut rng = KvaCsprng::from_seed([0x42; 32]);
        let mut seen = Vec::new();
        for _ in 0..16 {
            let v = rng.next_u64();
            assert!(!seen.contains(&v));
            seen.push(v);
        }
    }

    #[test]
    fn guard_policy_rejects_zero() {
        assert_eq!(GuardPolicy::new(0, 1), Err(KvaError::ZeroGuardPages));
        assert_eq!(GuardPolicy::new(1, 0), Err(KvaError::ZeroGuardPages));
        assert_eq!(GuardPolicy::new(0, 0), Err(KvaError::ZeroGuardPages));

        let heap = GuardPolicy::default_for(KvaClass::Heap);
        assert!(heap.leading_pages() >= 1 && heap.trailing_pages() >= 1);
        let stack = GuardPolicy::default_for(KvaClass::KernelStack);
        assert!(stack.leading_pages() >= 2 && stack.trailing_pages() >= 1);
        let subsys = GuardPolicy::default_for(KvaClass::SubsystemMapping);
        assert!(subsys.leading_pages() >= 1 && subsys.trailing_pages() >= 1);
    }

    #[test]
    fn arena_new_validates_bounds() {
        assert_eq!(
            RandomizedKvaArena::new(VA::null(), 8 * PAGE_SIZE).unwrap_err(),
            KvaError::InvalidArenaBounds
        );
        assert_eq!(
            RandomizedKvaArena::new(VA::from_value(ARENA_BASE + 1), 8 * PAGE_SIZE).unwrap_err(),
            KvaError::InvalidArenaBounds
        );
        assert_eq!(
            RandomizedKvaArena::new(VA::from_value(ARENA_BASE), 0).unwrap_err(),
            KvaError::InvalidArenaBounds
        );
        assert_eq!(
            RandomizedKvaArena::new(VA::from_value(ARENA_BASE), PAGE_SIZE + 8).unwrap_err(),
            KvaError::InvalidArenaBounds
        );
        assert_eq!(
            RandomizedKvaArena::new(VA::from_value(usize::MAX - PAGE_SIZE + 1), 2 * PAGE_SIZE)
                .unwrap_err(),
            KvaError::InvalidArenaBounds
        );
    }

    #[test]
    fn allocate_validates_length_and_alignment() {
        let mut arena =
            RandomizedKvaArena::new(VA::from_value(ARENA_BASE), 16 * PAGE_SIZE).unwrap();
        let mut rng = KvaCsprng::from_seed([1; 32]);

        assert_eq!(
            arena.allocate(KvaClass::Heap, 0, PAGE_SIZE, &mut rng),
            Err(KvaError::InvalidLength)
        );
        assert_eq!(
            arena.allocate(KvaClass::Heap, usize::MAX, PAGE_SIZE, &mut rng),
            Err(KvaError::Overflow)
        );
        assert_eq!(
            arena.allocate(KvaClass::Heap, PAGE_SIZE, 0, &mut rng),
            Err(KvaError::InvalidAlignment)
        );
        assert_eq!(
            arena.allocate(KvaClass::Heap, PAGE_SIZE, 3 * PAGE_SIZE, &mut rng),
            Err(KvaError::InvalidAlignment)
        );

        let policy_huge = GuardPolicy::new(usize::MAX, 1).unwrap();
        assert_eq!(
            arena.allocate_with_policy(KvaClass::Heap, PAGE_SIZE, PAGE_SIZE, policy_huge, &mut rng),
            Err(KvaError::Overflow)
        );
    }

    #[test]
    fn mandatory_guards_alignment_and_non_overlap() {
        let mut arena =
            RandomizedKvaArena::new(VA::from_value(ARENA_BASE), 128 * PAGE_SIZE).unwrap();
        let mut rng = KvaCsprng::from_seed([0x5a; 32]);

        let classes = [
            (KvaClass::Heap, 1usize, PAGE_SIZE),
            (KvaClass::KernelStack, 4 * PAGE_SIZE, 2 * PAGE_SIZE),
            (
                KvaClass::SubsystemMapping,
                2 * PAGE_SIZE + 17,
                4 * PAGE_SIZE,
            ),
            (KvaClass::Heap, 3 * PAGE_SIZE, 16), // sub-page align promoted to PAGE_SIZE
        ];

        let mut live = Vec::new();
        for (class, len, align) in classes {
            let res = arena.allocate(class, len, align, &mut rng).unwrap();
            let expected_align = align.max(PAGE_SIZE);
            assert_eq!(res.class(), class);
            assert_eq!(res.align(), expected_align);
            assert_eq!(res.usable_base().value() % expected_align, 0);
            assert!(res.lead_guard().size() >= PAGE_SIZE);
            assert!(res.trail_guard().size() >= PAGE_SIZE);
            assert_eq!(res.lead_guard().end_address(), res.usable().start_address());
            assert_eq!(
                res.usable().end_address(),
                res.trail_guard().start_address()
            );
            assert!(arena.is_mapped_usable(res.usable_base()));
            assert!(arena.is_guard_address(res.lead_guard().start_address()));
            assert!(arena.is_guard_address(res.trail_guard().start_address()));
            assert!(!arena.is_mapped_usable(res.lead_guard().start_address()));
            assert!(!arena.is_mapped_usable(res.trail_guard().start_address()));
            live.push(res);
        }

        // Verify pairwise disjointness across all reservations and guard isolation.
        for i in 0..live.len() {
            for j in (i + 1)..live.len() {
                assert!(!live[i].total_region().overlaps(live[j].total_region()));
                assert!(!live[i].usable().overlaps(live[j].lead_guard()));
                assert!(!live[i].usable().overlaps(live[j].trail_guard()));
                assert!(!live[j].usable().overlaps(live[i].lead_guard()));
                assert!(!live[j].usable().overlaps(live[i].trail_guard()));
            }
        }
        assert!(arena.check_invariants());
    }

    #[test]
    fn free_rejects_bad_addresses_and_enables_reuse() {
        let mut arena =
            RandomizedKvaArena::new(VA::from_value(ARENA_BASE), 16 * PAGE_SIZE).unwrap();
        let mut rng = KvaCsprng::from_seed([0x99; 32]);

        let a = arena
            .allocate(KvaClass::Heap, 2 * PAGE_SIZE, PAGE_SIZE, &mut rng)
            .unwrap();
        let b = arena
            .allocate(KvaClass::SubsystemMapping, PAGE_SIZE, PAGE_SIZE, &mut rng)
            .unwrap();

        // Bad free targets must fail without altering state.
        assert_eq!(
            arena.free(VA::from_value(a.usable_base().value() + 1)),
            Err(KvaError::UnalignedAddress)
        );
        assert_eq!(
            arena.free(VA::from_value(a.usable_base().value() + PAGE_SIZE)),
            Err(KvaError::InvalidFreeAddress)
        );
        assert_eq!(
            arena.free(a.lead_guard().start_address()),
            Err(KvaError::InvalidFreeAddress)
        );
        assert_eq!(
            arena.free(a.trail_guard().start_address()),
            Err(KvaError::InvalidFreeAddress)
        );
        assert_eq!(
            arena.free(VA::from_value(ARENA_BASE + 100 * PAGE_SIZE)),
            Err(KvaError::InvalidFreeAddress)
        );
        assert_eq!(arena.active_count(), 2);

        // Exact free succeeds; double-free fails.
        let freed = arena.free(a.usable_base()).unwrap();
        assert_eq!(freed, a);
        assert_eq!(arena.active_count(), 1);
        assert_eq!(
            arena.free(a.usable_base()),
            Err(KvaError::InvalidFreeAddress)
        );
        assert!(arena.find_by_usable_base(a.usable_base()).is_none());
        assert_eq!(arena.find_by_usable_base(b.usable_base()), Some(b));
        assert!(arena.check_invariants());

        // Freed space can be reused with full guards preserved.
        let c = arena
            .allocate(KvaClass::Heap, 2 * PAGE_SIZE, PAGE_SIZE, &mut rng)
            .unwrap();
        assert!(!c.total_region().overlaps(b.total_region()));
        assert!(arena.check_invariants());

        arena.free(b.usable_base()).unwrap();
        arena.free(c.usable_base()).unwrap();
        assert_eq!(arena.active_count(), 0);
        assert!(arena.check_invariants());
    }

    #[test]
    fn single_slot_exact_fit_and_exhaustion() {
        // Exact room for 1 leading guard + 2 usable pages + 1 trailing guard = 4 pages.
        let mut arena = RandomizedKvaArena::new(VA::from_value(ARENA_BASE), 4 * PAGE_SIZE).unwrap();
        let mut rng = FixedRng::new(vec![0]);

        let res = arena
            .allocate(KvaClass::Heap, 2 * PAGE_SIZE, PAGE_SIZE, &mut rng)
            .unwrap();
        assert_eq!(res.lead_guard().start_address().value(), ARENA_BASE);
        assert_eq!(res.usable_base().value(), ARENA_BASE + PAGE_SIZE);
        assert_eq!(
            res.trail_guard().start_address().value(),
            ARENA_BASE + 3 * PAGE_SIZE
        );
        assert_eq!(res.total_end(), ARENA_BASE + 4 * PAGE_SIZE);
        assert_eq!(
            arena.allocate(KvaClass::Heap, PAGE_SIZE, PAGE_SIZE, &mut rng),
            Err(KvaError::OutOfVirtualSpace)
        );
        assert!(arena.check_invariants());
    }

    #[test]
    fn adjacent_allocations_keep_distinct_guard_pages() {
        // Space for two 1-page Heap allocations (each needs 3 pages = 6 total).
        let mut arena = RandomizedKvaArena::new(VA::from_value(ARENA_BASE), 6 * PAGE_SIZE).unwrap();
        let mut rng = FixedRng::new(vec![0]);

        let first = arena
            .allocate(KvaClass::Heap, PAGE_SIZE, PAGE_SIZE, &mut rng)
            .unwrap();
        let second = arena
            .allocate(KvaClass::Heap, PAGE_SIZE, PAGE_SIZE, &mut rng)
            .unwrap();

        let (lo, hi) = if first.total_start() < second.total_start() {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!(
            lo.trail_guard().end_address(),
            hi.lead_guard().start_address()
        );
        // At least 2 distinct unmapped guard pages separate the usable regions.
        let gap = hi.usable_base().value() - lo.usable().end_address().value();
        assert!(gap >= 2 * PAGE_SIZE);
        assert!(arena.check_invariants());
    }

    #[test]
    fn different_seeds_produce_distinct_non_monotonic_sequences() {
        const COUNT: usize = 24;
        let run = |seed: [u8; 32]| -> Vec<usize> {
            let mut arena =
                RandomizedKvaArena::new(VA::from_value(ARENA_BASE), 512 * PAGE_SIZE).unwrap();
            let mut rng = KvaCsprng::from_seed(seed);
            let mut addrs = Vec::with_capacity(COUNT);
            for _ in 0..COUNT {
                let res = arena
                    .allocate(KvaClass::Heap, PAGE_SIZE, PAGE_SIZE, &mut rng)
                    .unwrap();
                addrs.push(res.usable_base().value());
            }
            assert!(arena.check_invariants());
            addrs
        };

        let seq_a = run([0x11; 32]);
        let seq_b = run([0x22; 32]);

        assert_ne!(seq_a, seq_b);

        for seq in [&seq_a, &seq_b] {
            let ascending = seq.windows(2).all(|w| w[0] < w[1]);
            let descending = seq.windows(2).all(|w| w[0] > w[1]);
            assert!(
                !ascending && !descending,
                "placement sequence must not be monotonic: {seq:?}"
            );
        }

        // At least the vast majority of positions should differ across seeds.
        let diffs = seq_a
            .iter()
            .zip(seq_b.iter())
            .filter(|(a, b)| a != b)
            .count();
        assert!(
            diffs >= COUNT / 2,
            "expected high divergence, got {diffs}/{COUNT}"
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_guard_policy_rejects_zero() {
        let lead: usize = kani::any();
        let trail: usize = kani::any();
        match GuardPolicy::new(lead, trail) {
            Ok(p) => {
                assert!(lead >= 1 && trail >= 1);
                assert_eq!(p.leading_pages(), lead);
                assert_eq!(p.trailing_pages(), trail);
            }
            Err(KvaError::ZeroGuardPages) => {
                assert!(lead == 0 || trail == 0);
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn verify_arena_new_rejects_invalid_bounds() {
        let base: usize = kani::any();
        let size: usize = kani::any();
        match RandomizedKvaArena::new(VA::from_value(base), size) {
            Ok(arena) => {
                assert!(base != 0 && size != 0);
                assert!(base % PAGE_SIZE == 0);
                assert!(size % PAGE_SIZE == 0);
                assert!(base.checked_add(size).is_some());
                assert_eq!(arena.active_count(), 0);
                assert_eq!(arena.arena_region().start_address().value(), base);
                assert_eq!(arena.arena_region().size(), size);
            }
            Err(KvaError::InvalidArenaBounds) => {
                let invalid = base == 0
                    || size == 0
                    || (base & (PAGE_SIZE - 1)) != 0
                    || (size & (PAGE_SIZE - 1)) != 0
                    || base.checked_add(size).is_none();
                assert!(invalid);
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn verify_slot_layout_overflow_free_and_guarded() {
        let gap_page: usize = kani::any();
        let gap_pages: usize = kani::any();
        let lead_pages: usize = (kani::any::<u8>() as usize) % 4 + 1;
        let usable_pages: usize = (kani::any::<u8>() as usize) % 4 + 1;
        let trail_pages: usize = (kani::any::<u8>() as usize) % 4 + 1;
        let align_shift: usize = (kani::any::<u8>() as usize) % 3;
        let slot_pick: usize = kani::any::<u8>() as usize;

        let gap_start = match gap_page.checked_mul(PAGE_SIZE) {
            Some(v) => v,
            None => return,
        };
        let gap_len = match gap_pages.checked_mul(PAGE_SIZE) {
            Some(v) => v,
            None => return,
        };
        let gap_end = match gap_start.checked_add(gap_len) {
            Some(v) => v,
            None => return,
        };

        let layout = ResolvedLayout {
            lead_bytes: lead_pages * PAGE_SIZE,
            usable_bytes: usable_pages * PAGE_SIZE,
            trail_bytes: trail_pages * PAGE_SIZE,
            effective_align: PAGE_SIZE << align_shift,
        };

        if let Some((first_usable, num_slots)) = fit_gap(gap_start, gap_end, layout) {
            assert!(num_slots >= 1);
            let slot_idx = slot_pick % num_slots;
            let res = build_reservation(KvaClass::Heap, first_usable, num_slots, slot_idx, layout)
                .expect("validated gap slot must construct without overflow");

            assert!(res.lead_guard().size() >= PAGE_SIZE);
            assert!(res.usable().size() >= PAGE_SIZE);
            assert!(res.trail_guard().size() >= PAGE_SIZE);
            assert_eq!(res.lead_guard().end_address(), res.usable().start_address());
            assert_eq!(
                res.usable().end_address(),
                res.trail_guard().start_address()
            );
            assert_eq!(res.usable_base().value() % layout.effective_align, 0);
            assert_eq!(res.usable_base().value() % PAGE_SIZE, 0);
            assert!(res.total_start() >= gap_start);
            assert!(res.total_end() <= gap_end);
            assert_eq!(
                res.total_end() - res.total_start(),
                layout.lead_bytes + layout.usable_bytes + layout.trail_bytes
            );
        }
    }

    #[kani::proof]
    fn verify_two_allocs_disjoint_and_guard_isolated() {
        let base = 0xffff_c000_0000_0000usize;
        let arena_end = base + 12 * PAGE_SIZE;
        let layout_a = ResolvedLayout {
            lead_bytes: PAGE_SIZE,
            usable_bytes: PAGE_SIZE,
            trail_bytes: PAGE_SIZE,
            effective_align: PAGE_SIZE,
        };
        let layout_b = ResolvedLayout {
            lead_bytes: 2 * PAGE_SIZE,
            usable_bytes: PAGE_SIZE,
            trail_bytes: PAGE_SIZE,
            effective_align: PAGE_SIZE,
        };

        // Place `a` anywhere inside [base, arena_end) using a symbolic slot.
        let (first_a, slots_a) = fit_gap(base, arena_end, layout_a).unwrap();
        let slot_a = (kani::any::<u8>() as usize) % slots_a;
        let a = build_reservation(KvaClass::Heap, first_a, slots_a, slot_a, layout_a).unwrap();

        // Pick whichever remaining gap around `a` fits `b`.
        let b = if let Some((first_b, slots_b)) = fit_gap(base, a.total_start(), layout_b) {
            let slot_b = (kani::any::<u8>() as usize) % slots_b;
            build_reservation(KvaClass::KernelStack, first_b, slots_b, slot_b, layout_b).unwrap()
        } else {
            let (first_b, slots_b) = fit_gap(a.total_end(), arena_end, layout_b).unwrap();
            let slot_b = (kani::any::<u8>() as usize) % slots_b;
            build_reservation(KvaClass::KernelStack, first_b, slots_b, slot_b, layout_b).unwrap()
        };

        // Pairwise total-span disjointness and full guard isolation.
        assert!(!a.total_region().overlaps(b.total_region()));
        assert!(!a.usable().overlaps(b.lead_guard()));
        assert!(!a.usable().overlaps(b.trail_guard()));
        assert!(!b.usable().overlaps(a.lead_guard()));
        assert!(!b.usable().overlaps(a.trail_guard()));

        let (lo, hi) = if a.total_start() < b.total_start() {
            (a, b)
        } else {
            (b, a)
        };
        assert!(lo.total_end() <= hi.total_start());
        let sep = hi.usable_base().value() - lo.usable().end_address().value();
        assert!(sep >= 2 * PAGE_SIZE);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn verify_free_rejects_bad_and_double_free() {
        let base = 0xffff_c000_0000_0000usize;
        let layout = ResolvedLayout {
            lead_bytes: PAGE_SIZE,
            usable_bytes: 2 * PAGE_SIZE,
            trail_bytes: PAGE_SIZE,
            effective_align: PAGE_SIZE,
        };
        let a = build_reservation(KvaClass::Heap, base + PAGE_SIZE, 1, 0, layout).unwrap();
        let b =
            build_reservation(KvaClass::KernelStack, base + 5 * PAGE_SIZE, 1, 0, layout).unwrap();
        let live = [a, b];

        // For ANY 64-bit target address, exact lookup matches only the exact
        // usable base of a live reservation (never guards, interiors, or unknown).
        let target: usize = kani::any();
        match find_exact_idx(&live, target) {
            Some(0) => assert_eq!(target, a.usable_base().value()),
            Some(1) => assert_eq!(target, b.usable_base().value()),
            Some(_) => unreachable!(),
            None => {
                assert_ne!(target, a.usable_base().value());
                assert_ne!(target, b.usable_base().value());
            }
        }

        // After removing `a`, looking up `a` again (double-free) returns None,
        // while `b` remains uniquely addressable.
        let remaining = [b];
        assert_eq!(find_exact_idx(&remaining, a.usable_base().value()), None);
        assert_eq!(find_exact_idx(&remaining, b.usable_base().value()), Some(0));
    }

    #[kani::proof]
    fn verify_guard_page_and_payload_accounting() {
        let lead_pages = (kani::any::<u8>() as usize).clamp(1, 8);
        let trail_pages = (kani::any::<u8>() as usize).clamp(1, 8);
        let usable_pages = (kani::any::<u8>() as usize).clamp(1, 16);
        let base = 0xffff_c000_0000_0000usize;
        let layout = ResolvedLayout {
            lead_bytes: lead_pages * PAGE_SIZE,
            usable_bytes: usable_pages * PAGE_SIZE,
            trail_bytes: trail_pages * PAGE_SIZE,
            effective_align: PAGE_SIZE,
        };
        let res = build_reservation(
            KvaClass::KernelStack,
            base + layout.lead_bytes,
            1,
            0,
            layout,
        )
        .unwrap();
        let arena = RandomizedKvaArena {
            arena_start: base,
            arena_end: res.total_end(),
            reservations: alloc::vec![res],
        };
        assert_eq!(arena.active_count(), 1);
        assert_eq!(arena.active_guard_pages(), lead_pages + trail_pages);
        assert_eq!(arena.active_payload_bytes(), usable_pages * PAGE_SIZE);
        assert!(arena.check_invariants());
    }
}
