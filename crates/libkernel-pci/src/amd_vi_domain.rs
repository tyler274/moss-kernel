//! AMD-Vi protection-domain ownership: which isolated domain IDs are live and
//! which PCIe requester IDs are bound to them.
//!
//! The kernel driver consults a [`DomainRegistry`] before every Device Table
//! write, so a device is never bound to two domains at once, a domain ID is
//! never handed out again while a device still points at it, and released IDs
//! are recycled instead of leaked.

use crate::amd_vi::MAX_DOMAIN_ID;

/// First domain ID for isolated domains; ID `1` is the boot passthrough domain.
pub const FIRST_ISOLATED_DOMAIN_ID: u16 = 2;

const ID_WORDS: usize = (MAX_DOMAIN_ID as usize / 64) + 1;

/// Why a registry operation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainError {
    /// Every isolated domain ID is in use.
    Exhausted,
    /// The domain ID is out of range or not currently allocated.
    UnknownDomain(u16),
    /// The device is already bound to `domain`.
    DeviceBound {
        /// Requester ID of the device.
        devid: u16,
        /// Domain the device is currently bound to.
        domain: u16,
    },
    /// The device is not bound to the domain named in the request.
    NotBound(u16),
    /// The domain still has devices attached.
    DomainBusy {
        /// Domain that was asked to be released.
        domain: u16,
        /// Number of devices still bound to it.
        attached: usize,
    },
    /// The binding table has no free slot.
    BindingTableFull,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    devid: u16,
    domain: u16,
}

/// Allocation state of isolated domain IDs plus up to `N` device bindings.
#[derive(Clone, Debug)]
pub struct DomainRegistry<const N: usize> {
    allocated: [u64; ID_WORDS],
    bindings: [Option<Binding>; N],
}

impl<const N: usize> Default for DomainRegistry<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Bits of allocation word `word` that correspond to isolated domain IDs.
const fn word_mask(word: usize) -> u64 {
    let lo = (word * 64) as u32;
    let hi = lo + 63;
    let first = FIRST_ISOLATED_DOMAIN_ID as u32;
    let last = MAX_DOMAIN_ID as u32;
    if hi < first || lo > last {
        return 0;
    }
    let start = first.saturating_sub(lo);
    let end = if last < hi { last - lo } else { 63 };
    (u64::MAX >> (63 - end)) & (u64::MAX << start)
}

impl<const N: usize> DomainRegistry<N> {
    /// An empty registry: no domains allocated and no devices bound.
    pub const fn new() -> Self {
        Self {
            allocated: [0; ID_WORDS],
            bindings: [None; N],
        }
    }

    const fn is_isolated_id(domain: u16) -> bool {
        domain >= FIRST_ISOLATED_DOMAIN_ID && domain <= MAX_DOMAIN_ID
    }

    /// `true` if `domain` is a currently allocated isolated domain ID.
    pub const fn is_allocated(&self, domain: u16) -> bool {
        Self::is_isolated_id(domain)
            && self.allocated[domain as usize / 64] & (1 << (domain % 64)) != 0
    }

    /// Allocates the lowest free isolated domain ID.
    pub fn alloc(&mut self) -> Result<u16, DomainError> {
        for (word, bits) in self.allocated.iter_mut().enumerate() {
            let free = !*bits & word_mask(word);
            if free != 0 {
                let bit = free.trailing_zeros();
                *bits |= 1 << bit;
                return Ok((word as u32 * 64 + bit) as u16);
            }
        }
        Err(DomainError::Exhausted)
    }

    /// Releases `domain` so its ID can be reused. Refused while any device is
    /// still bound to it.
    pub fn release(&mut self, domain: u16) -> Result<(), DomainError> {
        if !self.is_allocated(domain) {
            return Err(DomainError::UnknownDomain(domain));
        }
        let attached = self.attached(domain);
        if attached != 0 {
            return Err(DomainError::DomainBusy { domain, attached });
        }
        self.allocated[domain as usize / 64] &= !(1 << (domain % 64));
        Ok(())
    }

    /// Records that requester `devid` now translates through `domain`.
    /// Refused if the domain is not allocated or the device is bound anywhere.
    pub fn bind(&mut self, devid: u16, domain: u16) -> Result<(), DomainError> {
        if !self.is_allocated(domain) {
            return Err(DomainError::UnknownDomain(domain));
        }
        if let Some(existing) = self.bound_domain(devid) {
            return Err(DomainError::DeviceBound {
                devid,
                domain: existing,
            });
        }
        let slot = self
            .bindings
            .iter_mut()
            .find(|b| b.is_none())
            .ok_or(DomainError::BindingTableFull)?;
        *slot = Some(Binding { devid, domain });
        Ok(())
    }

    /// Removes the binding of `devid` to `domain`.
    pub fn unbind(&mut self, devid: u16, domain: u16) -> Result<(), DomainError> {
        let slot = self
            .bindings
            .iter_mut()
            .find(|b| *b == &Some(Binding { devid, domain }))
            .ok_or(DomainError::NotBound(devid))?;
        *slot = None;
        Ok(())
    }

    /// Domain that `devid` is bound to, if any.
    pub fn bound_domain(&self, devid: u16) -> Option<u16> {
        self.bindings
            .iter()
            .flatten()
            .find(|b| b.devid == devid)
            .map(|b| b.domain)
    }

    /// Number of devices bound to `domain`.
    pub fn attached(&self, domain: u16) -> usize {
        self.bindings
            .iter()
            .flatten()
            .filter(|b| b.domain == domain)
            .count()
    }

    /// Some device bound to `domain`, used to detach them one at a time.
    pub fn any_device_of(&self, domain: u16) -> Option<u16> {
        self.bindings
            .iter()
            .flatten()
            .find(|b| b.domain == domain)
            .map(|b| b.devid)
    }

    /// Every binding names an allocated domain, no device is bound twice, and
    /// no ID outside the isolated range is marked allocated.
    pub fn invariant_holds(&self) -> bool {
        let ids_in_range = self
            .allocated
            .iter()
            .enumerate()
            .all(|(w, bits)| bits & !word_mask(w) == 0);
        let bindings_valid = self.bindings.iter().enumerate().all(|(i, b)| match b {
            None => true,
            Some(b) => {
                self.is_allocated(b.domain)
                    && self.bindings[i + 1..]
                        .iter()
                        .flatten()
                        .all(|o| o.devid != b.devid)
            }
        });
        ids_in_range && bindings_valid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_returns_lowest_free_isolated_id_and_recycles() {
        let mut r = DomainRegistry::<4>::new();
        assert_eq!(r.alloc(), Ok(2));
        assert_eq!(r.alloc(), Ok(3));
        assert_eq!(r.alloc(), Ok(4));
        r.release(3).unwrap();
        assert!(!r.is_allocated(3));
        assert_eq!(r.alloc(), Ok(3));
        assert!(r.invariant_holds());
    }

    #[test]
    fn alloc_exhausts_after_every_isolated_id() {
        let mut r = DomainRegistry::<1>::new();
        let count = (MAX_DOMAIN_ID - FIRST_ISOLATED_DOMAIN_ID + 1) as usize;
        let mut last = 0;
        for _ in 0..count {
            last = r.alloc().unwrap();
        }
        assert_eq!(last, MAX_DOMAIN_ID);
        assert_eq!(r.alloc(), Err(DomainError::Exhausted));
        r.release(200).unwrap();
        assert_eq!(r.alloc(), Ok(200));
        assert!(r.invariant_holds());
    }

    #[test]
    fn passthrough_and_reserved_ids_are_never_allocated_or_released() {
        let mut r = DomainRegistry::<1>::new();
        for id in [0, 1, MAX_DOMAIN_ID + 1, u16::MAX] {
            assert!(!r.is_allocated(id));
            assert_eq!(r.release(id), Err(DomainError::UnknownDomain(id)));
            assert_eq!(r.bind(0x10, id), Err(DomainError::UnknownDomain(id)));
        }
    }

    #[test]
    fn device_cannot_be_bound_to_two_domains() {
        let mut r = DomainRegistry::<4>::new();
        let a = r.alloc().unwrap();
        let b = r.alloc().unwrap();
        r.bind(0x0100, a).unwrap();
        assert_eq!(
            r.bind(0x0100, b),
            Err(DomainError::DeviceBound {
                devid: 0x0100,
                domain: a
            })
        );
        assert_eq!(
            r.bind(0x0100, a),
            Err(DomainError::DeviceBound {
                devid: 0x0100,
                domain: a
            })
        );
        assert_eq!(r.bound_domain(0x0100), Some(a));
        assert_eq!(r.attached(b), 0);
    }

    #[test]
    fn release_refused_until_every_device_detaches() {
        let mut r = DomainRegistry::<4>::new();
        let d = r.alloc().unwrap();
        r.bind(0x0008, d).unwrap();
        r.bind(0x0010, d).unwrap();
        assert_eq!(
            r.release(d),
            Err(DomainError::DomainBusy {
                domain: d,
                attached: 2
            })
        );
        while let Some(devid) = r.any_device_of(d) {
            r.unbind(devid, d).unwrap();
        }
        assert_eq!(r.release(d), Ok(()));
        assert_eq!(r.release(d), Err(DomainError::UnknownDomain(d)));
    }

    #[test]
    fn unbind_requires_the_matching_domain() {
        let mut r = DomainRegistry::<2>::new();
        let a = r.alloc().unwrap();
        let b = r.alloc().unwrap();
        r.bind(0x0020, a).unwrap();
        assert_eq!(r.unbind(0x0020, b), Err(DomainError::NotBound(0x0020)));
        assert_eq!(r.unbind(0x0021, a), Err(DomainError::NotBound(0x0021)));
        r.unbind(0x0020, a).unwrap();
        assert_eq!(r.bound_domain(0x0020), None);
        r.bind(0x0020, b).unwrap();
    }

    #[test]
    fn binding_table_capacity_is_enforced() {
        let mut r = DomainRegistry::<2>::new();
        let d = r.alloc().unwrap();
        r.bind(1, d).unwrap();
        r.bind(2, d).unwrap();
        assert_eq!(r.bind(3, d), Err(DomainError::BindingTableFull));
        r.unbind(1, d).unwrap();
        r.bind(3, d).unwrap();
        assert!(r.invariant_holds());
    }

    #[test]
    fn word_masks_cover_exactly_the_isolated_range() {
        let mut count = 0u32;
        for w in 0..ID_WORDS {
            count += word_mask(w).count_ones();
        }
        assert_eq!(count, (MAX_DOMAIN_ID - FIRST_ISOLATED_DOMAIN_ID + 1) as u32);
        assert_eq!(word_mask(0) & 0b11, 0);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Applies one symbolic operation to `r`.
    fn step(r: &mut DomainRegistry<2>) {
        let op: u8 = kani::any();
        let devid: u16 = kani::any();
        let domain: u16 = kani::any();
        kani::assume(devid < 4);
        kani::assume(domain < 6);
        match op % 4 {
            0 => {
                let before = r.clone();
                if let Ok(id) = r.alloc() {
                    assert!(!before.is_allocated(id) && r.is_allocated(id));
                }
            }
            1 => {
                let attached = r.attached(domain);
                let ok = r.release(domain).is_ok();
                assert!(!ok || attached == 0);
                assert!(!ok || !r.is_allocated(domain));
            }
            2 => {
                let prior = r.bound_domain(devid);
                if r.bind(devid, domain).is_ok() {
                    assert!(prior.is_none() && r.bound_domain(devid) == Some(domain));
                } else {
                    assert!(r.bound_domain(devid) == prior);
                }
            }
            _ => {
                let prior = r.bound_domain(devid);
                if r.unbind(devid, domain).is_ok() {
                    assert!(prior == Some(domain) && r.bound_domain(devid).is_none());
                }
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn registry_invariant_survives_any_three_operations() {
        let mut r = DomainRegistry::<2>::new();
        step(&mut r);
        step(&mut r);
        step(&mut r);
        assert!(r.invariant_holds());
        for d in 0..6u16 {
            assert!(r.attached(d) == 0 || r.is_allocated(d));
        }
    }
}
