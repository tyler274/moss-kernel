//! Stateful `proptest` differential model of `MemoryMap` (`M7.5a`).
//!
//! A page-granular `BTreeMap<page, perms>` is the reference. Anonymous VMAs
//! merge when adjacent with equal permissions, so the implementation's VMA
//! list must equal the maximal equal-permission runs of the model after every
//! `mmap` / `munmap` / `mprotect` step.

use super::tests::MockAddressSpace;
use super::{AddressRequest, MMAP_BASE, MemoryMap};
use crate::vmarea::{VMAPermissions, VMAreaKind};
use libkernel_memory::{PAGE_SIZE, address::VA, region::VirtMemoryRegion};
use proptest::prelude::*;
use std::collections::BTreeMap;

/// Pages (below `MMAP_BASE`) the fixed-address operations play in.
const WINDOW: usize = 48;
const BASE_PAGE: usize = MMAP_BASE / PAGE_SIZE - WINDOW;

fn page_va(page: usize) -> VA {
    VA::from_value((BASE_PAGE + page) * PAGE_SIZE)
}

#[derive(Clone, Copy, Debug)]
enum Perm {
    Rw,
    Rx,
    Ro,
}

impl Perm {
    fn vma(self) -> VMAPermissions {
        match self {
            Perm::Rw => VMAPermissions::rw(),
            Perm::Rx => VMAPermissions::rx(),
            Perm::Ro => VMAPermissions::ro(),
        }
    }
}

#[derive(Clone, Debug)]
enum Op {
    MmapFixed {
        page: usize,
        pages: usize,
        perm: Perm,
        overlap: bool,
    },
    MmapAny {
        pages: usize,
        perm: Perm,
    },
    Munmap {
        page: usize,
        pages: usize,
    },
    Mprotect {
        page: usize,
        pages: usize,
        perm: Perm,
    },
}

fn perm() -> impl Strategy<Value = Perm> {
    prop_oneof![Just(Perm::Rw), Just(Perm::Rx), Just(Perm::Ro)]
}

fn span() -> impl Strategy<Value = (usize, usize)> {
    (0..WINDOW).prop_flat_map(|p| (Just(p), 1..=(WINDOW - p).min(12)))
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (span(), perm(), any::<bool>())
            .prop_map(|((page, pages), perm, overlap)| Op::MmapFixed { page, pages, perm, overlap }),
        2 => (1usize..6, perm()).prop_map(|(pages, perm)| Op::MmapAny { pages, perm }),
        3 => span().prop_map(|(page, pages)| Op::Munmap { page, pages }),
        3 => (span(), perm()).prop_map(|((page, pages), perm)| Op::Mprotect { page, pages, perm }),
    ]
}

/// Absolute page number -> permissions (reference model).
type Model = BTreeMap<usize, (bool, bool, bool)>;

fn key(p: VMAPermissions) -> (bool, bool, bool) {
    (p.read, p.write, p.execute)
}

/// Maximal runs of contiguous equal-permission pages: `(start, pages, perms)`.
fn runs(model: &Model) -> Vec<(usize, usize, (bool, bool, bool))> {
    let mut out: Vec<(usize, usize, (bool, bool, bool))> = Vec::new();
    for (&page, &perms) in model {
        match out.last_mut() {
            Some((start, len, p)) if *start + *len == page && *p == perms => *len += 1,
            _ => out.push((page, 1, perms)),
        }
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn memory_map_matches_page_model(ops in proptest::collection::vec(op(), 0..60)) {
        let mut map = MemoryMap::<MockAddressSpace>::new().unwrap();
        let mut model = Model::new();

        for op in ops {
            match op {
                Op::MmapFixed { page, pages, perm, overlap } => {
                    let abs = BASE_PAGE + page;
                    let free = (abs..abs + pages).all(|p| !model.contains_key(&p));
                    let r = map.mmap(
                        AddressRequest::Fixed { address: page_va(page), permit_overlap: overlap },
                        pages * PAGE_SIZE,
                        perm.vma(),
                        VMAreaKind::Anon,
                        String::new(),
                    );
                    if free || overlap {
                        prop_assert_eq!(r.ok(), Some(page_va(page)));
                        for p in abs..abs + pages {
                            model.insert(p, key(perm.vma()));
                        }
                    } else {
                        prop_assert!(r.is_err(), "fixed mmap over live pages must fail");
                    }
                }
                Op::MmapAny { pages, perm } => {
                    let r = map.mmap(
                        AddressRequest::Any,
                        pages * PAGE_SIZE,
                        perm.vma(),
                        VMAreaKind::Anon,
                        String::new(),
                    );
                    let addr = r.expect("address space is far from full");
                    let abs = addr.value() / PAGE_SIZE;
                    prop_assert_eq!(addr.value() % PAGE_SIZE, 0);
                    prop_assert!(abs + pages <= MMAP_BASE / PAGE_SIZE);
                    prop_assert!(
                        (abs..abs + pages).all(|p| !model.contains_key(&p)),
                        "Any placement overlapped a live mapping"
                    );
                    for p in abs..abs + pages {
                        model.insert(p, key(perm.vma()));
                    }
                }
                Op::Munmap { page, pages } => {
                    let region = VirtMemoryRegion::new(page_va(page), pages * PAGE_SIZE);
                    prop_assert!(map.munmap(region).is_ok());
                    for p in BASE_PAGE + page..BASE_PAGE + page + pages {
                        model.remove(&p);
                    }
                }
                Op::Mprotect { page, pages, perm } => {
                    let abs = BASE_PAGE + page;
                    let region = VirtMemoryRegion::new(page_va(page), pages * PAGE_SIZE);
                    let ok_model = runs(&model)
                        .iter()
                        .any(|&(s, l, _)| s <= abs && abs + pages <= s + l);
                    let r = map.mprotect(region, perm.vma());
                    prop_assert_eq!(r.is_ok(), ok_model);
                    if ok_model {
                        for p in abs..abs + pages {
                            model.insert(p, key(perm.vma()));
                        }
                    }
                }
            }

            // The implementation's VMA list must be exactly the model's runs.
            let got: Vec<_> = map
                .iter_vmas()
                .map(|v| {
                    (
                        v.region.start_address().value() / PAGE_SIZE,
                        v.region.size() / PAGE_SIZE,
                        key(v.permissions),
                    )
                })
                .collect();
            prop_assert_eq!(got, runs(&model));
        }

        // Every model page resolves via find_vma with the model's permissions; holes do not.
        for p in BASE_PAGE..BASE_PAGE + WINDOW {
            let found = map.find_vma(VA::from_value(p * PAGE_SIZE)).map(|v| key(v.permissions));
            prop_assert_eq!(found, model.get(&p).copied());
        }
    }
}

/// Operations for the `mseal` monotone-immutability property.
#[derive(Clone, Debug)]
enum SealOp {
    Mseal {
        page: usize,
        pages: usize,
    },
    MmapFixed {
        page: usize,
        pages: usize,
        perm: Perm,
    },
    Munmap {
        page: usize,
        pages: usize,
    },
    Mprotect {
        page: usize,
        pages: usize,
        perm: Perm,
    },
    Mremap {
        page: usize,
        old: usize,
        new: usize,
        to: Option<usize>,
    },
    Dontneed {
        page: usize,
        pages: usize,
    },
}

fn seal_op() -> impl Strategy<Value = SealOp> {
    prop_oneof![
        2 => span().prop_map(|(page, pages)| SealOp::Mseal { page, pages }),
        3 => (span(), perm()).prop_map(|((page, pages), perm)| SealOp::MmapFixed { page, pages, perm }),
        3 => span().prop_map(|(page, pages)| SealOp::Munmap { page, pages }),
        3 => (span(), perm()).prop_map(|((page, pages), perm)| SealOp::Mprotect { page, pages, perm }),
        2 => (span(), 1usize..8, proptest::option::of(0..WINDOW))
            .prop_map(|((page, old), new, to)| SealOp::Mremap { page, old, new, to }),
        2 => span().prop_map(|(page, pages)| SealOp::Dontneed { page, pages }),
    ]
}

/// Page -> (permissions, discard blocked) for every sealed page.
type SealedPages = BTreeMap<usize, ((bool, bool, bool), bool)>;

fn sealed_pages(map: &MemoryMap<MockAddressSpace>) -> SealedPages {
    let mut out = SealedPages::new();
    for vma in map.iter_vmas().filter(|v| v.is_sealed()) {
        let first = vma.region.start_address().value() / PAGE_SIZE;
        for p in first..first + vma.region.size() / PAGE_SIZE {
            out.insert(p, (key(vma.permissions), vma.blocks_discard()));
        }
    }
    out
}

fn touched_pages(map: &MemoryMap<MockAddressSpace>) -> Vec<(usize, bool)> {
    use super::tests::MockPageTableOp;

    let mut log = map.address_space.ops_log.lock().unwrap();
    let pages = log
        .iter()
        .flat_map(|op| {
            let (region, unmap) = match op {
                MockPageTableOp::UnmapRange { region } => (*region, true),
                MockPageTableOp::ProtectRange { region, .. } => (*region, false),
            };
            let first = region.start_address().value() / PAGE_SIZE;
            (first..first + region.size().div_ceil(PAGE_SIZE)).map(move |p| (p, unmap))
        })
        .collect();
    log.clear();
    pages
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Once a page is sealed it stays mapped, sealed and with the same
    /// permissions, whatever operations follow; an operation touching it fails
    /// with `EPERM` and never reaches its page tables.
    #[test]
    fn sealed_pages_are_immutable(
        setup in proptest::collection::vec((span(), perm()), 1..6),
        ops in proptest::collection::vec(seal_op(), 0..60),
    ) {
        use super::RemapDestination;
        use libkernel_core::error::KernelError;

        let mut map = MemoryMap::<MockAddressSpace>::new().unwrap();
        for ((page, pages), perm) in setup {
            map.mmap(
                AddressRequest::Fixed { address: page_va(page), permit_overlap: true },
                pages * PAGE_SIZE,
                perm.vma(),
                VMAreaKind::Anon,
                String::new(),
            )
            .unwrap();
        }
        touched_pages(&map);

        for op in ops {
            let before = sealed_pages(&map);
            let hits = |page: usize, pages: usize| {
                (BASE_PAGE + page..BASE_PAGE + page + pages).any(|p| before.contains_key(&p))
            };
            let (result, expect_eperm, discard) = match op {
                SealOp::Mseal { page, pages } => {
                    (map.mseal(page_va(page), pages * PAGE_SIZE), false, false)
                }
                SealOp::MmapFixed { page, pages, perm } => (
                    map.mmap(
                        AddressRequest::Fixed { address: page_va(page), permit_overlap: true },
                        pages * PAGE_SIZE,
                        perm.vma(),
                        VMAreaKind::Anon,
                        String::new(),
                    )
                    .map(drop),
                    hits(page, pages),
                    false,
                ),
                SealOp::Munmap { page, pages } => (
                    map.munmap(VirtMemoryRegion::new(page_va(page), pages * PAGE_SIZE)).map(drop),
                    hits(page, pages),
                    false,
                ),
                SealOp::Mprotect { page, pages, perm } => (
                    map.mprotect(VirtMemoryRegion::new(page_va(page), pages * PAGE_SIZE), perm.vma()),
                    hits(page, pages),
                    false,
                ),
                SealOp::Mremap { page, old, new, to } => {
                    let old = old.min(WINDOW - page);
                    let dest = match to {
                        Some(to) => RemapDestination::Fixed(page_va(to)),
                        None => RemapDestination::MayMove,
                    };
                    let target_hit = to.is_some_and(|to| hits(to, new.min(WINDOW - to)));
                    (
                        map.mremap(page_va(page), old * PAGE_SIZE, new * PAGE_SIZE, dest).map(drop),
                        hits(page, old) || target_hit,
                        false,
                    )
                }
                SealOp::Dontneed { page, pages } => {
                    let blocked = (BASE_PAGE + page..BASE_PAGE + page + pages)
                        .any(|p| before.get(&p).is_some_and(|&(_, b)| b));
                    (
                        map.madvise_dontneed(VirtMemoryRegion::new(page_va(page), pages * PAGE_SIZE))
                            .map(drop),
                        blocked,
                        true,
                    )
                }
            };

            if expect_eperm {
                prop_assert!(matches!(result, Err(KernelError::NotPermitted)), "{:?}", result.err());
            }

            // Monotone: every page sealed before is still sealed, unchanged.
            let after = sealed_pages(&map);
            for (page, state) in &before {
                prop_assert_eq!(after.get(page), Some(state), "sealed page {:#x} changed", page);
            }

            // Page tables of sealed pages are never touched, except that
            // writable sealed memory may still be discarded.
            for (page, unmap) in touched_pages(&map) {
                if let Some(&(_, blocks_discard)) = before.get(&page) {
                    prop_assert!(
                        discard && unmap && !blocks_discard,
                        "page table op on sealed page {:#x}",
                        page
                    );
                }
            }
        }
    }
}
