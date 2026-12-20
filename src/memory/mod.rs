use crate::{
    arch::{Arch, ArchImpl},
    sync::{OnceLock, SpinLock},
};
use core::cell::SyncUnsafeCell;
use libkernel::memory::{
    allocators::{
        phys::FrameAllocator,
        smalloc::{RegionList, Smalloc},
    },
    region::PhysMemoryRegion,
};

pub mod brk;
pub mod fault;
pub mod heap;
pub mod kva;
pub mod memfd_secret;
pub mod mincore;
pub mod mmap;
pub mod page;
pub mod process_vm;
pub mod shared_anon;
pub mod shared_file;
pub mod uaccess;
pub mod userfaultfd;

pub type PageOffsetTranslator =
    libkernel::memory::address::PageOffsetTranslator<{ ArchImpl::PAGE_OFFSET }>;

// Initial memory allocator. Used for initial memory setup.
const STATIC_REGION_COUNT: usize = 128;

static INIT_MEM_REGIONS: SyncUnsafeCell<[PhysMemoryRegion; STATIC_REGION_COUNT]> =
    SyncUnsafeCell::new([PhysMemoryRegion::empty(); STATIC_REGION_COUNT]);
static INIT_RES_REGIONS: SyncUnsafeCell<[PhysMemoryRegion; STATIC_REGION_COUNT]> =
    SyncUnsafeCell::new([PhysMemoryRegion::empty(); STATIC_REGION_COUNT]);

pub static INITAL_ALLOCATOR: SpinLock<Option<Smalloc<PageOffsetTranslator>>> =
    SpinLock::new(Some(Smalloc::new(
        RegionList::new(
            STATIC_REGION_COUNT,
            INIT_MEM_REGIONS.get().cast::<PhysMemoryRegion>(),
        ),
        RegionList::new(
            STATIC_REGION_COUNT,
            INIT_RES_REGIONS.get().cast::<PhysMemoryRegion>(),
        ),
    )));

// Main page allocator, setup by consuming smalloc.
pub static PAGE_ALLOC: OnceLock<FrameAllocator<ArchImpl>> = OnceLock::new();
