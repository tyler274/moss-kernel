//! x86_64 kernel global heap allocator wired to `libkernel`'s slab allocator.

use core::{
    ops::{Deref, DerefMut},
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

use libkernel::{
    CpuOps,
    memory::allocators::slab::{
        allocator::SlabAllocator,
        cache::SlabCache,
        heap::{KHeap, SlabCacheStorage, SlabGetter},
    },
};

use crate::{
    arch::ArchImpl,
    memory::{PageOffsetTranslator, page::PgAllocGetter},
    sync::OnceLock,
};

type SlabAlloc = SlabAllocator<ArchImpl, PgAllocGetter, PageOffsetTranslator>;

#[allow(dead_code)]
pub static SLAB_ALLOC: OnceLock<SlabAlloc> = OnceLock::new();

pub struct StaticSlabGetter;

impl SlabGetter<ArchImpl, PgAllocGetter, PageOffsetTranslator> for StaticSlabGetter {
    fn global_slab_alloc() -> &'static SlabAlloc {
        SLAB_ALLOC.get().unwrap()
    }
}

/// BSP slab cache pointer; upgraded to per-CPU `GS_BASE` storage in TYL-160 (SMP).
static LOCAL_SLAB_CACHE: AtomicPtr<SlabCache> = AtomicPtr::new(ptr::null_mut());

pub struct PerCpuCache {
    flags: u64,
}

impl PerCpuCache {
    fn get_ptr() -> *mut SlabCache {
        let cache = LOCAL_SLAB_CACHE.load(Ordering::Acquire);
        if cache.is_null() {
            panic!("Attempted to use alloc/free before x86_64 CPU heap initialization!");
        }
        cache
    }
}

impl SlabCacheStorage for PerCpuCache {
    fn store(ptr: *mut SlabCache) {
        LOCAL_SLAB_CACHE.store(ptr, Ordering::Release);
    }

    fn get() -> impl DerefMut<Target = SlabCache> {
        let flags = ArchImpl::disable_interrupts();
        Self { flags }
    }
}

impl Deref for PerCpuCache {
    type Target = SlabCache;

    fn deref(&self) -> &Self::Target {
        // SAFETY: Interrupts are masked while `PerCpuCache` is live.
        unsafe { &*Self::get_ptr() }
    }
}

impl DerefMut for PerCpuCache {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: Interrupts are masked while `PerCpuCache` is live.
        unsafe { &mut *Self::get_ptr() }
    }
}

impl Drop for PerCpuCache {
    fn drop(&mut self) {
        ArchImpl::restore_interrupt_state(self.flags);
    }
}

pub type KernelHeap =
    KHeap<ArchImpl, PerCpuCache, PgAllocGetter, PageOffsetTranslator, StaticSlabGetter>;

#[global_allocator]
static K_HEAP: KernelHeap = KernelHeap::new();
