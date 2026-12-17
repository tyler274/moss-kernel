//! Hard limit on live checkpoint payloads, not allocator metadata or VM pages.

extern crate alloc;

use self::alloc::{sync::Arc, vec::Vec};
use elymalloc_core::ArenaQuota;

struct Charge {
    quota: Arc<ArenaQuota>,
    bytes: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.quota.release(self.bytes);
    }
}

/// One fallibly allocated frame. Field order frees storage before refunding
/// its original owner, even if the task has already lost its partition handle.
pub(crate) struct Checkpoint<T> {
    storage: Vec<T>,
    charge: Charge,
}

impl<T> Checkpoint<T> {
    pub(crate) fn save(
        slot: &mut Option<Self>,
        quota: &Arc<ArenaQuota>,
        value: T,
    ) -> Result<(), ()> {
        Self::save_with(slot, quota, value, |storage| {
            storage.try_reserve_exact(1).map_err(|_| ())
        })
    }

    fn save_with(
        slot: &mut Option<Self>,
        quota: &Arc<ArenaQuota>,
        value: T,
        reserve: impl FnOnce(&mut Vec<T>) -> Result<(), ()>,
    ) -> Result<(), ()> {
        if let Some(frame) = slot.as_mut()
            && Arc::ptr_eq(&frame.charge.quota, quota)
        {
            frame.storage[0] = value;
            return Ok(());
        }
        let charge = Charge::reserve(quota, size_of::<T>())?;
        let mut storage = Vec::new();
        reserve(&mut storage)?;
        storage.push(value);
        *slot = Some(Self { storage, charge });
        Ok(())
    }

    pub(crate) fn get(&self) -> &T {
        &self.storage[0]
    }
}

impl Charge {
    fn reserve(quota: &Arc<ArenaQuota>, bytes: usize) -> Result<Self, ()> {
        if !quota.try_charge(bytes) {
            return Err(());
        }
        Ok(Self {
            quota: quota.clone(),
            bytes,
        })
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;
    use elymalloc_core::ArenaConfig;

    #[test]
    fn limit_replacement_and_sibling_isolation() {
        let a = Arc::new(ArenaQuota::new(ArenaConfig::partition(8)));
        let b = Arc::new(ArenaQuota::new(ArenaConfig::partition(8)));
        let (mut first, mut second) = (None, None);
        Checkpoint::save(&mut first, &a, 1u64).unwrap();
        Checkpoint::save(&mut first, &a, 2).unwrap();
        assert_eq!(a.stats().alloc_count, 1);
        assert!(Checkpoint::save(&mut second, &a, 3u64).is_err());
        assert!(second.is_none());
        Checkpoint::save(&mut second, &b, 4).unwrap();
        assert!(Checkpoint::save(&mut first, &b, 5).is_err());
        assert_eq!(*first.as_ref().unwrap().get(), 2);
        assert_eq!(a.stats().live_bytes, 8);
        drop(first);
        assert_eq!(a.stats().live_bytes, 0);
        assert_eq!(b.stats().live_bytes, 8);
        Checkpoint::save(&mut second, &a, 6).unwrap();
        assert_eq!(b.stats().live_bytes, 0);
        drop(second);
        assert_eq!(a.stats().live_bytes, 0);
    }

    #[test]
    fn failed_reservation_rolls_back_only_its_own_charge() {
        let quota = Arc::new(ArenaQuota::new(ArenaConfig::partition(16)));
        let mut live = None;
        Checkpoint::save(&mut live, &quota, 1u64).unwrap();
        let mut pending = None;
        let result = Checkpoint::save_with(&mut pending, &quota, 2u64, |storage| {
            storage.try_reserve_exact(usize::MAX).map_err(|_| ())
        });
        assert!(result.is_err());
        assert!(pending.is_none());
        assert_eq!(quota.stats().peak_bytes, 16);
        assert_eq!(quota.stats().live_bytes, 8);
        assert!(Charge::reserve(&quota, 8).is_ok());
    }
}
