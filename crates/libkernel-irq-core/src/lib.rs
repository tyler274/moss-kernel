//! Pure-safe interrupt descriptor, trigger mode, configuration types, and a
//! duplicate-rejecting claim table used by the kernel `InterruptManager`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::collections::BTreeMap;

/// Electrical/logical trigger mode for an interrupt line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerMode {
    /// Rising-edge triggered.
    EdgeRising,
    /// Falling-edge triggered.
    EdgeFalling,
    /// Active-high level triggered.
    LevelHigh,
    /// Active-low level triggered.
    LevelLow,
}

/// Logical identifier for a hardware or inter-processor interrupt.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum InterruptDescriptor {
    /// Shared peripheral interrupt.
    Spi(usize),
    /// Private peripheral interrupt.
    Ppi(usize),
    /// Inter-processor interrupt.
    Ipi(usize),
}

/// Configuration describing an interrupt line and its trigger mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterruptConfig {
    /// Interrupt identifier.
    pub descriptor: InterruptDescriptor,
    /// Trigger polarity and edge/level sensitivity.
    pub trigger: TriggerMode,
}

/// Error returned when claiming an interrupt that is already registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqClaimError {
    /// Descriptor is already claimed (`EBUSY`).
    InUse,
}

/// Duplicate-free registry mapping claimed [`InterruptDescriptor`]s to handles.
#[derive(Debug)]
pub struct IrqClaimTable<V> {
    entries: BTreeMap<InterruptDescriptor, V>,
}

impl<V> Default for IrqClaimTable<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> IrqClaimTable<V> {
    /// Creates an empty claim table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Returns the number of currently claimed interrupts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no interrupts are claimed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `true` if `desc` is already claimed.
    #[must_use]
    pub fn contains(&self, desc: &InterruptDescriptor) -> bool {
        self.entries.contains_key(desc)
    }

    /// Inserts `value` for `desc`, failing with [`IrqClaimError::InUse`] if
    /// `desc` is already claimed.
    pub fn try_insert(&mut self, desc: InterruptDescriptor, value: V) -> Result<(), IrqClaimError> {
        if self.entries.contains_key(&desc) {
            return Err(IrqClaimError::InUse);
        }
        self.entries.insert(desc, value);
        Ok(())
    }

    /// Looks up a mutable reference to the claimed entry for `desc`.
    pub fn get_mut(&mut self, desc: &InterruptDescriptor) -> Option<&mut V> {
        self.entries.get_mut(desc)
    }

    /// Removes and returns the claimed entry for `desc`, if present.
    pub fn remove(&mut self, desc: &InterruptDescriptor) -> Option<V> {
        self.entries.remove(desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_rejects_duplicates_and_allows_reclaim_after_remove() {
        let mut tbl = IrqClaimTable::new();
        let d = InterruptDescriptor::Spi(32);
        assert!(tbl.is_empty());
        assert_eq!(tbl.try_insert(d, 100), Ok(()));
        assert_eq!(tbl.try_insert(d, 200), Err(IrqClaimError::InUse));
        assert_eq!(tbl.len(), 1);
        assert_eq!(tbl.remove(&d), Some(100));
        assert!(tbl.is_empty());
        assert_eq!(tbl.try_insert(d, 300), Ok(()));
    }

    #[test]
    fn distinct_descriptor_kinds_do_not_collide() {
        let mut tbl = IrqClaimTable::new();
        assert_eq!(tbl.try_insert(InterruptDescriptor::Spi(0), 1), Ok(()));
        assert_eq!(tbl.try_insert(InterruptDescriptor::Ppi(0), 2), Ok(()));
        assert_eq!(tbl.try_insert(InterruptDescriptor::Ipi(0), 3), Ok(()));
        assert_eq!(tbl.len(), 3);
    }

    #[test]
    fn get_mut_updates_entry() {
        let mut tbl = IrqClaimTable::new();
        let d = InterruptDescriptor::Ppi(1);
        tbl.try_insert(d, 10).unwrap();
        *tbl.get_mut(&d).unwrap() = 20;
        assert_eq!(tbl.remove(&d), Some(20));
    }

    #[test]
    fn config_stores_trigger_mode() {
        let cfg = InterruptConfig {
            descriptor: InterruptDescriptor::Ipi(0),
            trigger: TriggerMode::EdgeFalling,
        };
        assert_eq!(cfg.trigger, TriggerMode::EdgeFalling);
        assert_eq!(cfg.descriptor, InterruptDescriptor::Ipi(0));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_descriptor_kind_distinct() {
        let n: usize = kani::any();
        assert_ne!(InterruptDescriptor::Spi(n), InterruptDescriptor::Ppi(n));
        assert_ne!(InterruptDescriptor::Spi(n), InterruptDescriptor::Ipi(n));
        assert_ne!(InterruptDescriptor::Ppi(n), InterruptDescriptor::Ipi(n));
    }
}
