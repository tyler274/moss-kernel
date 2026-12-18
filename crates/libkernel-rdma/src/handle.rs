//! Generation-checked typed object handles and `lkey`/`rkey` encoding.
//!
//! A [`Handle<K>`] names one slot of a [`crate::table::ResourceTable`] together with the
//! slot generation it was issued for. Freeing a slot bumps its generation, so every handle
//! and key issued before the free is rejected afterwards instead of aliasing the next
//! object placed in the slot.

use core::fmt;
use core::marker::PhantomData;

/// Kind of a verbs object in the resource DAG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    /// RDMA device (`ib_device`).
    Device,
    /// Userspace verbs context (`ib_ucontext`).
    Context,
    /// Protection domain (`ib_pd`).
    Pd,
    /// Memory region (`ib_mr`).
    Mr,
    /// Memory window (`ib_mw`).
    Mw,
    /// Completion queue (`ib_cq`).
    Cq,
    /// Shared receive queue (`ib_srq`).
    Srq,
    /// Address handle (`ib_ah`).
    Ah,
    /// Ultra Ethernet Transport job.
    Job,
    /// Queue pair (`ib_qp`).
    Qp,
}

impl ObjectKind {
    /// Rank in the resource DAG. A child always has a strictly higher rank than each of
    /// its parents, so the dependency graph cannot contain a cycle. A memory window is
    /// allocated from a protection domain but ranks above memory regions because binding
    /// it adds an edge to the bound region.
    pub const fn rank(self) -> u8 {
        match self {
            Self::Device => 0,
            Self::Context => 1,
            Self::Pd => 2,
            Self::Mr | Self::Cq | Self::Srq | Self::Ah | Self::Job => 3,
            Self::Mw | Self::Qp => 4,
        }
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Type-level marker naming an [`ObjectKind`].
pub trait Kind: sealed::Sealed {
    /// Object kind named by this marker.
    const KIND: ObjectKind;
}

macro_rules! kinds {
    ($($(#[$doc:meta])* $name:ident),* $(,)?) => {
        /// Uninhabited marker types used as the `K` parameter of [`Handle`].
        pub mod kind {
            $(
                $(#[$doc])*
                #[derive(Debug)]
                pub enum $name {}
                impl super::sealed::Sealed for $name {}
                impl super::Kind for $name {
                    const KIND: super::ObjectKind = super::ObjectKind::$name;
                }
            )*
        }
    };
}

kinds! {
    /// Device marker.
    Device,
    /// Context marker.
    Context,
    /// Protection domain marker.
    Pd,
    /// Memory region marker.
    Mr,
    /// Memory window marker.
    Mw,
    /// Completion queue marker.
    Cq,
    /// Shared receive queue marker.
    Srq,
    /// Address handle marker.
    Ah,
    /// Job marker.
    Job,
    /// Queue pair marker.
    Qp,
}

/// Generation-checked handle to an object of kind `K`.
pub struct Handle<K: Kind> {
    index: u16,
    generation: u16,
    _kind: PhantomData<fn() -> K>,
}

impl<K: Kind> Handle<K> {
    pub(crate) const fn new(index: u16, generation: u16) -> Self {
        Self {
            index,
            generation,
            _kind: PhantomData,
        }
    }

    /// Table slot index.
    pub const fn index(self) -> u16 {
        self.index
    }

    /// Slot generation the handle was issued for.
    pub const fn generation(self) -> u16 {
        self.generation
    }

    /// Userspace-visible handle or key: slot index in the high half, generation in the low.
    pub const fn key(self) -> Key {
        Key(((self.index as u32) << 16) | self.generation as u32)
    }

    /// Reinterprets a userspace key as a handle of kind `K`. The table still checks the
    /// kind and generation on every lookup.
    pub const fn from_key(key: Key) -> Self {
        Self::new(key.index(), key.generation())
    }
}

impl<K: Kind> Clone for Handle<K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K: Kind> Copy for Handle<K> {}

impl<K: Kind> PartialEq for Handle<K> {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index && self.generation == other.generation
    }
}

impl<K: Kind> Eq for Handle<K> {}

impl<K: Kind> fmt::Debug for Handle<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handle")
            .field("kind", &K::KIND)
            .field("index", &self.index)
            .field("generation", &self.generation)
            .finish()
    }
}

/// 32-bit userspace object handle, `lkey`, or `rkey`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key(pub u32);

impl Key {
    /// Table slot index encoded in the key.
    pub const fn index(self) -> u16 {
        (self.0 >> 16) as u16
    }

    /// Slot generation encoded in the key.
    pub const fn generation(self) -> u16 {
        self.0 as u16
    }
}
