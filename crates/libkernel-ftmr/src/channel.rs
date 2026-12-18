//! Redundant channel identifiers and fixed-width channel sets.

/// Number of channels in a triple-redundant (`2oo3`) group.
pub const TMR_CHANNELS: usize = 3;

/// Identifier of one redundant channel (fault containment region) in a voting group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelId(u8);

impl ChannelId {
    /// Channel `A` of a triple-redundant group (conventionally `COM` in a `COM/MON` pair).
    pub const A: Self = Self(0);
    /// Channel `B` of a triple-redundant group (conventionally `MON` in a `COM/MON` pair).
    pub const B: Self = Self(1);
    /// Channel `C` of a triple-redundant group.
    pub const C: Self = Self(2);
    /// All three channels of a triple-redundant group in index order.
    pub const TMR: [Self; TMR_CHANNELS] = [Self::A, Self::B, Self::C];

    /// Returns the channel for `index`, or `None` outside `0..TMR_CHANNELS`.
    #[inline]
    pub const fn new(index: u8) -> Option<Self> {
        if (index as usize) < TMR_CHANNELS {
            Some(Self(index))
        } else {
            None
        }
    }

    /// Returns the zero-based channel index.
    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Set of [`ChannelId`]s of a triple-redundant group, stored as a 3-bit mask.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChannelSet(u8);

const ALL_MASK: u8 = (1 << TMR_CHANNELS) - 1;

impl ChannelSet {
    /// The empty set.
    pub const EMPTY: Self = Self(0);
    /// All three channels.
    pub const ALL: Self = Self(ALL_MASK);

    /// Returns `true` if `ch` is a member.
    #[inline]
    pub const fn contains(self, ch: ChannelId) -> bool {
        self.0 & (1 << ch.0) != 0
    }

    /// Returns the set with `ch` added.
    #[inline]
    #[must_use]
    pub const fn with(self, ch: ChannelId) -> Self {
        Self(self.0 | (1 << ch.0))
    }

    /// Returns the set with `ch` removed.
    #[inline]
    #[must_use]
    pub const fn without(self, ch: ChannelId) -> Self {
        Self(self.0 & !(1 << ch.0))
    }

    /// Returns the union of two sets.
    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if every member of `self` is also in `other`.
    #[inline]
    pub const fn is_subset_of(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }

    /// Returns the number of members.
    #[inline]
    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// Returns `true` if the set has no members.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns the raw 3-bit membership mask (bit `i` = channel `i`).
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }
}
