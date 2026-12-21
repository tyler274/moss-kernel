//! Pure-safe TXG mutation planners for OpenZFS `2.4.5` pool and vdev lifecycle
//! ioctls (`ZFS_IOC_POOL_{CREATE,IMPORT,EXPORT,DESTROY,REGUID,CHECKPOINT,
//! DISCARD_CHECKPOINT}` and `ZFS_IOC_VDEV_{ADD,ATTACH,DETACH,ONLINE,OFFLINE,
//! CLEAR,REMOVE,REPLACE,SPLIT}`).
//!
//! This module is intentionally standalone so integration Track `18M` can wire
//! it into `crates/moss-zfs/src/lib.rs` with zero merge conflicts.

#![forbid(unsafe_code)]
#![allow(dead_code)]

use alloc::string::String;
use alloc::vec::Vec;

/// Typed errors returned by pure-safe pool/vdev mutation planners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolOpError {
    /// Target pool does not exist or has been destroyed.
    PoolNotFound,
    /// Pool with that name already exists.
    PoolExists,
    /// Pool is busy (e.g., open datasets without `force`).
    PoolBusy,
    /// Pool is imported read-only and cannot be mutated.
    ReadOnly,
    /// A pool checkpoint already exists (`EEXIST`).
    CheckpointExists,
    /// No active pool checkpoint exists (`ENOENT`).
    NoCheckpoint,
    /// Device removal is currently in progress (`EBUSY`).
    RemovalInProgress,
    /// Operation is incompatible with an active checkpoint (`EBUSY`).
    IncompatibleWithCheckpoint,
    /// Cannot remove the last top-level data vdev (`EINVAL`).
    LastTopVdev,
    /// Operation would drop redundancy below safe minimum (`EINVAL`).
    NoRedundancy,
    /// Requested state transition is invalid for the target vdev.
    InvalidState,
    /// GUID already exists in pool topology or duplicates another input.
    DuplicateGuid,
    /// Referenced vdev GUID was not found in pool topology.
    UnknownGuid,
    /// Invalid argument (empty name, invalid ashift/size, invalid parity).
    InvalidArg,
    /// Split destination pool name matches source pool name.
    SamePoolName,
}

/// Allocation class for a top-level vdev.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopVdevClass {
    /// Normal data allocation class.
    Data,
    /// Separate intent log (`slog`).
    Log,
    /// L2ARC read cache.
    Cache,
    /// Hot spare pool.
    Spare,
    /// Special metadata/small-block class.
    Special,
    /// Deduplication table class.
    Dedup,
}

/// Lifecycle state of a leaf vdev inside a top-level vdev.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafState {
    /// Online and healthy.
    Online,
    /// Taken offline by administrator.
    Offline {
        /// Temporary offline (reverts on import).
        temporary: bool,
    },
    /// Faulted due to I/O errors or explicit fault.
    Faulted,
    /// Degraded.
    Degraded,
    /// Removed from system.
    Removed,
}

/// In-memory representation of a leaf vdev for TXG planning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafVdev {
    /// Unique non-zero leaf GUID.
    pub guid: u64,
    /// Device path.
    pub path: String,
    /// Current state.
    pub state: LeafState,
    /// Accumulated read/write/checksum error counts.
    pub errors: u64,
    /// True if currently participating in a replace/resilver.
    pub replacing: bool,
}

/// Topology kind of a top-level vdev.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopVdevKind {
    /// Single leaf disk/file.
    Single,
    /// N-way mirror.
    Mirror,
    /// RAID-Z with parity `1..=3`.
    Raidz(u8),
}

/// In-memory representation of a top-level vdev for TXG planning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopVdevState {
    /// Unique non-zero top-level vdev GUID.
    pub guid: u64,
    /// Allocation class.
    pub class: TopVdevClass,
    /// Topology kind.
    pub kind: TopVdevKind,
    /// Sector shift (`9..=16`).
    pub ashift: u8,
    /// Child leaf vdevs.
    pub leaves: Vec<LeafVdev>,
}

/// In-memory pool state snapshot consumed by mutation planners.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolTopologyState {
    /// Pool name.
    pub pool_name: String,
    /// Unique non-zero pool GUID.
    pub pool_guid: u64,
    /// Last committed TXG number.
    pub txg: u64,
    /// True if pool is currently exported.
    pub exported: bool,
    /// True if imported read-only.
    pub readonly: bool,
    /// True if pool has been destroyed.
    pub destroyed: bool,
    /// Active checkpoint TXG if one exists.
    pub checkpoint_txg: Option<u64>,
    /// True if a device removal is in flight.
    pub removal_in_progress: bool,
    /// Top-level vdevs in pool.
    pub top_vdevs: Vec<TopVdevState>,
}

impl PoolTopologyState {
    /// Returns `true` if `guid` is already used by any top-level or leaf vdev.
    #[must_use]
    pub fn contains_guid(&self, guid: u64) -> bool {
        self.top_vdevs
            .iter()
            .any(|t| t.guid == guid || t.leaves.iter().any(|l| l.guid == guid))
    }

    fn require_writable_active(&self) -> Result<(), PoolOpError> {
        if self.destroyed || self.exported {
            return Err(PoolOpError::PoolNotFound);
        }
        if self.readonly {
            return Err(PoolOpError::ReadOnly);
        }
        Ok(())
    }

    fn count_active_data_top_vdevs(&self) -> usize {
        self.top_vdevs
            .iter()
            .filter(|t| t.class == TopVdevClass::Data)
            .count()
    }
}

/// Atomic TXG mutation plan produced by planners and applied by [`apply_plan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolMutationPlan {
    /// Import an exported pool (optionally read-only).
    Import {
        /// Committed TXG.
        next_txg: u64,
        /// Whether to mount read-only.
        readonly: bool,
    },
    /// Export an active pool.
    Export {
        /// Committed TXG.
        next_txg: u64,
    },
    /// Destroy a pool.
    Destroy {
        /// Committed TXG.
        next_txg: u64,
    },
    /// Update the pool GUID (`ZFS_IOC_POOL_REGUID`).
    Reguid {
        /// Committed TXG.
        next_txg: u64,
        /// New non-zero pool GUID.
        new_guid: u64,
    },
    /// Create a pool checkpoint (`ZFS_IOC_POOL_CHECKPOINT`).
    Checkpoint {
        /// Committed TXG (also recorded as `checkpoint_txg`).
        next_txg: u64,
    },
    /// Discard the active pool checkpoint (`ZFS_IOC_POOL_DISCARD_CHECKPOINT`).
    DiscardCheckpoint {
        /// Committed TXG.
        next_txg: u64,
    },
    /// Add new top-level vdevs (`ZFS_IOC_VDEV_ADD`).
    VdevAdd {
        /// Committed TXG.
        next_txg: u64,
        /// New top-level vdevs to append.
        added: Vec<TopVdevState>,
    },
    /// Attach or replace a leaf vdev (`ZFS_IOC_VDEV_ATTACH`).
    VdevAttach {
        /// Committed TXG.
        next_txg: u64,
        /// Existing leaf GUID.
        existing_guid: u64,
        /// New leaf vdev.
        new_leaf: LeafVdev,
        /// True when replacing rather than attaching.
        replacing: bool,
    },
    /// Detach a leaf vdev from a mirror (`ZFS_IOC_VDEV_DETACH`).
    VdevDetach {
        /// Committed TXG.
        next_txg: u64,
        /// Leaf GUID to detach.
        vdev_guid: u64,
    },
    /// Update a leaf vdev state (`ZFS_IOC_VDEV_SET_STATE`: online/offline/fault/degrade).
    VdevSetState {
        /// Committed TXG.
        next_txg: u64,
        /// Target leaf GUID.
        vdev_guid: u64,
        /// New leaf state.
        new_state: LeafState,
    },
    /// Clear error counts on a vdev or the entire pool (`ZFS_IOC_CLEAR`).
    PoolClear {
        /// Committed TXG.
        next_txg: u64,
        /// Target leaf GUID (`0` clears all leaves).
        vdev_guid: u64,
    },
    /// Remove a top-level vdev (`ZFS_IOC_VDEV_REMOVE`).
    VdevRemove {
        /// Committed TXG.
        next_txg: u64,
        /// Target top-level vdev GUID.
        vdev_guid: u64,
    },
    /// Split mirror leaves off into a new exported pool (`ZFS_IOC_VDEV_SPLIT`).
    VdevSplit {
        /// Committed TXG.
        next_txg: u64,
        /// Source member leaf GUIDs detached by the split.
        member_guids: Vec<u64>,
        /// Newly created split pool state.
        split_pool: PoolTopologyState,
    },
}

fn next_txg(current: u64) -> Result<u64, PoolOpError> {
    current.checked_add(1).ok_or(PoolOpError::InvalidArg)
}

/// Plans `ZFS_IOC_POOL_CREATE`, returning the initial `txg = 1` topology state.
pub fn plan_pool_create(
    pool_name: &str,
    pool_guid: u64,
    top_vdevs: Vec<TopVdevState>,
) -> Result<PoolTopologyState, PoolOpError> {
    if pool_name.is_empty() || pool_guid == 0 || top_vdevs.is_empty() {
        return Err(PoolOpError::InvalidArg);
    }
    let mut seen = Vec::new();
    let mut data_vdevs = 0usize;
    for top in &top_vdevs {
        if top.guid == 0 || !(9..=16).contains(&top.ashift) {
            return Err(PoolOpError::InvalidArg);
        }
        if seen.contains(&top.guid) {
            return Err(PoolOpError::DuplicateGuid);
        }
        seen.push(top.guid);
        if top.class == TopVdevClass::Data {
            data_vdevs += 1;
        }
        if top.leaves.is_empty() {
            return Err(PoolOpError::InvalidArg);
        }
        for leaf in &top.leaves {
            if leaf.guid == 0 || leaf.path.is_empty() {
                return Err(PoolOpError::InvalidArg);
            }
            if seen.contains(&leaf.guid) {
                return Err(PoolOpError::DuplicateGuid);
            }
            seen.push(leaf.guid);
        }
    }
    if data_vdevs == 0 {
        return Err(PoolOpError::InvalidArg);
    }
    Ok(PoolTopologyState {
        pool_name: String::from(pool_name),
        pool_guid,
        txg: 1,
        exported: false,
        readonly: false,
        destroyed: false,
        checkpoint_txg: None,
        removal_in_progress: false,
        top_vdevs,
    })
}

/// Plans `ZFS_IOC_POOL_IMPORT`.
pub fn plan_pool_import(
    state: &PoolTopologyState,
    expected_guid: u64,
    readonly: bool,
) -> Result<PoolMutationPlan, PoolOpError> {
    if state.destroyed {
        return Err(PoolOpError::PoolNotFound);
    }
    if !state.exported {
        return Err(PoolOpError::PoolExists);
    }
    if expected_guid != 0 && expected_guid != state.pool_guid {
        return Err(PoolOpError::PoolNotFound);
    }
    Ok(PoolMutationPlan::Import {
        next_txg: next_txg(state.txg)?,
        readonly,
    })
}

/// Plans `ZFS_IOC_POOL_EXPORT`.
pub fn plan_pool_export(
    state: &PoolTopologyState,
    busy_datasets: bool,
    force: bool,
) -> Result<PoolMutationPlan, PoolOpError> {
    if state.destroyed || state.exported {
        return Err(PoolOpError::PoolNotFound);
    }
    if busy_datasets && !force {
        return Err(PoolOpError::PoolBusy);
    }
    Ok(PoolMutationPlan::Export {
        next_txg: next_txg(state.txg)?,
    })
}

/// Plans `ZFS_IOC_POOL_DESTROY`.
pub fn plan_pool_destroy(
    state: &PoolTopologyState,
    busy_datasets: bool,
    force: bool,
) -> Result<PoolMutationPlan, PoolOpError> {
    if state.destroyed {
        return Err(PoolOpError::PoolNotFound);
    }
    if busy_datasets && !force {
        return Err(PoolOpError::PoolBusy);
    }
    Ok(PoolMutationPlan::Destroy {
        next_txg: next_txg(state.txg)?,
    })
}

/// Plans `ZFS_IOC_POOL_REGUID`.
pub fn plan_pool_reguid(
    state: &PoolTopologyState,
    new_guid: u64,
) -> Result<PoolMutationPlan, PoolOpError> {
    state.require_writable_active()?;
    if state.checkpoint_txg.is_some() {
        return Err(PoolOpError::IncompatibleWithCheckpoint);
    }
    if new_guid == 0 || new_guid == state.pool_guid || state.contains_guid(new_guid) {
        return Err(PoolOpError::InvalidArg);
    }
    Ok(PoolMutationPlan::Reguid {
        next_txg: next_txg(state.txg)?,
        new_guid,
    })
}

/// Plans `ZFS_IOC_POOL_CHECKPOINT`.
pub fn plan_pool_checkpoint(state: &PoolTopologyState) -> Result<PoolMutationPlan, PoolOpError> {
    state.require_writable_active()?;
    if state.checkpoint_txg.is_some() {
        return Err(PoolOpError::CheckpointExists);
    }
    if state.removal_in_progress {
        return Err(PoolOpError::RemovalInProgress);
    }
    Ok(PoolMutationPlan::Checkpoint {
        next_txg: next_txg(state.txg)?,
    })
}

/// Plans `ZFS_IOC_POOL_DISCARD_CHECKPOINT`.
pub fn plan_pool_discard_checkpoint(
    state: &PoolTopologyState,
) -> Result<PoolMutationPlan, PoolOpError> {
    state.require_writable_active()?;
    if state.checkpoint_txg.is_none() {
        return Err(PoolOpError::NoCheckpoint);
    }
    Ok(PoolMutationPlan::DiscardCheckpoint {
        next_txg: next_txg(state.txg)?,
    })
}

/// Plans `ZFS_IOC_VDEV_ADD`.
pub fn plan_vdev_add(
    state: &PoolTopologyState,
    added: Vec<TopVdevState>,
) -> Result<PoolMutationPlan, PoolOpError> {
    state.require_writable_active()?;
    if added.is_empty() {
        return Err(PoolOpError::InvalidArg);
    }
    let mut batch_guids = Vec::new();
    for top in &added {
        if top.guid == 0 || state.contains_guid(top.guid) || batch_guids.contains(&top.guid) {
            return Err(PoolOpError::DuplicateGuid);
        }
        batch_guids.push(top.guid);
        if !(9..=16).contains(&top.ashift) || top.leaves.is_empty() {
            return Err(PoolOpError::InvalidArg);
        }
        for leaf in &top.leaves {
            if leaf.guid == 0
                || leaf.path.is_empty()
                || state.contains_guid(leaf.guid)
                || batch_guids.contains(&leaf.guid)
            {
                return Err(PoolOpError::DuplicateGuid);
            }
            batch_guids.push(leaf.guid);
        }
    }
    Ok(PoolMutationPlan::VdevAdd {
        next_txg: next_txg(state.txg)?,
        added,
    })
}

/// Plans `ZFS_IOC_VDEV_ATTACH` (`replacing == false`) or `zpool replace` (`replacing == true`).
pub fn plan_vdev_attach(
    state: &PoolTopologyState,
    existing_guid: u64,
    new_leaf: LeafVdev,
    replacing: bool,
) -> Result<PoolMutationPlan, PoolOpError> {
    state.require_writable_active()?;
    if new_leaf.guid == 0 || new_leaf.path.is_empty() {
        return Err(PoolOpError::InvalidArg);
    }
    if state.contains_guid(new_leaf.guid) {
        return Err(PoolOpError::DuplicateGuid);
    }
    let top = state
        .top_vdevs
        .iter()
        .find(|t| t.leaves.iter().any(|l| l.guid == existing_guid))
        .ok_or(PoolOpError::UnknownGuid)?;
    if matches!(top.kind, TopVdevKind::Raidz(_)) && !replacing {
        return Err(PoolOpError::InvalidState);
    }
    Ok(PoolMutationPlan::VdevAttach {
        next_txg: next_txg(state.txg)?,
        existing_guid,
        new_leaf: LeafVdev {
            replacing,
            ..new_leaf
        },
        replacing,
    })
}

/// Plans `ZFS_IOC_VDEV_DETACH` (only permitted on mirrors with >= 2 leaves).
pub fn plan_vdev_detach(
    state: &PoolTopologyState,
    vdev_guid: u64,
) -> Result<PoolMutationPlan, PoolOpError> {
    state.require_writable_active()?;
    let top = state
        .top_vdevs
        .iter()
        .find(|t| t.leaves.iter().any(|l| l.guid == vdev_guid))
        .ok_or(PoolOpError::UnknownGuid)?;
    if !matches!(top.kind, TopVdevKind::Mirror) || top.leaves.len() < 2 {
        return Err(PoolOpError::NoRedundancy);
    }
    let remaining_online = top
        .leaves
        .iter()
        .filter(|l| l.guid != vdev_guid && l.state == LeafState::Online)
        .count();
    if remaining_online == 0 {
        return Err(PoolOpError::NoRedundancy);
    }
    Ok(PoolMutationPlan::VdevDetach {
        next_txg: next_txg(state.txg)?,
        vdev_guid,
    })
}

/// Plans `ZFS_IOC_VDEV_SET_STATE` for `online`.
pub fn plan_vdev_online(
    state: &PoolTopologyState,
    vdev_guid: u64,
) -> Result<PoolMutationPlan, PoolOpError> {
    state.require_writable_active()?;
    if !state
        .top_vdevs
        .iter()
        .any(|t| t.leaves.iter().any(|l| l.guid == vdev_guid))
    {
        return Err(PoolOpError::UnknownGuid);
    }
    Ok(PoolMutationPlan::VdevSetState {
        next_txg: next_txg(state.txg)?,
        vdev_guid,
        new_state: LeafState::Online,
    })
}

/// Plans `ZFS_IOC_VDEV_SET_STATE` for `offline` (preserves at least one online leaf in redundant vdevs).
pub fn plan_vdev_offline(
    state: &PoolTopologyState,
    vdev_guid: u64,
    temporary: bool,
) -> Result<PoolMutationPlan, PoolOpError> {
    state.require_writable_active()?;
    let top = state
        .top_vdevs
        .iter()
        .find(|t| t.leaves.iter().any(|l| l.guid == vdev_guid))
        .ok_or(PoolOpError::UnknownGuid)?;
    let online_other = top
        .leaves
        .iter()
        .filter(|l| l.guid != vdev_guid && l.state == LeafState::Online)
        .count();
    match top.kind {
        TopVdevKind::Single => return Err(PoolOpError::NoRedundancy),
        TopVdevKind::Mirror if online_other == 0 => return Err(PoolOpError::NoRedundancy),
        TopVdevKind::Raidz(parity) => {
            let offline_after = top
                .leaves
                .iter()
                .filter(|l| l.guid == vdev_guid || l.state != LeafState::Online)
                .count();
            if offline_after > usize::from(parity) {
                return Err(PoolOpError::NoRedundancy);
            }
        }
        TopVdevKind::Mirror => {}
    }
    Ok(PoolMutationPlan::VdevSetState {
        next_txg: next_txg(state.txg)?,
        vdev_guid,
        new_state: LeafState::Offline { temporary },
    })
}

/// Plans `ZFS_IOC_CLEAR` (`vdev_guid == 0` clears all leaves).
pub fn plan_vdev_clear(
    state: &PoolTopologyState,
    vdev_guid: u64,
) -> Result<PoolMutationPlan, PoolOpError> {
    state.require_writable_active()?;
    if vdev_guid != 0
        && !state
            .top_vdevs
            .iter()
            .any(|t| t.leaves.iter().any(|l| l.guid == vdev_guid))
    {
        return Err(PoolOpError::UnknownGuid);
    }
    Ok(PoolMutationPlan::PoolClear {
        next_txg: next_txg(state.txg)?,
        vdev_guid,
    })
}

/// Plans `ZFS_IOC_VDEV_REMOVE`.
pub fn plan_vdev_remove(
    state: &PoolTopologyState,
    vdev_guid: u64,
) -> Result<PoolMutationPlan, PoolOpError> {
    state.require_writable_active()?;
    if state.checkpoint_txg.is_some() {
        return Err(PoolOpError::IncompatibleWithCheckpoint);
    }
    if state.removal_in_progress {
        return Err(PoolOpError::RemovalInProgress);
    }
    let top = state
        .top_vdevs
        .iter()
        .find(|t| t.guid == vdev_guid)
        .ok_or(PoolOpError::UnknownGuid)?;
    if top.class == TopVdevClass::Data && state.count_active_data_top_vdevs() <= 1 {
        return Err(PoolOpError::LastTopVdev);
    }
    Ok(PoolMutationPlan::VdevRemove {
        next_txg: next_txg(state.txg)?,
        vdev_guid,
    })
}

/// Plans `ZFS_IOC_VDEV_SPLIT` (splits one leaf per mirror top-level vdev into a new pool).
pub fn plan_vdev_split(
    state: &PoolTopologyState,
    new_pool_name: &str,
    new_pool_guid: u64,
    member_guids: &[u64],
) -> Result<PoolMutationPlan, PoolOpError> {
    state.require_writable_active()?;
    if state.checkpoint_txg.is_some() {
        return Err(PoolOpError::IncompatibleWithCheckpoint);
    }
    if new_pool_name.is_empty() || new_pool_guid == 0 || member_guids.is_empty() {
        return Err(PoolOpError::InvalidArg);
    }
    if new_pool_name == state.pool_name {
        return Err(PoolOpError::SamePoolName);
    }
    let mut split_tops = Vec::new();
    for (idx, &g) in member_guids.iter().enumerate() {
        if g == 0 || member_guids[..idx].contains(&g) {
            return Err(PoolOpError::DuplicateGuid);
        }
        let top = state
            .top_vdevs
            .iter()
            .find(|t| t.leaves.iter().any(|l| l.guid == g))
            .ok_or(PoolOpError::UnknownGuid)?;
        if !matches!(top.kind, TopVdevKind::Mirror) || top.leaves.len() < 2 {
            return Err(PoolOpError::NoRedundancy);
        }
        let leaf = top
            .leaves
            .iter()
            .find(|l| l.guid == g)
            .cloned()
            .ok_or(PoolOpError::UnknownGuid)?;
        let remaining_online = top
            .leaves
            .iter()
            .filter(|l| !member_guids.contains(&l.guid) && l.state == LeafState::Online)
            .count();
        if remaining_online == 0 {
            return Err(PoolOpError::NoRedundancy);
        }
        split_tops.push(TopVdevState {
            guid: leaf.guid,
            class: TopVdevClass::Data,
            kind: TopVdevKind::Single,
            ashift: top.ashift,
            leaves: alloc::vec![leaf],
        });
    }
    let split_pool = PoolTopologyState {
        pool_name: String::from(new_pool_name),
        pool_guid: new_pool_guid,
        txg: 1,
        exported: true,
        readonly: false,
        destroyed: false,
        checkpoint_txg: None,
        removal_in_progress: false,
        top_vdevs: split_tops,
    };
    Ok(PoolMutationPlan::VdevSplit {
        next_txg: next_txg(state.txg)?,
        member_guids: member_guids.to_vec(),
        split_pool,
    })
}

/// Commits a validated [`PoolMutationPlan`] to `state` and advances `state.txg`.
pub fn apply_plan(state: &mut PoolTopologyState, plan: PoolMutationPlan) {
    match plan {
        PoolMutationPlan::Import { next_txg, readonly } => {
            state.exported = false;
            state.readonly = readonly;
            state.txg = next_txg;
        }
        PoolMutationPlan::Export { next_txg } => {
            state.exported = true;
            state.txg = next_txg;
        }
        PoolMutationPlan::Destroy { next_txg } => {
            state.destroyed = true;
            state.exported = true;
            state.txg = next_txg;
        }
        PoolMutationPlan::Reguid { next_txg, new_guid } => {
            state.pool_guid = new_guid;
            state.txg = next_txg;
        }
        PoolMutationPlan::Checkpoint { next_txg } => {
            state.checkpoint_txg = Some(next_txg);
            state.txg = next_txg;
        }
        PoolMutationPlan::DiscardCheckpoint { next_txg } => {
            state.checkpoint_txg = None;
            state.txg = next_txg;
        }
        PoolMutationPlan::VdevAdd { next_txg, added } => {
            state.top_vdevs.extend(added);
            state.txg = next_txg;
        }
        PoolMutationPlan::VdevAttach {
            next_txg,
            existing_guid,
            new_leaf,
            replacing,
        } => {
            if let Some(top) = state
                .top_vdevs
                .iter_mut()
                .find(|t| t.leaves.iter().any(|l| l.guid == existing_guid))
            {
                if replacing {
                    if let Some(slot) = top.leaves.iter_mut().find(|l| l.guid == existing_guid) {
                        *slot = new_leaf;
                    }
                } else {
                    if matches!(top.kind, TopVdevKind::Single) {
                        top.kind = TopVdevKind::Mirror;
                    }
                    top.leaves.push(new_leaf);
                }
            }
            state.txg = next_txg;
        }
        PoolMutationPlan::VdevDetach {
            next_txg,
            vdev_guid,
        } => {
            if let Some(top) = state
                .top_vdevs
                .iter_mut()
                .find(|t| t.leaves.iter().any(|l| l.guid == vdev_guid))
            {
                top.leaves.retain(|l| l.guid != vdev_guid);
                if top.leaves.len() == 1 && matches!(top.kind, TopVdevKind::Mirror) {
                    top.kind = TopVdevKind::Single;
                }
            }
            state.txg = next_txg;
        }
        PoolMutationPlan::VdevSetState {
            next_txg,
            vdev_guid,
            new_state,
        } => {
            for top in &mut state.top_vdevs {
                if let Some(leaf) = top.leaves.iter_mut().find(|l| l.guid == vdev_guid) {
                    leaf.state = new_state;
                }
            }
            state.txg = next_txg;
        }
        PoolMutationPlan::PoolClear {
            next_txg,
            vdev_guid,
        } => {
            for top in &mut state.top_vdevs {
                for leaf in &mut top.leaves {
                    if vdev_guid == 0 || leaf.guid == vdev_guid {
                        leaf.errors = 0;
                        if leaf.state == LeafState::Faulted || leaf.state == LeafState::Degraded {
                            leaf.state = LeafState::Online;
                        }
                    }
                }
            }
            state.txg = next_txg;
        }
        PoolMutationPlan::VdevRemove {
            next_txg,
            vdev_guid,
        } => {
            state.top_vdevs.retain(|t| t.guid != vdev_guid);
            state.txg = next_txg;
        }
        PoolMutationPlan::VdevSplit {
            next_txg,
            member_guids,
            ..
        } => {
            for top in &mut state.top_vdevs {
                top.leaves.retain(|l| !member_guids.contains(&l.guid));
                if top.leaves.len() == 1 && matches!(top.kind, TopVdevKind::Mirror) {
                    top.kind = TopVdevKind::Single;
                }
            }
            state.txg = next_txg;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_leaf(guid: u64, path: &str) -> LeafVdev {
        LeafVdev {
            guid,
            path: String::from(path),
            state: LeafState::Online,
            errors: 0,
            replacing: false,
        }
    }

    fn mk_mirror() -> PoolTopologyState {
        plan_pool_create(
            "tank",
            1,
            alloc::vec![TopVdevState {
                guid: 10,
                class: TopVdevClass::Data,
                kind: TopVdevKind::Mirror,
                ashift: 12,
                leaves: alloc::vec![mk_leaf(11, "/dev/sda"), mk_leaf(12, "/dev/sdb")],
            }],
        )
        .expect("create mirror pool")
    }

    #[test]
    fn checkpoint_reguid_and_remove_mutual_exclusion() {
        let mut pool = mk_mirror();
        let cp = plan_pool_checkpoint(&pool).expect("checkpoint");
        apply_plan(&mut pool, cp);
        assert_eq!(pool.checkpoint_txg, Some(2));
        assert_eq!(
            plan_pool_checkpoint(&pool),
            Err(PoolOpError::CheckpointExists)
        );
        assert_eq!(
            plan_pool_reguid(&pool, 99),
            Err(PoolOpError::IncompatibleWithCheckpoint)
        );
        let disc = plan_pool_discard_checkpoint(&pool).expect("discard");
        apply_plan(&mut pool, disc);
        assert_eq!(
            plan_pool_discard_checkpoint(&pool),
            Err(PoolOpError::NoCheckpoint)
        );
        let rg = plan_pool_reguid(&pool, 99).expect("reguid");
        apply_plan(&mut pool, rg);
        assert_eq!(pool.pool_guid, 99);
    }

    #[test]
    fn mirror_offline_detach_attach_replace_and_split() {
        let mut pool = mk_mirror();
        let off = plan_vdev_offline(&pool, 12, true).expect("offline");
        apply_plan(&mut pool, off);
        assert_eq!(
            plan_vdev_offline(&pool, 11, false),
            Err(PoolOpError::NoRedundancy)
        );
        let on = plan_vdev_online(&pool, 12).expect("online");
        apply_plan(&mut pool, on);

        let split = plan_vdev_split(&pool, "tank2", 200, &[12]).expect("split");
        let PoolMutationPlan::VdevSplit { ref split_pool, .. } = split else {
            panic!("expected VdevSplit");
        };
        assert_eq!(split_pool.pool_name, "tank2");
        assert!(split_pool.exported);
        apply_plan(&mut pool, split);
        assert_eq!(pool.top_vdevs[0].kind, TopVdevKind::Single);
        assert_eq!(plan_vdev_detach(&pool, 11), Err(PoolOpError::NoRedundancy));

        let att = plan_vdev_attach(&pool, 11, mk_leaf(13, "/dev/sdc"), false).expect("attach");
        apply_plan(&mut pool, att);
        assert_eq!(pool.top_vdevs[0].kind, TopVdevKind::Mirror);
        assert_eq!(pool.top_vdevs[0].leaves.len(), 2);

        let rep = plan_vdev_attach(&pool, 13, mk_leaf(14, "/dev/sdd"), true).expect("replace");
        apply_plan(&mut pool, rep);
        assert!(pool.contains_guid(14));
        assert!(!pool.contains_guid(13));
    }

    #[test]
    fn clear_resets_errors_and_faulted_state() {
        let mut pool = mk_mirror();
        pool.top_vdevs[0].leaves[0].errors = 5;
        pool.top_vdevs[0].leaves[0].state = LeafState::Faulted;
        let clr = plan_vdev_clear(&pool, 0).expect("clear");
        apply_plan(&mut pool, clr);
        assert_eq!(pool.top_vdevs[0].leaves[0].errors, 0);
        assert_eq!(pool.top_vdevs[0].leaves[0].state, LeafState::Online);
    }

    #[test]
    fn import_export_destroy_and_last_top_vdev_guard() {
        let mut pool = mk_mirror();
        assert_eq!(plan_vdev_remove(&pool, 10), Err(PoolOpError::LastTopVdev));
        assert_eq!(
            plan_pool_export(&pool, true, false),
            Err(PoolOpError::PoolBusy)
        );
        let exp = plan_pool_export(&pool, true, true).expect("force export");
        apply_plan(&mut pool, exp);
        assert!(pool.exported);
        let imp = plan_pool_import(&pool, 1, true).expect("import ro");
        apply_plan(&mut pool, imp);
        assert!(pool.readonly);
        assert_eq!(plan_pool_checkpoint(&pool), Err(PoolOpError::ReadOnly));
        let dst = plan_pool_destroy(&pool, false, false).expect("destroy");
        apply_plan(&mut pool, dst);
        assert!(pool.destroyed);
        assert_eq!(
            plan_pool_import(&pool, 0, false),
            Err(PoolOpError::PoolNotFound)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(2)]
    #[kani::solver(cadical)]
    fn kani_checkpoint_and_reguid_fail_closed_on_readonly_or_checkpoint() {
        let exported: bool = kani::any();
        let readonly: bool = kani::any();
        let destroyed: bool = kani::any();
        let has_cp: bool = kani::any();
        let removal: bool = kani::any();
        let new_guid: u64 = kani::any();
        let pool = PoolTopologyState {
            pool_name: String::new(),
            pool_guid: 42,
            txg: 10,
            exported,
            readonly,
            destroyed,
            checkpoint_txg: if has_cp { Some(9) } else { None },
            removal_in_progress: removal,
            top_vdevs: Vec::new(),
        };
        if let Ok(PoolMutationPlan::Checkpoint { next_txg }) = plan_pool_checkpoint(&pool) {
            assert!(!exported && !readonly && !destroyed && !has_cp && !removal);
            assert_eq!(next_txg, 11);
        }
        if let Ok(PoolMutationPlan::Reguid {
            next_txg,
            new_guid: g,
        }) = plan_pool_reguid(&pool, new_guid)
        {
            assert!(!exported && !readonly && !destroyed && !has_cp);
            assert!(g != 0 && g != 42);
            assert_eq!(next_txg, 11);
        }
    }
}
