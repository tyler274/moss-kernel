//! Host integration trait and deterministic in-memory ZFS backend with
//! transactional checkpoint/commit/rollback semantics.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::limits::ZcpError;

/// Maximum ZFS dataset name length enforced by the reference host.
pub const ZCP_MAX_DATASET_LEN: usize = 255;

/// Kind of ZFS dataset object exposed to channel programs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZcpDatasetKind {
    /// Filesystem dataset.
    Filesystem,
    /// Block volume (ZVOL).
    Volume,
    /// Read-only snapshot (`ds@snap`).
    Snapshot,
    /// Bookmark (`ds#bmark`).
    Bookmark,
}

/// Pure-safe dataset record stored in [`MemoryZcpHost`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZcpDataset {
    /// Dataset kind.
    pub kind: ZcpDatasetKind,
    /// Dataset properties (`name -> value`).
    pub props: BTreeMap<String, String>,
    /// User holds on snapshots (`tag -> timestamp`).
    pub holds: BTreeMap<String, String>,
}

impl ZcpDataset {
    /// Create a new dataset record of `kind`.
    pub const fn new(kind: ZcpDatasetKind) -> Self {
        Self {
            kind,
            props: BTreeMap::new(),
            holds: BTreeMap::new(),
        }
    }
}

/// Backend trait bridging ZCP `zfs.*` calls to a live pool/TXG implementation.
///
/// Implementations must honor [`Self::begin_tx`], [`Self::commit_tx`], and
/// [`Self::rollback_tx`] atomically so aborted or dry-run programs never leak
/// partial mutations.
pub trait ZcpSyncHost {
    /// Return `true` if `path` names an existing dataset, snapshot, or bookmark.
    fn exists(&self, path: &str) -> bool;
    /// Look up property `prop` on `path` (`Ok(None)` if unset).
    fn get_prop(&self, path: &str, prop: &str) -> Result<Option<String>, ZcpError>;
    /// List immediate child filesystems/volumes of `path`.
    fn list_children(&self, path: &str) -> Result<Vec<String>, ZcpError>;
    /// List snapshots directly belonging to `path`.
    fn list_snapshots(&self, path: &str) -> Result<Vec<String>, ZcpError>;
    /// List bookmarks directly belonging to `path`.
    fn list_bookmarks(&self, path: &str) -> Result<Vec<String>, ZcpError>;
    /// List user hold tags attached to snapshot `snap`.
    fn list_holds(&self, snap: &str) -> Result<Vec<String>, ZcpError>;

    /// Begin a transactional sync-task scope.
    fn begin_tx(&mut self) -> Result<(), ZcpError>;
    /// Commit all staged mutations in the active transaction.
    fn commit_tx(&mut self) -> Result<(), ZcpError>;
    /// Roll back all staged mutations in the active transaction.
    fn rollback_tx(&mut self);

    /// Check whether creating snapshot `snap` (`ds@name`) would succeed.
    fn check_snapshot(&self, snap: &str) -> Result<(), ZcpError>;
    /// Create snapshot `snap` (`ds@name`).
    fn sync_snapshot(&mut self, snap: &str) -> Result<(), ZcpError>;

    /// Check whether destroying `path` would succeed.
    fn check_destroy(&self, path: &str, defer: bool) -> Result<(), ZcpError>;
    /// Destroy `path`.
    fn sync_destroy(&mut self, path: &str, defer: bool) -> Result<(), ZcpError>;

    /// Check whether setting `prop = val` on `path` would succeed.
    fn check_set_prop(&self, path: &str, prop: &str, val: &str) -> Result<(), ZcpError>;
    /// Set `prop = val` on `path`.
    fn sync_set_prop(&mut self, path: &str, prop: &str, val: &str) -> Result<(), ZcpError>;

    /// Check whether placing hold `tag` on snapshot `snap` would succeed.
    fn check_hold(&self, snap: &str, tag: &str) -> Result<(), ZcpError>;
    /// Place hold `tag` on snapshot `snap`.
    fn sync_hold(&mut self, snap: &str, tag: &str) -> Result<(), ZcpError>;

    /// Check whether releasing hold `tag` on snapshot `snap` would succeed.
    fn check_release(&self, snap: &str, tag: &str) -> Result<(), ZcpError>;
    /// Release hold `tag` on snapshot `snap`.
    fn sync_release(&mut self, snap: &str, tag: &str) -> Result<(), ZcpError>;

    /// Check whether creating `bookmark` from snapshot `source` would succeed.
    fn check_bookmark(&self, source: &str, bookmark: &str) -> Result<(), ZcpError>;
    /// Create `bookmark` from snapshot `source`.
    fn sync_bookmark(&mut self, source: &str, bookmark: &str) -> Result<(), ZcpError>;

    /// Check whether rolling back `dataset` to its latest snapshot would succeed.
    fn check_rollback(&self, dataset: &str) -> Result<(), ZcpError>;
    /// Roll back `dataset` to its latest snapshot.
    fn sync_rollback(&mut self, dataset: &str) -> Result<(), ZcpError>;
}

fn validate_name(path: &str) -> Result<(), ZcpError> {
    if path.is_empty() {
        return Err(ZcpError::InvalidArg);
    }
    if path.len() > ZCP_MAX_DATASET_LEN {
        return Err(ZcpError::NameTooLong);
    }
    if path.bytes().any(|b| b == 0 || b == b' ' || b == b'\n') {
        return Err(ZcpError::InvalidArg);
    }
    Ok(())
}

/// Pure-safe in-memory reference [`ZcpSyncHost`] with exact snapshot/rollback
/// checkpoints, suitable for unit tests, Miri, and CLI dry-run simulation.
#[derive(Clone, Debug, Default)]
pub struct MemoryZcpHost {
    datasets: BTreeMap<String, ZcpDataset>,
    checkpoint: Option<BTreeMap<String, ZcpDataset>>,
    /// Count of committed transactions (useful for verification tests).
    pub committed_txs: u64,
    /// Count of rolled-back transactions (useful for verification tests).
    pub rolled_back_txs: u64,
}

impl MemoryZcpHost {
    /// Create an empty in-memory ZCP host.
    pub const fn new() -> Self {
        Self {
            datasets: BTreeMap::new(),
            checkpoint: None,
            committed_txs: 0,
            rolled_back_txs: 0,
        }
    }

    /// Insert a filesystem, volume, snapshot, or bookmark directly (test setup).
    pub fn insert_dataset(&mut self, path: &str, kind: ZcpDatasetKind) -> Result<(), ZcpError> {
        validate_name(path)?;
        self.datasets
            .insert(String::from(path), ZcpDataset::new(kind));
        Ok(())
    }

    /// Borrow all current datasets.
    pub const fn datasets(&self) -> &BTreeMap<String, ZcpDataset> {
        &self.datasets
    }

    fn has_direct_children(&self, path: &str) -> bool {
        let prefix = format!("{path}/");
        self.datasets.keys().any(|k| k.starts_with(&prefix))
    }

    fn has_snapshots(&self, path: &str) -> bool {
        let prefix = format!("{path}@");
        self.datasets.keys().any(|k| k.starts_with(&prefix))
    }
}

impl ZcpSyncHost for MemoryZcpHost {
    fn exists(&self, path: &str) -> bool {
        self.datasets.contains_key(path)
    }

    fn get_prop(&self, path: &str, prop: &str) -> Result<Option<String>, ZcpError> {
        validate_name(path)?;
        let ds = self.datasets.get(path).ok_or(ZcpError::NotFound)?;
        Ok(ds.props.get(prop).cloned())
    }

    fn list_children(&self, path: &str) -> Result<Vec<String>, ZcpError> {
        validate_name(path)?;
        if !self.datasets.contains_key(path) {
            return Err(ZcpError::NotFound);
        }
        let prefix = format!("{path}/");
        let mut out = Vec::new();
        for (name, ds) in &self.datasets {
            if matches!(ds.kind, ZcpDatasetKind::Filesystem | ZcpDatasetKind::Volume)
                && let Some(rest) = name.strip_prefix(&prefix)
                && !rest.contains('/')
            {
                out.push(name.clone());
            }
        }
        Ok(out)
    }

    fn list_snapshots(&self, path: &str) -> Result<Vec<String>, ZcpError> {
        validate_name(path)?;
        if !self.datasets.contains_key(path) {
            return Err(ZcpError::NotFound);
        }
        let prefix = format!("{path}@");
        let mut out = Vec::new();
        for (name, ds) in &self.datasets {
            if ds.kind == ZcpDatasetKind::Snapshot && name.starts_with(&prefix) {
                out.push(name.clone());
            }
        }
        Ok(out)
    }

    fn list_bookmarks(&self, path: &str) -> Result<Vec<String>, ZcpError> {
        validate_name(path)?;
        if !self.datasets.contains_key(path) {
            return Err(ZcpError::NotFound);
        }
        let prefix = format!("{path}#");
        let mut out = Vec::new();
        for (name, ds) in &self.datasets {
            if ds.kind == ZcpDatasetKind::Bookmark && name.starts_with(&prefix) {
                out.push(name.clone());
            }
        }
        Ok(out)
    }

    fn list_holds(&self, snap: &str) -> Result<Vec<String>, ZcpError> {
        validate_name(snap)?;
        let ds = self.datasets.get(snap).ok_or(ZcpError::NotFound)?;
        if ds.kind != ZcpDatasetKind::Snapshot {
            return Err(ZcpError::InvalidArg);
        }
        Ok(ds.holds.keys().cloned().collect())
    }

    fn begin_tx(&mut self) -> Result<(), ZcpError> {
        if self.checkpoint.is_some() {
            return Err(ZcpError::Busy);
        }
        self.checkpoint = Some(self.datasets.clone());
        Ok(())
    }

    fn commit_tx(&mut self) -> Result<(), ZcpError> {
        if self.checkpoint.take().is_none() {
            return Err(ZcpError::InvalidArg);
        }
        self.committed_txs = self.committed_txs.saturating_add(1);
        Ok(())
    }

    fn rollback_tx(&mut self) {
        if let Some(prev) = self.checkpoint.take() {
            self.datasets = prev;
            self.rolled_back_txs = self.rolled_back_txs.saturating_add(1);
        }
    }

    fn check_snapshot(&self, snap: &str) -> Result<(), ZcpError> {
        validate_name(snap)?;
        let Some((parent, tag)) = snap.split_once('@') else {
            return Err(ZcpError::InvalidArg);
        };
        if tag.is_empty() || tag.contains('@') || tag.contains('#') || tag.contains('/') {
            return Err(ZcpError::InvalidArg);
        }
        let Some(pds) = self.datasets.get(parent) else {
            return Err(ZcpError::NotFound);
        };
        if !matches!(
            pds.kind,
            ZcpDatasetKind::Filesystem | ZcpDatasetKind::Volume
        ) {
            return Err(ZcpError::InvalidArg);
        }
        if self.datasets.contains_key(snap) {
            return Err(ZcpError::AlreadyExists);
        }
        Ok(())
    }

    fn sync_snapshot(&mut self, snap: &str) -> Result<(), ZcpError> {
        self.check_snapshot(snap)?;
        self.datasets.insert(
            String::from(snap),
            ZcpDataset::new(ZcpDatasetKind::Snapshot),
        );
        Ok(())
    }

    fn check_destroy(&self, path: &str, defer: bool) -> Result<(), ZcpError> {
        validate_name(path)?;
        let ds = self.datasets.get(path).ok_or(ZcpError::NotFound)?;
        if matches!(ds.kind, ZcpDatasetKind::Filesystem | ZcpDatasetKind::Volume)
            && (self.has_direct_children(path) || self.has_snapshots(path))
        {
            return Err(ZcpError::Busy);
        }
        if ds.kind == ZcpDatasetKind::Snapshot && !defer && !ds.holds.is_empty() {
            return Err(ZcpError::Busy);
        }
        Ok(())
    }

    fn sync_destroy(&mut self, path: &str, defer: bool) -> Result<(), ZcpError> {
        self.check_destroy(path, defer)?;
        self.datasets.remove(path);
        Ok(())
    }

    fn check_set_prop(&self, path: &str, prop: &str, _val: &str) -> Result<(), ZcpError> {
        validate_name(path)?;
        if prop.is_empty() || prop.len() > 255 {
            return Err(ZcpError::InvalidArg);
        }
        if !self.datasets.contains_key(path) {
            return Err(ZcpError::NotFound);
        }
        Ok(())
    }

    fn sync_set_prop(&mut self, path: &str, prop: &str, val: &str) -> Result<(), ZcpError> {
        self.check_set_prop(path, prop, val)?;
        let ds = self.datasets.get_mut(path).ok_or(ZcpError::NotFound)?;
        ds.props.insert(String::from(prop), String::from(val));
        Ok(())
    }

    fn check_hold(&self, snap: &str, tag: &str) -> Result<(), ZcpError> {
        validate_name(snap)?;
        if tag.is_empty() || tag.len() > 255 {
            return Err(ZcpError::InvalidArg);
        }
        let ds = self.datasets.get(snap).ok_or(ZcpError::NotFound)?;
        if ds.kind != ZcpDatasetKind::Snapshot {
            return Err(ZcpError::InvalidArg);
        }
        if ds.holds.contains_key(tag) {
            return Err(ZcpError::AlreadyExists);
        }
        Ok(())
    }

    fn sync_hold(&mut self, snap: &str, tag: &str) -> Result<(), ZcpError> {
        self.check_hold(snap, tag)?;
        let ds = self.datasets.get_mut(snap).ok_or(ZcpError::NotFound)?;
        ds.holds.insert(String::from(tag), String::from("0"));
        Ok(())
    }

    fn check_release(&self, snap: &str, tag: &str) -> Result<(), ZcpError> {
        validate_name(snap)?;
        if tag.is_empty() {
            return Err(ZcpError::InvalidArg);
        }
        let ds = self.datasets.get(snap).ok_or(ZcpError::NotFound)?;
        if ds.kind != ZcpDatasetKind::Snapshot {
            return Err(ZcpError::InvalidArg);
        }
        if !ds.holds.contains_key(tag) {
            return Err(ZcpError::NotFound);
        }
        Ok(())
    }

    fn sync_release(&mut self, snap: &str, tag: &str) -> Result<(), ZcpError> {
        self.check_release(snap, tag)?;
        let ds = self.datasets.get_mut(snap).ok_or(ZcpError::NotFound)?;
        ds.holds.remove(tag);
        Ok(())
    }

    fn check_bookmark(&self, source: &str, bookmark: &str) -> Result<(), ZcpError> {
        validate_name(source)?;
        validate_name(bookmark)?;
        let src_ds = self.datasets.get(source).ok_or(ZcpError::NotFound)?;
        if !matches!(
            src_ds.kind,
            ZcpDatasetKind::Snapshot | ZcpDatasetKind::Bookmark
        ) {
            return Err(ZcpError::InvalidArg);
        }
        let Some((parent, bname)) = bookmark.split_once('#') else {
            return Err(ZcpError::InvalidArg);
        };
        if bname.is_empty() || bname.contains('@') || bname.contains('#') || bname.contains('/') {
            return Err(ZcpError::InvalidArg);
        }
        if !self.datasets.contains_key(parent) {
            return Err(ZcpError::NotFound);
        }
        if self.datasets.contains_key(bookmark) {
            return Err(ZcpError::AlreadyExists);
        }
        Ok(())
    }

    fn sync_bookmark(&mut self, source: &str, bookmark: &str) -> Result<(), ZcpError> {
        self.check_bookmark(source, bookmark)?;
        self.datasets.insert(
            String::from(bookmark),
            ZcpDataset::new(ZcpDatasetKind::Bookmark),
        );
        Ok(())
    }

    fn check_rollback(&self, dataset: &str) -> Result<(), ZcpError> {
        validate_name(dataset)?;
        let ds = self.datasets.get(dataset).ok_or(ZcpError::NotFound)?;
        if !matches!(ds.kind, ZcpDatasetKind::Filesystem | ZcpDatasetKind::Volume) {
            return Err(ZcpError::InvalidArg);
        }
        if !self.has_snapshots(dataset) {
            return Err(ZcpError::NotFound);
        }
        Ok(())
    }

    fn sync_rollback(&mut self, dataset: &str) -> Result<(), ZcpError> {
        self.check_rollback(dataset)
    }
}
