//! OpenZFS MOS / DSL pool, dataset, snapshot, and clone traversal.
//!
//! Opens a vdev via its validated labels and highest-TXG uberblock, reads the
//! Meta Object Set (MOS), lists datasets and snapshots recursively, and opens
//! live datasets, snapshots (`pool/ds@snap`), CoW clones, and encrypted datasets
//! (with automatic encryption-root PBKDF2 parameter inheritance).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::BlockDevice;
use crate::crypto::{WrappingKey, ZioCryptKey};
use crate::dmu::{
    DslDatasetPhys, DslDirPhys, ObjsetPhys, OnDiskCryptoKey, read_dnode, read_mos_directory_info,
    read_zap_entries, zap_lookup,
};
use crate::error::ZfsError;
use crate::label::{VdevProbe, probe_vdev, probe_vdev_with_max_txg};
use crate::mirror::MirrorVdev;
use crate::raidz::RaidzVdev;
use crate::zio::{ZioReadContext, read_block};

/// Key material supplied when opening an encrypted dataset or snapshot.
#[derive(Clone, Copy, Default)]
pub enum DatasetKey<'a> {
    /// Unencrypted dataset (or fail-closed if encrypted).
    #[default]
    None,
    /// Raw 32-byte key (`keyformat=raw`).
    Raw(&'a [u8]),
    /// Passphrase bytes (`keyformat=passphrase`, derived via on-disk PBKDF2-HMAC-SHA1).
    Passphrase(&'a [u8]),
    /// Pre-derived wrapping key.
    Wrapping(&'a WrappingKey),
}

/// Metadata summary for a dataset discovered in the pool MOS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatasetInfo {
    /// Full hierarchical dataset name (e.g. `"plain/nested/deep"`).
    pub name: String,
    /// MOS object ID of this dataset's `dsl_dir`.
    pub dsl_dir_obj: u64,
    /// MOS object ID of the active head `dsl_dataset`.
    pub head_dataset_obj: u64,
    /// MOS object ID of the origin snapshot (`0` unless this dataset is a CoW clone).
    pub origin_snap_obj: u64,
    /// Whether this dataset has an on-disk `com.datto:crypto_key_obj` encryption key.
    pub is_encrypted: bool,
    pub creation_time: u64,
    pub used_bytes: u64,
    pub referenced_bytes: u64,
}

/// Metadata summary for a snapshot belonging to a dataset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// Short snapshot name (the part after `@`, e.g. `"snap1"`).
    pub name: String,
    /// MOS object ID of this snapshot's `dsl_dataset`.
    pub dataset_obj: u64,
    pub creation_txg: u64,
    pub creation_time: u64,
    pub guid: u64,
    pub referenced_bytes: u64,
    pub unique_bytes: u64,
}

/// An opened dataset or snapshot ready for ZPL or raw DMU access.
pub struct OpenedDataset {
    /// Full dataset or snapshot specification (e.g. `"plain/nested@snap1"`).
    pub name: String,
    /// Owning `dsl_dir` object ID in the MOS.
    pub dsl_dir_obj: u64,
    /// Opened `dsl_dataset` object ID in the MOS.
    pub dataset_obj: u64,
    /// Parsed `dsl_dataset_phys_t` metadata.
    pub dsl_dataset: DslDatasetPhys,
    /// Verified (and decrypted, if encrypted) `objset_phys_t`.
    pub objset: ObjsetPhys,
    /// Pool-wide 32-byte checksum salt (`org.illumos:checksum_salt`), if present.
    pub checksum_salt: Option<[u8; 32]>,
    /// Unwrapped dataset encryption key, if this dataset is encrypted.
    pub crypt_key: Option<ZioCryptKey>,
}

impl OpenedDataset {
    /// Build a [`ZioReadContext`] borrowing this dataset's checksum salt and optional crypto key.
    #[must_use]
    pub fn zio_context(&self) -> ZioReadContext<'_> {
        ZioReadContext {
            checksum_salt: self.checksum_salt,
            crypt_key: self.crypt_key.as_ref(),
        }
    }

    /// Returns `true` if this opened handle refers to a read-only snapshot.
    #[must_use]
    pub const fn is_snapshot(&self) -> bool {
        self.dsl_dataset.is_snapshot()
    }
}

/// An opened OpenZFS pool anchored at its elected uberblock and MOS.
pub struct ZfsPool<D: BlockDevice> {
    dev: D,
    probe: VdevProbe,
    mos: ObjsetPhys,
    root_dsl_dir_obj: u64,
    checksum_salt: Option<[u8; 32]>,
}

impl<D: BlockDevice> ZfsPool<D> {
    /// Probe the vdev labels, elect the highest-TXG uberblock, and open the MOS.
    pub fn open(dev: D) -> Result<Self, ZfsError> {
        let probe = probe_vdev(&dev)?;
        Self::from_probe(dev, probe)
    }

    /// Probe the vdev and open the pool at or below `max_txg` (historical TXG rewind).
    pub fn open_at_txg(dev: D, max_txg: u64) -> Result<Self, ZfsError> {
        let probe = probe_vdev_with_max_txg(&dev, Some(max_txg))?;
        Self::from_probe(dev, probe)
    }

    /// Open a pool directly from an already-elected [`VdevProbe`] (used for multi-disk RAIDZ pools).
    pub fn open_with_probe(dev: D, probe: VdevProbe) -> Result<Self, ZfsError> {
        Self::from_probe(dev, probe)
    }

    fn from_probe(dev: D, probe: VdevProbe) -> Result<Self, ZfsError> {
        let rootbp = probe.active_uberblock.uberblock.rootbp;
        let base_ctx = ZioReadContext::default();
        let mos_bytes = read_block(&dev, &rootbp, &base_ctx)?.data;
        let mos = ObjsetPhys::parse(&mos_bytes, rootbp.byte_order())?;
        let (root_dsl_dir_obj, checksum_salt) = read_mos_directory_info(&dev, &mos)?;
        Ok(Self {
            dev,
            probe,
            mos,
            root_dsl_dir_obj,
            checksum_salt,
        })
    }

    /// Underlying block device reference.
    #[must_use]
    pub const fn device(&self) -> &D {
        &self.dev
    }

    /// Vdev probe results (labels, active uberblock, scan statistics).
    #[must_use]
    pub const fn probe(&self) -> &VdevProbe {
        &self.probe
    }

    /// Pool name from the best vdev label.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.probe.best_label().config.name
    }

    /// Pool GUID from the best vdev label.
    #[must_use]
    pub fn pool_guid(&self) -> u64 {
        self.probe.best_label().config.pool_guid
    }

    /// Pool `ashift` (sector shift, e.g. `12` for 4 KiB).
    #[must_use]
    pub const fn ashift(&self) -> u64 {
        self.probe.ashift
    }

    /// Active uberblock TXG.
    #[must_use]
    pub const fn txg(&self) -> u64 {
        self.probe.active_uberblock.uberblock.txg
    }

    /// Pool `org.illumos:checksum_salt` (32 bytes for keyed BLAKE3), if present.
    #[must_use]
    pub const fn checksum_salt(&self) -> Option<[u8; 32]> {
        self.checksum_salt
    }

    /// Parsed Meta Object Set (`MOS`) objset header.
    #[must_use]
    pub const fn mos(&self) -> &ObjsetPhys {
        &self.mos
    }

    /// Default [`ZioReadContext`] for unencrypted MOS reads (includes pool checksum salt).
    #[must_use]
    pub const fn mos_context(&self) -> ZioReadContext<'_> {
        ZioReadContext {
            checksum_salt: self.checksum_salt,
            crypt_key: None,
        }
    }

    /// Resolve the pool's `bootfs` to a live filesystem name without unlocking it.
    /// Only an unset property returns `None`; a stale object must not select the pool root.
    pub fn bootfs(&self) -> Result<Option<String>, ZfsError> {
        let ctx = self.mos_context();
        let directory = read_dnode(&self.dev, &self.mos.meta_dnode, 1, &ctx)?;
        let props_obj = match zap_lookup(&self.dev, &directory, "pool_props", &ctx) {
            Ok(entry) => entry.as_u64()?,
            Err(ZfsError::ZapKeyNotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        let props = read_dnode(&self.dev, &self.mos.meta_dnode, props_obj, &ctx)?;
        let target = match zap_lookup(&self.dev, &props, "bootfs", &ctx) {
            Ok(entry) => entry.as_u64()?,
            Err(ZfsError::ZapKeyNotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        if target == 0 {
            return Ok(None);
        }
        // OpenZFS stores the objset ID (DSL dataset object), not the DSL directory.
        self.list_datasets()?
            .into_iter()
            .find(|ds| ds.head_dataset_obj == target)
            .map(|ds| Some(ds.name))
            .ok_or(ZfsError::DatasetNotFound)
    }

    /// Recursively list all user datasets in the pool (excluding internal `$ORIGIN`/`$FREE`/`$MOS`).
    pub fn list_datasets(&self) -> Result<Vec<DatasetInfo>, ZfsError> {
        let mut out = Vec::new();
        let root_name = String::from(self.name());
        self.walk_datasets(self.root_dsl_dir_obj, &root_name, 0, &mut out)?;
        Ok(out)
    }

    /// Read MOS `features_for_read` and `features_for_write` refcounts (`feature_guid -> refcount`).
    pub fn pool_features(&self) -> Result<alloc::collections::BTreeMap<String, u64>, ZfsError> {
        let mos_ctx = ZioReadContext {
            checksum_salt: self.checksum_salt,
            crypt_key: None,
        };
        crate::props::read_pool_features(&self.dev, &self.mos, &mos_ctx)
    }

    /// Read all entries from the MOS `pool_props` ZAP (`DMU_POOL_PROPS`).
    pub fn pool_props(&self) -> Result<alloc::collections::BTreeMap<String, String>, ZfsError> {
        let mos_ctx = ZioReadContext {
            checksum_salt: self.checksum_salt,
            crypt_key: None,
        };
        crate::props::read_pool_props(&self.dev, &self.mos, &mos_ctx)
    }

    /// Read effective dataset properties from `dsl_dir.dd_props_zapobj` (including inherited
    /// properties from ancestor directories).
    pub fn dataset_props(
        &self,
        dataset_name: &str,
    ) -> Result<alloc::collections::BTreeMap<String, (String, String)>, ZfsError> {
        let ds = self
            .list_datasets()?
            .into_iter()
            .find(|d| d.name == dataset_name)
            .ok_or(ZfsError::DatasetNotFound)?;
        let mos_ctx = ZioReadContext {
            checksum_salt: self.checksum_salt,
            crypt_key: None,
        };
        crate::props::read_dataset_props(
            &self.dev,
            &self.mos,
            ds.dsl_dir_obj,
            dataset_name,
            &mos_ctx,
        )
    }

    /// Resolve a locked dataset's wrapping-key owner using the full `list_datasets` result.
    /// Only plaintext datasets return `None`; a dangling root is an error.
    pub fn encryption_root<'a>(
        &self,
        dataset: &DatasetInfo,
        datasets: &'a [DatasetInfo],
    ) -> Result<Option<&'a DatasetInfo>, ZfsError> {
        let Some(root_obj) = self.encryption_root_obj(dataset.dsl_dir_obj)? else {
            return Ok(None);
        };
        // DSL_CRYPTO_ROOT_DDOBJ identifies a directory, not a head dataset like bootfs.
        let root = datasets
            .iter()
            .find(|d| d.dsl_dir_obj == root_obj)
            .ok_or(ZfsError::DatasetNotFound)?;
        if root_obj != dataset.dsl_dir_obj && self.encryption_root_obj(root_obj)? != Some(root_obj)
        {
            return Err(ZfsError::InvalidDmuObject("invalid encryption root"));
        }
        Ok(Some(root))
    }

    fn encryption_root_obj(&self, dir: u64) -> Result<Option<u64>, ZfsError> {
        let ctx = self.mos_context();
        let dd = read_dnode(&self.dev, &self.mos.meta_dnode, dir, &ctx)?;
        // Legacy DSL directories have no ZAP to search.
        const DMU_OT_DSL_DIR: u8 = 12;
        if dd.dn_type == DMU_OT_DSL_DIR {
            return Ok(None);
        }
        let key_obj = match zap_lookup(&self.dev, &dd, "com.datto:crypto_key_obj", &ctx) {
            Ok(entry) => entry.as_u64()?,
            Err(ZfsError::ZapKeyNotFound) => return Ok(None),
            Err(err) => return Err(err),
        };
        let key = read_dnode(&self.dev, &self.mos.meta_dnode, key_obj, &ctx)?;
        let root = zap_lookup(&self.dev, &key, "DSL_CRYPTO_ROOT_DDOBJ", &ctx)?;
        Ok(Some(root.as_u64()?))
    }

    fn walk_datasets(
        &self,
        dsl_dir_obj: u64,
        full_name: &str,
        depth: usize,
        out: &mut Vec<DatasetInfo>,
    ) -> Result<(), ZfsError> {
        if depth > 32 {
            return Err(ZfsError::RecursionLimitExceeded { max_depth: 32 });
        }
        let ctx = self.mos_context();
        let dd_dn = read_dnode(&self.dev, &self.mos.meta_dnode, dsl_dir_obj, &ctx)?;
        let dd = DslDirPhys::parse(&dd_dn.bonus, dd_dn.endian)?;

        let is_encrypted = zap_lookup(&self.dev, &dd_dn, "com.datto:crypto_key_obj", &ctx).is_ok();
        let referenced_bytes = if dd.head_dataset_obj != 0 {
            let head_dn = read_dnode(&self.dev, &self.mos.meta_dnode, dd.head_dataset_obj, &ctx)?;
            DslDatasetPhys::parse(&head_dn.bonus, head_dn.endian)?.referenced_bytes
        } else {
            0
        };

        out.push(DatasetInfo {
            name: String::from(full_name),
            dsl_dir_obj,
            head_dataset_obj: dd.head_dataset_obj,
            origin_snap_obj: dd.origin_obj,
            is_encrypted,
            creation_time: dd.creation_time,
            used_bytes: dd.used_bytes,
            referenced_bytes,
        });

        if dd.child_dir_zapobj != 0 {
            let child_dn = read_dnode(&self.dev, &self.mos.meta_dnode, dd.child_dir_zapobj, &ctx)?;
            let mut entries = read_zap_entries(&self.dev, &child_dn, &ctx)?;
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            for entry in entries {
                if entry.name.starts_with('$') {
                    continue;
                }
                let child_obj = entry.as_u64()?;
                let child_full = format!("{full_name}/{}", entry.name);
                self.walk_datasets(child_obj, &child_full, depth + 1, out)?;
            }
        }
        Ok(())
    }

    /// Resolve a dataset path (`""`, `"pool"`, `"pool/child"`, or `"child/deep"`) to its
    /// `dsl_dir` object ID and inherited PBKDF2 `(salt, iters)` from any ancestor encryption root.
    fn resolve_dsl_dir(&self, dataset_path: &str) -> Result<(u64, Option<(u64, u64)>), ZfsError> {
        let ctx = self.mos_context();
        let pool_name = self.name();
        let trimmed = dataset_path.trim_matches('/');

        let mut parts: Vec<&str> = if trimmed.is_empty() {
            Vec::new()
        } else {
            trimmed.split('/').collect()
        };
        if parts.first().copied() == Some(pool_name) {
            parts.remove(0);
        }

        let mut cur_dir = self.root_dsl_dir_obj;
        let mut inherited_pbkdf2 = self.extract_dir_pbkdf2(cur_dir);

        for comp in parts {
            if comp.is_empty() {
                continue;
            }
            let dd_dn = read_dnode(&self.dev, &self.mos.meta_dnode, cur_dir, &ctx)?;
            let dd = DslDirPhys::parse(&dd_dn.bonus, dd_dn.endian)?;
            if dd.child_dir_zapobj == 0 {
                return Err(ZfsError::DatasetNotFound);
            }
            let child_dn = read_dnode(&self.dev, &self.mos.meta_dnode, dd.child_dir_zapobj, &ctx)?;
            cur_dir = match zap_lookup(&self.dev, &child_dn, comp, &ctx) {
                Ok(e) => e.as_u64()?,
                Err(ZfsError::ZapKeyNotFound) => return Err(ZfsError::DatasetNotFound),
                Err(e) => return Err(e),
            };
            if let Some(params) = self.extract_dir_pbkdf2(cur_dir) {
                inherited_pbkdf2 = Some(params);
            }
        }

        Ok((cur_dir, inherited_pbkdf2))
    }

    /// PBKDF2 `(salt, iters)` for a passphrase key on `dsl_dir_obj`: its own on-disk
    /// values, else those of its encryption root (`DSL_CRYPTO_ROOT_DDOBJ`), else the
    /// nearest path ancestor's. The root is preferred because a clone or renamed
    /// dataset's encryption root need not be a path ancestor.
    fn pbkdf2_params(
        &self,
        dsl_dir_obj: u64,
        on_disk: &OnDiskCryptoKey,
        path_inherited: Option<(u64, u64)>,
    ) -> Result<(u64, u64), ZfsError> {
        if let (Some(salt), Some(iters)) = (on_disk.pbkdf2_salt, on_disk.pbkdf2_iters) {
            return Ok((salt, iters));
        }
        let from_root = if on_disk.root_ddobj != dsl_dir_obj {
            self.extract_dir_pbkdf2(on_disk.root_ddobj)
        } else {
            None
        };
        from_root
            .or(path_inherited)
            .ok_or(ZfsError::MissingConfigField("pbkdf2salt"))
    }

    fn extract_dir_pbkdf2(&self, dsl_dir_obj: u64) -> Option<(u64, u64)> {
        let ctx = self.mos_context();
        let key =
            OnDiskCryptoKey::load_for_dsl_dir(&self.dev, &self.mos, dsl_dir_obj, &ctx).ok()?;
        match (key.pbkdf2_salt, key.pbkdf2_iters) {
            (Some(salt), Some(iters)) => Some((salt, iters)),
            _ => None,
        }
    }

    /// List all snapshots of `dataset_path` (sorted by `creation_txg`, then name).
    pub fn list_snapshots(&self, dataset_path: &str) -> Result<Vec<SnapshotInfo>, ZfsError> {
        let ctx = self.mos_context();
        let (dsl_dir_obj, _) = self.resolve_dsl_dir(dataset_path)?;
        let dd_dn = read_dnode(&self.dev, &self.mos.meta_dnode, dsl_dir_obj, &ctx)?;
        let dd = DslDirPhys::parse(&dd_dn.bonus, dd_dn.endian)?;
        if dd.head_dataset_obj == 0 {
            return Ok(Vec::new());
        }
        let head_dn = read_dnode(&self.dev, &self.mos.meta_dnode, dd.head_dataset_obj, &ctx)?;
        let head_ds = DslDatasetPhys::parse(&head_dn.bonus, head_dn.endian)?;
        if head_ds.snapnames_zapobj == 0 {
            return Ok(Vec::new());
        }

        let snap_zap_dn = read_dnode(
            &self.dev,
            &self.mos.meta_dnode,
            head_ds.snapnames_zapobj,
            &ctx,
        )?;
        let entries = read_zap_entries(&self.dev, &snap_zap_dn, &ctx)?;
        let mut snaps = Vec::with_capacity(entries.len());
        for entry in entries {
            let snap_obj = entry.as_u64()?;
            let snap_dn = read_dnode(&self.dev, &self.mos.meta_dnode, snap_obj, &ctx)?;
            let snap_ds = DslDatasetPhys::parse(&snap_dn.bonus, snap_dn.endian)?;
            snaps.push(SnapshotInfo {
                name: entry.name,
                dataset_obj: snap_obj,
                creation_txg: snap_ds.creation_txg,
                creation_time: snap_ds.creation_time,
                guid: snap_ds.guid,
                referenced_bytes: snap_ds.referenced_bytes,
                unique_bytes: snap_ds.unique_bytes,
            });
        }
        snaps.sort_by(|a, b| {
            a.creation_txg
                .cmp(&b.creation_txg)
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(snaps)
    }

    /// Lists user holds (`(tag, timestamp)`) attached to `<dataset_path>@<snap_name>`.
    pub fn list_holds(
        &self,
        dataset_path: &str,
        snap_name: &str,
    ) -> Result<Vec<(String, u64)>, ZfsError> {
        let ctx = self.mos_context();
        let (dsl_dir_obj, _) = self.resolve_dsl_dir(dataset_path)?;
        let dd_dn = read_dnode(&self.dev, &self.mos.meta_dnode, dsl_dir_obj, &ctx)?;
        let dd = DslDirPhys::parse(&dd_dn.bonus, dd_dn.endian)?;
        if dd.head_dataset_obj == 0 {
            return Err(ZfsError::DatasetNotFound);
        }
        let head_dn = read_dnode(&self.dev, &self.mos.meta_dnode, dd.head_dataset_obj, &ctx)?;
        let head_ds = DslDatasetPhys::parse(&head_dn.bonus, head_dn.endian)?;
        if head_ds.snapnames_zapobj == 0 {
            return Err(ZfsError::SnapshotNotFound);
        }
        let snap_zap_dn = read_dnode(
            &self.dev,
            &self.mos.meta_dnode,
            head_ds.snapnames_zapobj,
            &ctx,
        )?;
        let snap_obj = zap_lookup(&self.dev, &snap_zap_dn, snap_name, &ctx)
            .map_err(|e| match e {
                ZfsError::ZapKeyNotFound => ZfsError::SnapshotNotFound,
                other => other,
            })?
            .as_u64()?;
        let snap_dn = read_dnode(&self.dev, &self.mos.meta_dnode, snap_obj, &ctx)?;
        let snap_ds = DslDatasetPhys::parse(&snap_dn.bonus, snap_dn.endian)?;
        if snap_ds.userrefs_obj == 0 {
            return Ok(Vec::new());
        }
        let ur_dn = read_dnode(&self.dev, &self.mos.meta_dnode, snap_ds.userrefs_obj, &ctx)?;
        let mut holds = Vec::new();
        for ent in read_zap_entries(&self.dev, &ur_dn, &ctx)? {
            let ts = ent.as_u64()?;
            holds.push((ent.name, ts));
        }
        holds.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(holds)
    }

    /// Open an explicitly selected encrypted filesystem head for a read-only mount.
    /// Unlike `open_dataset`, never interpret an empty or relative name as a pool path.
    pub fn open_encrypted_head(
        &self,
        name: &str,
        key: DatasetKey<'_>,
    ) -> Result<OpenedDataset, ZfsError> {
        let mut components = name.split('/');
        if components.next() != Some(self.name())
            || components.any(str::is_empty)
            || name.contains('@')
        {
            return Err(ZfsError::DatasetNotFound);
        }
        let dataset = self.open_dataset(name, key)?;
        if dataset.crypt_key.is_none() {
            return Err(ZfsError::InvalidDmuObject("expected an encrypted dataset"));
        }
        Ok(dataset)
    }

    /// Derive the wrapping key `key` stands for on dataset `spec`, running PBKDF2 at most once,
    /// so callers can open the dataset repeatedly with [`DatasetKey::Wrapping`].
    ///
    /// Returns `None` when `key` is [`DatasetKey::None`] or the dataset is unencrypted.
    /// The derived key is authenticated by unwrapping the dataset's DSL crypto key, so
    /// [`ZfsError::MacVerificationFailed`] here means the key is wrong, never that the
    /// dataset's own object set is corrupt.
    pub fn wrapping_key_for(
        &self,
        spec: &str,
        key: DatasetKey<'_>,
    ) -> Result<Option<WrappingKey>, ZfsError> {
        let ds_path = spec.split_once('@').map_or(spec, |(d, _)| d);
        let (dsl_dir_obj, inherited_pbkdf2) = self.resolve_dsl_dir(ds_path)?;
        let ctx = self.mos_context();
        let on_disk =
            match OnDiskCryptoKey::load_for_dsl_dir(&self.dev, &self.mos, dsl_dir_obj, &ctx) {
                Ok(on_disk) => on_disk,
                Err(ZfsError::ZapKeyNotFound) => return Ok(None),
                Err(e) => return Err(e),
            };
        let wkey = match key {
            DatasetKey::None => return Ok(None),
            DatasetKey::Raw(raw) => WrappingKey::from_raw_slice(raw)?,
            DatasetKey::Wrapping(wkey) => wkey.clone(),
            DatasetKey::Passphrase(pass) => {
                let (salt, iters) = self.pbkdf2_params(dsl_dir_obj, &on_disk, inherited_pbkdf2)?;
                WrappingKey::from_passphrase(pass, salt, iters)?
            }
        };
        drop(ZioCryptKey::unwrap(&wkey, &on_disk.wrapped)?);
        Ok(Some(wkey))
    }

    /// Open a dataset or snapshot by spec (`"pool"`, `"pool/child"`, `"pool/nested@snap1"`, etc.).
    ///
    /// For encrypted datasets/snapshots, unwraps `com.datto:crypto_key_obj` using `key`
    /// (inheriting `pbkdf2salt`/`pbkdf2iters` from the ancestor encryption root when needed)
    /// and verifies `objset_phys_t` `os_portable_mac` and `os_local_mac`.
    pub fn open_dataset(&self, spec: &str, key: DatasetKey<'_>) -> Result<OpenedDataset, ZfsError> {
        let ctx = self.mos_context();
        let (ds_path, snap_name) = match spec.split_once('@') {
            Some((d, s)) => (d, Some(s)),
            None => (spec, None),
        };

        let (dsl_dir_obj, inherited_pbkdf2) = self.resolve_dsl_dir(ds_path)?;
        let dd_dn = read_dnode(&self.dev, &self.mos.meta_dnode, dsl_dir_obj, &ctx)?;
        let dd = DslDirPhys::parse(&dd_dn.bonus, dd_dn.endian)?;
        if dd.head_dataset_obj == 0 {
            return Err(ZfsError::DatasetNotFound);
        }

        let dataset_obj = if let Some(snap) = snap_name {
            let head_dn = read_dnode(&self.dev, &self.mos.meta_dnode, dd.head_dataset_obj, &ctx)?;
            let head_ds = DslDatasetPhys::parse(&head_dn.bonus, head_dn.endian)?;
            if head_ds.snapnames_zapobj == 0 {
                return Err(ZfsError::SnapshotNotFound);
            }
            let snap_zap_dn = read_dnode(
                &self.dev,
                &self.mos.meta_dnode,
                head_ds.snapnames_zapobj,
                &ctx,
            )?;
            match zap_lookup(&self.dev, &snap_zap_dn, snap, &ctx) {
                Ok(entry) => entry.as_u64()?,
                Err(ZfsError::ZapKeyNotFound) => return Err(ZfsError::SnapshotNotFound),
                Err(e) => return Err(e),
            }
        } else {
            dd.head_dataset_obj
        };

        let ds_dn = read_dnode(&self.dev, &self.mos.meta_dnode, dataset_obj, &ctx)?;
        let dsl_dataset = DslDatasetPhys::parse(&ds_dn.bonus, ds_dn.endian)?;

        // Load & unwrap encryption key if this dsl_dir is encrypted (or BP requires encryption).
        let crypt_key =
            match OnDiskCryptoKey::load_for_dsl_dir(&self.dev, &self.mos, dsl_dir_obj, &ctx) {
                Ok(on_disk) => {
                    let unwrapped = match key {
                        DatasetKey::None => return Err(ZfsError::MissingEncryptionKey),
                        DatasetKey::Raw(raw) => on_disk.unwrap_with_raw(raw)?,
                        DatasetKey::Wrapping(wkey) => ZioCryptKey::unwrap(wkey, &on_disk.wrapped)?,
                        DatasetKey::Passphrase(pass) => {
                            let (salt, iters) =
                                self.pbkdf2_params(dsl_dir_obj, &on_disk, inherited_pbkdf2)?;
                            let wkey = WrappingKey::from_passphrase(pass, salt, iters)?;
                            ZioCryptKey::unwrap(&wkey, &on_disk.wrapped)?
                        }
                    };
                    Some(unwrapped)
                }
                Err(ZfsError::ZapKeyNotFound) => {
                    if dsl_dataset.bp.uses_crypt() {
                        return Err(ZfsError::MissingEncryptionKey);
                    }
                    None
                }
                Err(e) => return Err(e),
            };

        let ds_ctx = ZioReadContext {
            checksum_salt: self.checksum_salt,
            crypt_key: crypt_key.as_ref(),
        };
        let os_bytes = read_block(&self.dev, &dsl_dataset.bp, &ds_ctx)?.data;
        let objset = ObjsetPhys::parse(&os_bytes, dsl_dataset.bp.byte_order())?;

        Ok(OpenedDataset {
            name: String::from(spec),
            dsl_dir_obj,
            dataset_obj,
            dsl_dataset,
            objset,
            checksum_salt: self.checksum_salt,
            crypt_key,
        })
    }
}

impl<D: BlockDevice> ZfsPool<RaidzVdev<D>> {
    /// Open a multi-disk RAIDZ1/RAIDZ2 pool from child leaf disks (`None` indicates an absent disk).
    pub fn open_raidz(disks: Vec<Option<D>>) -> Result<Self, ZfsError> {
        let raidz = RaidzVdev::open(disks)?;
        let probe = raidz.leaf_probe().clone();
        Self::from_probe(raidz, probe)
    }

    /// Open a multi-disk RAIDZ1/RAIDZ2 pool capped at `max_txg` (historical TXG rewind).
    pub fn open_raidz_at_txg(disks: Vec<Option<D>>, max_txg: u64) -> Result<Self, ZfsError> {
        let raidz = RaidzVdev::open_at_txg(disks, Some(max_txg))?;
        let probe = raidz.leaf_probe().clone();
        Self::from_probe(raidz, probe)
    }
}

impl<D: BlockDevice> ZfsPool<MirrorVdev<D>> {
    /// Open a multi-disk mirror pool from canonical child leaf slots (`None` = absent disk).
    pub fn open_mirror(disks: Vec<Option<D>>) -> Result<Self, ZfsError> {
        let mirror = MirrorVdev::open(disks)?;
        let probe = mirror.leaf_probe().clone();
        Self::from_probe(mirror, probe)
    }

    /// Open a multi-disk mirror pool capped at `max_txg` (historical TXG rewind).
    pub fn open_mirror_at_txg(disks: Vec<Option<D>>, max_txg: u64) -> Result<Self, ZfsError> {
        let mirror = MirrorVdev::open_at_txg(disks, Some(max_txg))?;
        let probe = mirror.leaf_probe().clone();
        Self::from_probe(mirror, probe)
    }

    /// Open a multi-disk mirror pool from discovered member disks (supports degraded single-disk boot).
    pub fn open_mirror_discovered(disks: Vec<D>) -> Result<Self, ZfsError> {
        let mirror = MirrorVdev::open_discovered(disks)?;
        let probe = mirror.leaf_probe().clone();
        Self::from_probe(mirror, probe)
    }
}
