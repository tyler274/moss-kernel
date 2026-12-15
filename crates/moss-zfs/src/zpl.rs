//! Pure-Rust `#![no_std]` OpenZFS ZPL (ZFS POSIX Layer) read-only filesystem reader.
//!
//! Provides POSIX directory iteration (microZAP & fatZAP), path resolution with
//! bounded symlink loop protection, `stat` metadata via System Attributes (`SA`),
//! arbitrary-offset sparse/multi-block file reads, `readlink`, and extended attributes
//! (`xattr=sa` `ZPL_DXATTR` from bonus/spill + legacy `ZPL_XATTR` directory).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::BlockDevice;
use crate::dmu::{
    DnodePhys, ObjsetPhys, read_dnode, read_dnode_block, read_zap_entries, zap_lookup,
};
use crate::error::ZfsError;
use crate::pool::OpenedDataset;
use crate::sa::{SaTable, decode_sa_dxattrs};
use crate::zio::ZioReadContext;

/// Maximum symlink indirections allowed during path resolution (`SYMLOOP_MAX`).
pub const MAX_SYMLINK_DEPTH: usize = 40;

/// POSIX `S_IFMT` mask.
pub const S_IFMT: u32 = 0o170_000;
pub const S_IFIFO: u32 = 0o010_000;
pub const S_IFCHR: u32 = 0o020_000;
pub const S_IFDIR: u32 = 0o040_000;
pub const S_IFBLK: u32 = 0o060_000;
pub const S_IFREG: u32 = 0o100_000;
pub const S_IFLNK: u32 = 0o120_000;
pub const S_IFSOCK: u32 = 0o140_000;

/// ZPL directory ZAP `d_type` constants (`ZFS_DIRENT_TYPE(de)`).
pub const DT_UNKNOWN: u8 = 0;
pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_BLK: u8 = 6;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;
pub const DT_SOCK: u8 = 12;

/// POSIX file type classification derived from `mode & S_IFMT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZplNodeType {
    RegularFile,
    Directory,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
    Unknown(u32),
}

impl ZplNodeType {
    /// Classify a POSIX `st_mode` value.
    #[must_use]
    pub const fn from_mode(mode: u32) -> Self {
        match mode & S_IFMT {
            S_IFREG => Self::RegularFile,
            S_IFDIR => Self::Directory,
            S_IFLNK => Self::Symlink,
            S_IFCHR => Self::CharDevice,
            S_IFBLK => Self::BlockDevice,
            S_IFIFO => Self::Fifo,
            S_IFSOCK => Self::Socket,
            other => Self::Unknown(other),
        }
    }

    /// Convert to POSIX `dirent.d_type`.
    #[must_use]
    pub const fn to_d_type(self) -> u8 {
        match self {
            Self::RegularFile => DT_REG,
            Self::Directory => DT_DIR,
            Self::Symlink => DT_LNK,
            Self::CharDevice => DT_CHR,
            Self::BlockDevice => DT_BLK,
            Self::Fifo => DT_FIFO,
            Self::Socket => DT_SOCK,
            Self::Unknown(_) => DT_UNKNOWN,
        }
    }
}

/// Decode a raw ZPL directory ZAP entry (`(d_type << 60) | object_id`) into `(ino, d_type)`.
#[must_use]
pub const fn decode_zpl_dirent(raw: u64) -> (u64, u8) {
    let ino = raw & ((1u64 << 48) - 1);
    let d_type = ((raw >> 60) & 0x0f) as u8;
    (ino, d_type)
}

/// Encode `(ino, d_type)` into a raw ZPL directory ZAP entry value.
#[must_use]
pub const fn encode_zpl_dirent(ino: u64, d_type: u8) -> u64 {
    (ino & ((1u64 << 48) - 1)) | (((d_type & 0x0f) as u64) << 60)
}

/// A single POSIX directory entry returned by [`ZplFilesystem::readdir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZplDirEntry {
    pub name: String,
    pub ino: u64,
    pub d_type: u8,
}

/// POSIX metadata (`stat`) for a ZPL inode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZplStat {
    pub ino: u64,
    pub mode: u32,
    pub node_type: ZplNodeType,
    pub nlink: u64,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub rdev: u64,
    pub atime: [u64; 2],
    pub mtime: [u64; 2],
    pub ctime: [u64; 2],
    pub crtime: [u64; 2],
    pub generation: u64,
    pub parent: u64,
    pub flags: u64,
    pub xattr_dir_obj: u64,
    pub block_size: u32,
}

/// Read-only ZFS POSIX Layer (ZPL) filesystem mounted over an [`OpenedDataset`].
pub struct ZplFilesystem<'a, D: BlockDevice> {
    dev: &'a D,
    dataset: &'a OpenedDataset,
    root_ino: u64,
    zpl_version: u64,
    sa: SaTable,
}

impl<'a, D: BlockDevice> ZplFilesystem<'a, D> {
    /// Mount a read-only ZPL filesystem from an already opened dataset or snapshot.
    pub fn open(dev: &'a D, dataset: &'a OpenedDataset) -> Result<Self, ZfsError> {
        let ctx = dataset.zio_context();
        let master_dn = read_dnode(dev, &dataset.objset.meta_dnode, 1, &ctx)?;
        let root_ino = zap_lookup(dev, &master_dn, "ROOT", &ctx)?.as_u64()?;
        let zpl_version = match zap_lookup(dev, &master_dn, "VERSION", &ctx) {
            Ok(e) => e.as_u64()?,
            Err(ZfsError::ZapKeyNotFound) => 5,
            Err(e) => return Err(e),
        };
        let sa = SaTable::load(dev, &dataset.objset, &ctx)?;
        Ok(Self {
            dev,
            dataset,
            root_ino,
            zpl_version,
            sa,
        })
    }

    /// Root directory inode (`ROOT` from Master Node object 1).
    #[must_use]
    pub const fn root_ino(&self) -> u64 {
        self.root_ino
    }

    /// ZPL format version (`VERSION` from Master Node, typically `5`).
    #[must_use]
    pub const fn zpl_version(&self) -> u64 {
        self.zpl_version
    }

    /// Underlying dataset `objset_phys_t`.
    #[must_use]
    pub const fn objset(&self) -> &ObjsetPhys {
        &self.dataset.objset
    }

    /// Underlying dataset System Attributes table.
    #[must_use]
    pub const fn sa_table(&self) -> &SaTable {
        &self.sa
    }

    #[inline]
    fn ctx(&self) -> ZioReadContext<'_> {
        self.dataset.zio_context()
    }

    /// Read the raw `DnodePhys` for `ino`.
    pub fn read_inode_dnode(&self, ino: u64) -> Result<DnodePhys, ZfsError> {
        if ino == 0 {
            return Err(ZfsError::PathNotFound);
        }
        let ctx = self.ctx();
        let dn = read_dnode(self.dev, &self.dataset.objset.meta_dnode, ino, &ctx)?;
        if dn.dn_type == 0 {
            return Err(ZfsError::PathNotFound);
        }
        Ok(dn)
    }

    /// Fetch POSIX [`ZplStat`] metadata for `ino`.
    pub fn stat(&self, ino: u64) -> Result<ZplStat, ZfsError> {
        let ctx = self.ctx();
        let dn = self.read_inode_dnode(ino)?;
        let attrs = self.sa.decode_dnode_zpl_attrs(self.dev, &dn, &ctx)?;
        let mode = attrs.mode as u32;
        Ok(ZplStat {
            ino,
            mode,
            node_type: ZplNodeType::from_mode(mode),
            nlink: attrs.links,
            uid: attrs.uid as u32,
            gid: attrs.gid as u32,
            size: attrs.size,
            rdev: attrs.rdev,
            atime: attrs.atime,
            mtime: attrs.mtime,
            ctime: attrs.ctime,
            crtime: attrs.crtime,
            generation: attrs.generation,
            parent: attrs.parent,
            flags: attrs.flags,
            xattr_dir_obj: attrs.xattr_dir_obj,
            block_size: dn.data_block_size() as u32,
        })
    }

    /// List all entries in directory `dir_ino` (supporting both microZAP and fatZAP directories).
    pub fn readdir(&self, dir_ino: u64) -> Result<Vec<ZplDirEntry>, ZfsError> {
        let st = self.stat(dir_ino)?;
        if st.node_type != ZplNodeType::Directory {
            return Err(ZfsError::NotADirectory);
        }
        let ctx = self.ctx();
        let dn = self.read_inode_dnode(dir_ino)?;
        let entries = read_zap_entries(self.dev, &dn, &ctx)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let raw = entry.as_u64()?;
            let (ino, d_type) = decode_zpl_dirent(raw);
            out.push(ZplDirEntry {
                name: entry.name,
                ino,
                d_type,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Look up a single direct child `name` inside directory `dir_ino`.
    pub fn lookup(&self, dir_ino: u64, name: &str) -> Result<ZplDirEntry, ZfsError> {
        let st = self.stat(dir_ino)?;
        if st.node_type != ZplNodeType::Directory {
            return Err(ZfsError::NotADirectory);
        }
        if name == "." {
            return Ok(ZplDirEntry {
                name: String::from("."),
                ino: dir_ino,
                d_type: DT_DIR,
            });
        }
        if name == ".." {
            let parent = if st.parent == 0 {
                self.root_ino
            } else {
                st.parent
            };
            return Ok(ZplDirEntry {
                name: String::from(".."),
                ino: parent,
                d_type: DT_DIR,
            });
        }
        let ctx = self.ctx();
        let dn = self.read_inode_dnode(dir_ino)?;
        let entry = match zap_lookup(self.dev, &dn, name, &ctx) {
            Ok(e) => e,
            Err(ZfsError::ZapKeyNotFound) => return Err(ZfsError::PathNotFound),
            Err(e) => return Err(e),
        };
        let (ino, d_type) = decode_zpl_dirent(entry.as_u64()?);
        Ok(ZplDirEntry {
            name: entry.name,
            ino,
            d_type,
        })
    }

    /// Resolve a POSIX path relative to this dataset's root (`"/"` or `"dir/file"`).
    ///
    /// Follows intermediate symlinks; follows the final component iff `follow_last_symlink`
    /// is `true`. Fails with [`ZfsError::SymlinkLoop`] if indirection exceeds [`MAX_SYMLINK_DEPTH`].
    pub fn resolve_path(&self, path: &str, follow_last_symlink: bool) -> Result<u64, ZfsError> {
        self.resolve_from(self.root_ino, path, follow_last_symlink, 0)
    }

    fn resolve_from(
        &self,
        start_ino: u64,
        path: &str,
        follow_last_symlink: bool,
        depth: usize,
    ) -> Result<u64, ZfsError> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(ZfsError::SymlinkLoop);
        }
        let mut cur = if path.starts_with('/') {
            self.root_ino
        } else {
            start_ino
        };

        let comps: Vec<&str> = path
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .collect();

        for (idx, comp) in comps.iter().enumerate() {
            let is_last = idx + 1 == comps.len();
            let next = self.lookup(cur, comp)?.ino;
            let st = self.stat(next)?;
            if st.node_type == ZplNodeType::Symlink && (!is_last || follow_last_symlink) {
                let target = self.readlink(next)?;
                cur = self.resolve_from(cur, &target, true, depth + 1)?;
            } else {
                cur = next;
            }
        }
        Ok(cur)
    }

    /// Read bytes from regular file `ino` starting at `offset` into `buf`.
    ///
    /// Handles multi-block indirect trees, embedded block pointers, compressed/encrypted
    /// blocks, and sparse hole block pointers (filled with zeros). Returns bytes read.
    pub fn read_file(&self, ino: u64, offset: u64, buf: &mut [u8]) -> Result<usize, ZfsError> {
        let st = self.stat(ino)?;
        if st.node_type != ZplNodeType::RegularFile {
            return Err(ZfsError::NotARegularFile);
        }
        if offset >= st.size || buf.is_empty() {
            return Ok(0);
        }

        let to_read = (buf.len() as u64).min(st.size - offset) as usize;
        let dn = self.read_inode_dnode(ino)?;
        let blk_sz = dn.data_block_size();
        if blk_sz == 0 {
            return Err(ZfsError::InvalidDmuObject("file dnode has zero block size"));
        }

        let ctx = self.ctx();
        let mut written = 0usize;
        let mut cur_off = offset;

        while written < to_read {
            let blkid = cur_off / (blk_sz as u64);
            let in_blk = (cur_off % (blk_sz as u64)) as usize;
            let block = read_dnode_block(self.dev, &dn, blkid, &ctx)?;
            let avail = block.len().saturating_sub(in_blk);
            let take = (to_read - written).min(avail);
            if take == 0 {
                // Sparse short block tail -> fill with zeros.
                let pad = (to_read - written).min(blk_sz - in_blk);
                buf[written..written + pad].fill(0);
                written += pad;
                cur_off += pad as u64;
            } else {
                buf[written..written + take].copy_from_slice(&block[in_blk..in_blk + take]);
                written += take;
                cur_off += take as u64;
            }
        }

        Ok(written)
    }

    /// Read the complete contents of regular file `ino`.
    pub fn read_file_all(&self, ino: u64) -> Result<Vec<u8>, ZfsError> {
        let st = self.stat(ino)?;
        if st.node_type != ZplNodeType::RegularFile {
            return Err(ZfsError::NotARegularFile);
        }
        let len = usize::try_from(st.size)
            .map_err(|_| ZfsError::InvalidDmuObject("file size exceeds addressable memory"))?;
        let mut out = vec![0u8; len];
        let n = self.read_file(ino, 0, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    /// Read the target path of symbolic link `ino`.
    ///
    /// Supports both inline SA `ZPL_SYMLINK` (bonus or spill block) and data-block symlinks.
    pub fn readlink(&self, ino: u64) -> Result<String, ZfsError> {
        let ctx = self.ctx();
        let dn = self.read_inode_dnode(ino)?;
        let attrs = self.sa.decode_dnode_zpl_attrs(self.dev, &dn, &ctx)?;
        if ZplNodeType::from_mode(attrs.mode as u32) != ZplNodeType::Symlink {
            return Err(ZfsError::NotASymlink);
        }

        let raw = if let Some(sym) = attrs.symlink {
            sym
        } else {
            let size = usize::try_from(attrs.size)
                .map_err(|_| ZfsError::InvalidDmuObject("symlink size overflow"))?;
            let blk_sz = dn.data_block_size();
            if size == 0 || blk_sz == 0 {
                Vec::new()
            } else {
                let mut data = Vec::with_capacity(size);
                let mut blkid = 0u64;
                while data.len() < size {
                    let blk = read_dnode_block(self.dev, &dn, blkid, &ctx)?;
                    let take = (size - data.len()).min(blk.len());
                    data.extend_from_slice(&blk[..take]);
                    blkid += 1;
                }
                data
            }
        };

        let trimmed = raw
            .iter()
            .position(|&b| b == 0)
            .map_or(raw.as_slice(), |nul| &raw[..nul]);
        let s = core::str::from_utf8(trimmed).map_err(|_| ZfsError::InvalidUtf8)?;
        Ok(String::from(s))
    }

    /// Read all extended attributes `(name, value)` for `ino` (merging SA `ZPL_DXATTR`
    /// from bonus/spill and legacy directory-based `ZPL_XATTR` if present).
    pub fn read_all_xattrs(&self, ino: u64) -> Result<Vec<(String, Vec<u8>)>, ZfsError> {
        let ctx = self.ctx();
        let dn = self.read_inode_dnode(ino)?;
        let attrs = self.sa.decode_dnode_zpl_attrs(self.dev, &dn, &ctx)?;

        let mut out = if let Some(raw) = attrs.dxattr_raw {
            decode_sa_dxattrs(&raw)?
        } else {
            Vec::new()
        };

        // Also include legacy directory-based xattrs (`xattr=dir`, `ZPL_XATTR != 0`).
        if attrs.xattr_dir_obj != 0 {
            let xdir_entries = self.readdir(attrs.xattr_dir_obj)?;
            for entry in xdir_entries {
                if !out.iter().any(|(k, _)| k == &entry.name) {
                    let val = self.read_file_all(entry.ino)?;
                    out.push((entry.name, val));
                }
            }
        }

        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// List extended attribute names on `ino`.
    pub fn list_xattrs(&self, ino: u64) -> Result<Vec<String>, ZfsError> {
        Ok(self
            .read_all_xattrs(ino)?
            .into_iter()
            .map(|(k, _)| k)
            .collect())
    }

    /// Fetch a single extended attribute value by `name` on `ino`.
    pub fn get_xattr(&self, ino: u64, name: &str) -> Result<Option<Vec<u8>>, ZfsError> {
        Ok(self
            .read_all_xattrs(ino)?
            .into_iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v))
    }
}
