//! Read-only SquashFS 4.0 filesystem driver (uncompressed metadata & data blocks).
//!
//! Designed for mounting NixOS `/nix/store` SquashFS closures created with
//! uncompressed blocks (`mksquashfs ... -noI -noD -noF -noX`). Supports:
//! - SquashFS 4.0 superblock validation (`hsqs`, major=4, minor=0)
//! - Basic and extended directories, regular files, symlinks, devices, FIFOs, sockets
//! - Multi-block regular files, sparse (zero) data blocks, and fragment tails
//! - ID table (UID/GID) resolution
//! - Direct sub-block `read_at` for zero-amplification 4 KiB ELF demand paging

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    boxed::Box,
    string::String,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use async_trait::async_trait;
use core::{any::Any, time::Duration};
use log::warn;

use libkernel_core::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
};
use libkernel_proc::ids::{Gid, Uid};
use libkernel_vfs::{
    DirStream, Dirent, FileType, Filesystem, Inode, InodeId,
    attr::{FileAttr, FilePermissions},
    blk::buffer::BlockBuffer,
    pathbuf::PathBuf,
    stats::FilesystemStats,
};

/// SquashFS 4.0 little-endian superblock magic (`b"hsqs"`).
pub const SQUASHFS_MAGIC: u32 = 0x7371_7368;

const SUPERBLOCK_SIZE: usize = 96;
const METADATA_UNCOMPRESSED_BIT: u16 = 0x8000;
const METADATA_SIZE_MASK: u16 = 0x7FFF;
const DATA_UNCOMPRESSED_BIT: u32 = 1 << 24;
const DATA_SIZE_MASK: u32 = 0x00FF_FFFF;
const INVALID_FRAGMENT: u32 = 0xFFFF_FFFF;
const INVALID_TABLE_OFFSET: u64 = 0xFFFF_FFFF_FFFF_FFFF;

// SquashFS 4.0 inode type discriminants.
const INODE_BASIC_DIR: u16 = 1;
const INODE_BASIC_FILE: u16 = 2;
const INODE_BASIC_SYMLINK: u16 = 3;
const INODE_BASIC_BLKDEV: u16 = 4;
const INODE_BASIC_CHRDEV: u16 = 5;
const INODE_BASIC_FIFO: u16 = 6;
const INODE_BASIC_SOCKET: u16 = 7;
const INODE_EXT_DIR: u16 = 8;
const INODE_EXT_FILE: u16 = 9;
const INODE_EXT_SYMLINK: u16 = 10;
const INODE_EXT_BLKDEV: u16 = 11;
const INODE_EXT_CHRDEV: u16 = 12;
const INODE_EXT_FIFO: u16 = 13;
const INODE_EXT_SOCKET: u16 = 14;

#[derive(Clone, Copy, Debug)]
struct Superblock {
    inodes: u32,
    block_size: u32,
    fragments: u32,
    no_ids: u16,
    root_inode_ref: u64,
    bytes_used: u64,
    id_table_start: u64,
    inode_table_start: u64,
    directory_table_start: u64,
    fragment_table_start: u64,
}

#[derive(Clone, Copy, Debug)]
struct FragmentEntry {
    start: u64,
    size: u32,
}

impl FragmentEntry {
    fn is_uncompressed(self) -> bool {
        (self.size & DATA_UNCOMPRESSED_BIT) != 0
    }

    fn byte_len(self) -> u32 {
        self.size & DATA_SIZE_MASK
    }
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16> {
    let slice: [u8; 2] = bytes
        .get(off..off + 2)
        .ok_or(FsError::InvalidFs)?
        .try_into()
        .map_err(|_| FsError::InvalidFs)?;
    Ok(u16::from_le_bytes(slice))
}

#[inline]
fn read_i16_le(bytes: &[u8], off: usize) -> Result<i16> {
    let slice: [u8; 2] = bytes
        .get(off..off + 2)
        .ok_or(FsError::InvalidFs)?
        .try_into()
        .map_err(|_| FsError::InvalidFs)?;
    Ok(i16::from_le_bytes(slice))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32> {
    let slice: [u8; 4] = bytes
        .get(off..off + 4)
        .ok_or(FsError::InvalidFs)?
        .try_into()
        .map_err(|_| FsError::InvalidFs)?;
    Ok(u32::from_le_bytes(slice))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64> {
    let slice: [u8; 8] = bytes
        .get(off..off + 8)
        .ok_or(FsError::InvalidFs)?
        .try_into()
        .map_err(|_| FsError::InvalidFs)?;
    Ok(u64::from_le_bytes(slice))
}

fn parse_superblock(buf: &[u8; SUPERBLOCK_SIZE]) -> Result<Superblock> {
    let magic = read_u32_le(buf, 0x00)?;
    if magic != SQUASHFS_MAGIC {
        return Err(FsError::InvalidFs.into());
    }

    let inodes = read_u32_le(buf, 0x04)?;
    let block_size = read_u32_le(buf, 0x0C)?;
    let fragments = read_u32_le(buf, 0x10)?;
    let block_log = read_u16_le(buf, 0x16)?;
    let no_ids = read_u16_le(buf, 0x1A)?;
    let s_major = read_u16_le(buf, 0x1C)?;
    let s_minor = read_u16_le(buf, 0x1E)?;

    if s_major != 4 || s_minor != 0 {
        warn!("Unsupported SquashFS version {s_major}.{s_minor}");
        return Err(KernelError::NotSupported);
    }

    if block_size == 0
        || !block_size.is_power_of_two()
        || block_log >= 32
        || (1u32 << block_log) != block_size
    {
        return Err(FsError::InvalidFs.into());
    }

    Ok(Superblock {
        inodes,
        block_size,
        fragments,
        no_ids,
        root_inode_ref: read_u64_le(buf, 0x20)?,
        bytes_used: read_u64_le(buf, 0x28)?,
        id_table_start: read_u64_le(buf, 0x30)?,
        inode_table_start: read_u64_le(buf, 0x40)?,
        directory_table_start: read_u64_le(buf, 0x48)?,
        fragment_table_start: read_u64_le(buf, 0x50)?,
    })
}

/// Cursor over a sequence of uncompressed SquashFS metadata blocks.
struct MetaCursor<'a> {
    dev: &'a BlockBuffer,
    table_base: u64,
    block_rel: u64,
    in_block: usize,
    cur_block: Vec<u8>,
    cur_block_disk_len: u64,
}

impl<'a> MetaCursor<'a> {
    async fn new(
        dev: &'a BlockBuffer,
        table_base: u64,
        block_rel: u64,
        offset: usize,
    ) -> Result<Self> {
        let mut cursor = Self {
            dev,
            table_base,
            block_rel,
            in_block: offset,
            cur_block: Vec::new(),
            cur_block_disk_len: 0,
        };
        cursor.load_block().await?;
        if cursor.in_block > cursor.cur_block.len() {
            return Err(FsError::InvalidFs.into());
        }
        Ok(cursor)
    }

    async fn load_block(&mut self) -> Result<()> {
        let disk_off = self
            .table_base
            .checked_add(self.block_rel)
            .ok_or(FsError::InvalidFs)?;
        let mut hdr_bytes = [0u8; 2];
        self.dev.read_at(disk_off, &mut hdr_bytes).await?;
        let hdr = u16::from_le_bytes(hdr_bytes);
        if (hdr & METADATA_UNCOMPRESSED_BIT) == 0 {
            warn!(
                "SquashFS compressed metadata block encountered (only uncompressed SquashFS is supported)"
            );
            return Err(KernelError::NotSupported);
        }
        let payload_len = (hdr & METADATA_SIZE_MASK) as usize;
        let mut data = vec![0u8; payload_len];
        if payload_len > 0 {
            self.dev.read_at(disk_off + 2, &mut data).await?;
        }
        self.cur_block = data;
        self.cur_block_disk_len = 2 + payload_len as u64;
        Ok(())
    }

    async fn read_exact(&mut self, mut dst: &mut [u8]) -> Result<()> {
        while !dst.is_empty() {
            if self.in_block >= self.cur_block.len() {
                self.block_rel = self
                    .block_rel
                    .checked_add(self.cur_block_disk_len)
                    .ok_or(FsError::InvalidFs)?;
                self.in_block = 0;
                self.load_block().await?;
                if self.cur_block.is_empty() {
                    return Err(FsError::InvalidFs.into());
                }
            }
            let avail = self.cur_block.len() - self.in_block;
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.cur_block[self.in_block..self.in_block + take]);
            self.in_block += take;
            dst = &mut dst[take..];
        }
        Ok(())
    }

    async fn read_vec(&mut self, len: usize) -> Result<Vec<u8>> {
        let mut out = vec![0u8; len];
        self.read_exact(&mut out).await?;
        Ok(out)
    }
}

#[derive(Clone, Debug)]
enum SquashInodeKind {
    Directory {
        dir_block_index: u32,
        dir_block_offset: u16,
        dir_byte_len: u32,
        parent_ino: u32,
    },
    File {
        blocks_start: u64,
        file_size: u64,
        fragment_index: u32,
        fragment_offset: u32,
        block_sizes: Vec<u32>,
    },
    Symlink {
        target: String,
    },
    Special(FileType),
}

#[derive(Clone, Debug)]
struct ParsedInode {
    ino: u32,
    mode: u16,
    uid_idx: u16,
    gid_idx: u16,
    mtime: u32,
    nlinks: u32,
    kind: SquashInodeKind,
}

impl ParsedInode {
    fn file_type(&self) -> FileType {
        match &self.kind {
            SquashInodeKind::Directory { .. } => FileType::Directory,
            SquashInodeKind::File { .. } => FileType::File,
            SquashInodeKind::Symlink { .. } => FileType::Symlink,
            SquashInodeKind::Special(ft) => *ft,
        }
    }

    fn size(&self) -> u64 {
        match &self.kind {
            SquashInodeKind::Directory { dir_byte_len, .. } => *dir_byte_len as u64,
            SquashInodeKind::File { file_size, .. } => *file_size,
            SquashInodeKind::Symlink { target } => target.len() as u64,
            SquashInodeKind::Special(_) => 0,
        }
    }
}

fn dir_entry_file_type(sqsh_type: u16) -> FileType {
    match sqsh_type {
        INODE_BASIC_DIR | INODE_EXT_DIR => FileType::Directory,
        INODE_BASIC_FILE | INODE_EXT_FILE => FileType::File,
        INODE_BASIC_SYMLINK | INODE_EXT_SYMLINK => FileType::Symlink,
        INODE_BASIC_BLKDEV | INODE_EXT_BLKDEV => {
            FileType::BlockDevice(CharDevDescriptor { major: 0, minor: 0 })
        }
        INODE_BASIC_CHRDEV | INODE_EXT_CHRDEV => {
            FileType::CharDevice(CharDevDescriptor { major: 0, minor: 0 })
        }
        INODE_BASIC_FIFO | INODE_EXT_FIFO => FileType::Fifo,
        INODE_BASIC_SOCKET | INODE_EXT_SOCKET => FileType::Socket,
        _ => FileType::File,
    }
}

/// Mounted read-only SquashFS 4.0 filesystem instance.
pub struct SquashFs {
    dev: BlockBuffer,
    id: u64,
    sb: Superblock,
    ids: Vec<u32>,
    fragments: Vec<FragmentEntry>,
    this: Weak<SquashFs>,
}

impl SquashFs {
    /// Mounts a SquashFS 4.0 filesystem from `dev`.
    pub async fn new(dev: BlockBuffer, fs_id: u64) -> Result<Arc<Self>> {
        let mut sb_buf = [0u8; SUPERBLOCK_SIZE];
        dev.read_at(0, &mut sb_buf).await?;
        let sb = parse_superblock(&sb_buf)?;

        let ids = Self::load_id_table(&dev, &sb).await?;
        let fragments = Self::load_fragment_table(&dev, &sb).await?;

        Ok(Arc::new_cyclic(|weak| Self {
            dev,
            id: fs_id,
            sb,
            ids,
            fragments,
            this: weak.clone(),
        }))
    }

    async fn load_id_table(dev: &BlockBuffer, sb: &Superblock) -> Result<Vec<u32>> {
        let count = sb.no_ids as usize;
        if count == 0 || sb.id_table_start == INVALID_TABLE_OFFSET {
            return Ok(Vec::new());
        }
        const IDS_PER_META_BLOCK: usize = 8192 / 4;
        let meta_blocks = count.div_ceil(IDS_PER_META_BLOCK);
        let mut ptr_bytes = vec![0u8; meta_blocks * 8];
        dev.read_at(sb.id_table_start, &mut ptr_bytes).await?;

        let mut ids = Vec::with_capacity(count);
        for blk_idx in 0..meta_blocks {
            let block_disk_off = read_u64_le(&ptr_bytes, blk_idx * 8)?;
            let mut cursor = MetaCursor::new(dev, block_disk_off, 0, 0).await?;
            let entries_in_blk = (count - ids.len()).min(IDS_PER_META_BLOCK);
            let raw = cursor.read_vec(entries_in_blk * 4).await?;
            for i in 0..entries_in_blk {
                ids.push(read_u32_le(&raw, i * 4)?);
            }
        }
        Ok(ids)
    }

    async fn load_fragment_table(dev: &BlockBuffer, sb: &Superblock) -> Result<Vec<FragmentEntry>> {
        let count = sb.fragments as usize;
        if count == 0 || sb.fragment_table_start == INVALID_TABLE_OFFSET {
            return Ok(Vec::new());
        }
        const FRAGS_PER_META_BLOCK: usize = 8192 / 16;
        let meta_blocks = count.div_ceil(FRAGS_PER_META_BLOCK);
        let mut ptr_bytes = vec![0u8; meta_blocks * 8];
        dev.read_at(sb.fragment_table_start, &mut ptr_bytes).await?;

        let mut frags = Vec::with_capacity(count);
        for blk_idx in 0..meta_blocks {
            let block_disk_off = read_u64_le(&ptr_bytes, blk_idx * 8)?;
            let mut cursor = MetaCursor::new(dev, block_disk_off, 0, 0).await?;
            let entries_in_blk = (count - frags.len()).min(FRAGS_PER_META_BLOCK);
            let raw = cursor.read_vec(entries_in_blk * 16).await?;
            for i in 0..entries_in_blk {
                let start = read_u64_le(&raw, i * 16)?;
                let size = read_u32_le(&raw, i * 16 + 8)?;
                frags.push(FragmentEntry { start, size });
            }
        }
        Ok(frags)
    }

    async fn read_inode(&self, block_rel: u64, offset: usize) -> Result<ParsedInode> {
        let mut cursor =
            MetaCursor::new(&self.dev, self.sb.inode_table_start, block_rel, offset).await?;
        let mut hdr = [0u8; 16];
        cursor.read_exact(&mut hdr).await?;

        let inode_type = read_u16_le(&hdr, 0x00)?;
        let mode = read_u16_le(&hdr, 0x02)?;
        let uid_idx = read_u16_le(&hdr, 0x04)?;
        let gid_idx = read_u16_le(&hdr, 0x06)?;
        let mtime = read_u32_le(&hdr, 0x08)?;
        let ino = read_u32_le(&hdr, 0x0C)?;

        let (nlinks, kind) = match inode_type {
            INODE_BASIC_DIR => {
                let mut b = [0u8; 16];
                cursor.read_exact(&mut b).await?;
                let dir_block_index = read_u32_le(&b, 0x00)?;
                let link_count = read_u32_le(&b, 0x04)?;
                let file_size = read_u16_le(&b, 0x08)?;
                let dir_block_offset = read_u16_le(&b, 0x0A)?;
                let parent_ino = read_u32_le(&b, 0x0C)?;
                (
                    link_count,
                    SquashInodeKind::Directory {
                        dir_block_index,
                        dir_block_offset,
                        dir_byte_len: (file_size as u32).saturating_sub(3),
                        parent_ino,
                    },
                )
            }
            INODE_EXT_DIR => {
                let mut b = [0u8; 24];
                cursor.read_exact(&mut b).await?;
                let link_count = read_u32_le(&b, 0x00)?;
                let file_size = read_u32_le(&b, 0x04)?;
                let dir_block_index = read_u32_le(&b, 0x08)?;
                let parent_ino = read_u32_le(&b, 0x0C)?;
                let dir_block_offset = read_u16_le(&b, 0x12)?;
                (
                    link_count,
                    SquashInodeKind::Directory {
                        dir_block_index,
                        dir_block_offset,
                        dir_byte_len: file_size.saturating_sub(3),
                        parent_ino,
                    },
                )
            }
            INODE_BASIC_FILE => {
                let mut b = [0u8; 16];
                cursor.read_exact(&mut b).await?;
                let blocks_start = read_u32_le(&b, 0x00)? as u64;
                let fragment_index = read_u32_le(&b, 0x04)?;
                let fragment_offset = read_u32_le(&b, 0x08)?;
                let file_size = read_u32_le(&b, 0x0C)? as u64;
                let block_sizes = self
                    .read_block_sizes(&mut cursor, file_size, fragment_index)
                    .await?;
                (
                    1,
                    SquashInodeKind::File {
                        blocks_start,
                        file_size,
                        fragment_index,
                        fragment_offset,
                        block_sizes,
                    },
                )
            }
            INODE_EXT_FILE => {
                let mut b = [0u8; 40];
                cursor.read_exact(&mut b).await?;
                let blocks_start = read_u64_le(&b, 0x00)?;
                let file_size = read_u64_le(&b, 0x08)?;
                let link_count = read_u32_le(&b, 0x18)?;
                let fragment_index = read_u32_le(&b, 0x1C)?;
                let fragment_offset = read_u32_le(&b, 0x20)?;
                let block_sizes = self
                    .read_block_sizes(&mut cursor, file_size, fragment_index)
                    .await?;
                (
                    link_count,
                    SquashInodeKind::File {
                        blocks_start,
                        file_size,
                        fragment_index,
                        fragment_offset,
                        block_sizes,
                    },
                )
            }
            INODE_BASIC_SYMLINK | INODE_EXT_SYMLINK => {
                let mut b = [0u8; 8];
                cursor.read_exact(&mut b).await?;
                let link_count = read_u32_le(&b, 0x00)?;
                let target_size = read_u32_le(&b, 0x04)? as usize;
                let raw_target = cursor.read_vec(target_size).await?;
                let target = String::from_utf8(raw_target).map_err(|_| FsError::InvalidFs)?;
                (link_count, SquashInodeKind::Symlink { target })
            }
            INODE_BASIC_BLKDEV | INODE_BASIC_CHRDEV | INODE_EXT_BLKDEV | INODE_EXT_CHRDEV => {
                let mut b = [0u8; 8];
                cursor.read_exact(&mut b).await?;
                let link_count = read_u32_le(&b, 0x00)?;
                let rdev = read_u32_le(&b, 0x04)?;
                let desc = CharDevDescriptor {
                    major: (rdev >> 8) as u64 & 0xFFF,
                    minor: ((rdev & 0xFF) | ((rdev >> 12) & 0xFFF00)) as u64,
                };
                let ft = if matches!(inode_type, INODE_BASIC_BLKDEV | INODE_EXT_BLKDEV) {
                    FileType::BlockDevice(desc)
                } else {
                    FileType::CharDevice(desc)
                };
                (link_count, SquashInodeKind::Special(ft))
            }
            INODE_BASIC_FIFO | INODE_EXT_FIFO => {
                let mut b = [0u8; 4];
                cursor.read_exact(&mut b).await?;
                (
                    read_u32_le(&b, 0x00)?,
                    SquashInodeKind::Special(FileType::Fifo),
                )
            }
            INODE_BASIC_SOCKET | INODE_EXT_SOCKET => {
                let mut b = [0u8; 4];
                cursor.read_exact(&mut b).await?;
                (
                    read_u32_le(&b, 0x00)?,
                    SquashInodeKind::Special(FileType::Socket),
                )
            }
            _ => return Err(FsError::InvalidFs.into()),
        };

        Ok(ParsedInode {
            ino,
            mode,
            uid_idx,
            gid_idx,
            mtime,
            nlinks,
            kind,
        })
    }

    async fn read_block_sizes(
        &self,
        cursor: &mut MetaCursor<'_>,
        file_size: u64,
        fragment_index: u32,
    ) -> Result<Vec<u32>> {
        let bs = self.sb.block_size as u64;
        let num_blocks = if fragment_index == INVALID_FRAGMENT {
            file_size.div_ceil(bs)
        } else {
            file_size / bs
        } as usize;

        if num_blocks == 0 {
            return Ok(Vec::new());
        }

        let raw = cursor.read_vec(num_blocks * 4).await?;
        let mut sizes = Vec::with_capacity(num_blocks);
        for i in 0..num_blocks {
            sizes.push(read_u32_le(&raw, i * 4)?);
        }
        Ok(sizes)
    }

    fn uid_for(&self, idx: u16) -> Uid {
        Uid::new(self.ids.get(idx as usize).copied().unwrap_or(0))
    }

    fn gid_for(&self, idx: u16) -> Gid {
        Gid::new(self.ids.get(idx as usize).copied().unwrap_or(0))
    }

    fn wrap_inode(&self, inode: ParsedInode) -> Arc<dyn Inode> {
        Arc::new(SquashFsInode {
            fs: self.this.clone(),
            inode,
        })
    }

    async fn parse_dir_entries(
        &self,
        dir_block_index: u32,
        dir_block_offset: u16,
        dir_byte_len: u32,
    ) -> Result<Vec<RawDirEntry>> {
        let mut entries = Vec::new();
        if dir_byte_len == 0 {
            return Ok(entries);
        }

        let mut cursor = MetaCursor::new(
            &self.dev,
            self.sb.directory_table_start,
            dir_block_index as u64,
            dir_block_offset as usize,
        )
        .await?;

        let mut remaining = dir_byte_len as usize;
        while remaining > 0 {
            if remaining < 12 {
                return Err(FsError::InvalidFs.into());
            }
            let mut dh = [0u8; 12];
            cursor.read_exact(&mut dh).await?;
            remaining -= 12;

            let count = read_u32_le(&dh, 0x00)? as usize + 1;
            let start_block = read_u32_le(&dh, 0x04)?;
            let base_ino = read_u32_le(&dh, 0x08)?;

            for _ in 0..count {
                if remaining < 8 {
                    return Err(FsError::InvalidFs.into());
                }
                let mut de = [0u8; 8];
                cursor.read_exact(&mut de).await?;
                remaining -= 8;

                let inode_offset_in_blk = read_u16_le(&de, 0x00)?;
                let ino_delta = read_i16_le(&de, 0x02)?;
                let entry_type = read_u16_le(&de, 0x04)?;
                let name_len = read_u16_le(&de, 0x06)? as usize + 1;

                if remaining < name_len {
                    return Err(FsError::InvalidFs.into());
                }
                let name_bytes = cursor.read_vec(name_len).await?;
                remaining -= name_len;

                let name = String::from_utf8(name_bytes).map_err(|_| FsError::InvalidFs)?;
                let ino = (base_ino as i64 + ino_delta as i64) as u32;
                entries.push(RawDirEntry {
                    name,
                    ino,
                    file_type: dir_entry_file_type(entry_type),
                    inode_block_rel: start_block as u64,
                    inode_block_offset: inode_offset_in_blk as usize,
                });
            }
        }

        Ok(entries)
    }
}

struct RawDirEntry {
    name: String,
    ino: u32,
    file_type: FileType,
    inode_block_rel: u64,
    inode_block_offset: usize,
}

#[async_trait]
impl Filesystem for SquashFs {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        let block_rel = (self.sb.root_inode_ref >> 16) & 0xFFFF_FFFF_FFFF;
        let offset = (self.sb.root_inode_ref & 0xFFFF) as usize;
        let root = self.read_inode(block_rel, offset).await?;
        Ok(self.wrap_inode(root))
    }

    fn id(&self) -> u64 {
        self.id
    }

    fn magic(&self) -> u64 {
        SQUASHFS_MAGIC as u64
    }

    async fn statfs(&self) -> Result<FilesystemStats> {
        let bs = self.sb.block_size as u64;
        Ok(FilesystemStats {
            magic: self.magic(),
            block_size: bs,
            blocks: self.sb.bytes_used.div_ceil(bs),
            blocks_free: 0,
            blocks_available: 0,
            files: self.sb.inodes as u64,
            files_free: 0,
            id: self.id,
            name_length: 256,
            fragment_size: bs,
            flags: libkernel_vfs::stats::ST_VALID | 1, // ST_RDONLY
        })
    }
}

struct SquashFsDirStream {
    entries: Vec<Dirent>,
    idx: usize,
}

#[async_trait]
impl DirStream for SquashFsDirStream {
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        if let Some(entry) = self.entries.get(self.idx) {
            self.idx += 1;
            Ok(Some(entry.clone()))
        } else {
            Ok(None)
        }
    }
}

/// An immutable inode inside a mounted [`SquashFs`] instance.
pub struct SquashFsInode {
    fs: Weak<SquashFs>,
    inode: ParsedInode,
}

#[async_trait]
impl Inode for SquashFsInode {
    fn id(&self) -> InodeId {
        let fs_id = self.fs.upgrade().map_or(0, |fs| fs.id);
        InodeId::from_fsid_and_inodeid(fs_id, self.inode.ino as u64)
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let fs = self.fs.upgrade().ok_or(FsError::InvalidFs)?;
        let SquashInodeKind::File {
            blocks_start,
            file_size,
            fragment_index,
            fragment_offset,
            block_sizes,
        } = &self.inode.kind
        else {
            return Err(KernelError::NotSupported);
        };

        if offset >= *file_size || buf.is_empty() {
            return Ok(0);
        }

        let to_read = (buf.len() as u64).min(*file_size - offset) as usize;
        let bs = fs.sb.block_size as u64;
        let mut cursor_file = offset;
        let mut written = 0usize;

        while written < to_read {
            let block_idx = (cursor_file / bs) as usize;
            let in_block = (cursor_file % bs) as usize;
            let chunk_len = ((bs as usize) - in_block).min(to_read - written);

            if block_idx < block_sizes.len() {
                let raw_entry = block_sizes[block_idx];
                let disk_size = raw_entry & DATA_SIZE_MASK;
                if disk_size == 0 {
                    // Sparse zero-filled block.
                    buf[written..written + chunk_len].fill(0);
                } else {
                    if (raw_entry & DATA_UNCOMPRESSED_BIT) == 0 {
                        warn!(
                            "SquashFS compressed data block encountered (only uncompressed SquashFS is supported)"
                        );
                        return Err(KernelError::NotSupported);
                    }
                    // Sum preceding block sizes to find this block's exact disk offset.
                    let mut disk_off = *blocks_start;
                    for &prev in &block_sizes[..block_idx] {
                        disk_off = disk_off
                            .checked_add((prev & DATA_SIZE_MASK) as u64)
                            .ok_or(FsError::InvalidFs)?;
                    }
                    let valid_bytes = (disk_size as usize).saturating_sub(in_block);
                    let disk_read = chunk_len.min(valid_bytes);
                    if disk_read > 0 {
                        fs.dev
                            .read_at(
                                disk_off + in_block as u64,
                                &mut buf[written..written + disk_read],
                            )
                            .await?;
                    }
                    if disk_read < chunk_len {
                        buf[written + disk_read..written + chunk_len].fill(0);
                    }
                }
            } else {
                // Tail bytes stored in a shared fragment block.
                if *fragment_index == INVALID_FRAGMENT {
                    return Err(FsError::InvalidFs.into());
                }
                let frag = *fs
                    .fragments
                    .get(*fragment_index as usize)
                    .ok_or(FsError::InvalidFs)?;
                if !frag.is_uncompressed() {
                    warn!(
                        "SquashFS compressed fragment block encountered (only uncompressed SquashFS is supported)"
                    );
                    return Err(KernelError::NotSupported);
                }
                let frag_off = (*fragment_offset as u64)
                    .checked_add(in_block as u64)
                    .ok_or(FsError::InvalidFs)?;
                if frag_off + chunk_len as u64 > frag.byte_len() as u64 {
                    return Err(FsError::InvalidFs.into());
                }
                fs.dev
                    .read_at(
                        frag.start + frag_off,
                        &mut buf[written..written + chunk_len],
                    )
                    .await?;
            }

            cursor_file += chunk_len as u64;
            written += chunk_len;
        }

        Ok(written)
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let fs = self.fs.upgrade().ok_or(FsError::InvalidFs)?;
        let ts = Duration::from_secs(self.inode.mtime as u64);
        Ok(FileAttr {
            id: InodeId::from_fsid_and_inodeid(fs.id, self.inode.ino as u64),
            size: self.inode.size(),
            block_size: fs.sb.block_size,
            blocks: self.inode.size().div_ceil(512),
            atime: ts,
            btime: ts,
            mtime: ts,
            ctime: ts,
            file_type: self.inode.file_type(),
            permissions: FilePermissions::from_bits_truncate(self.inode.mode),
            nlinks: self.inode.nlinks,
            uid: fs.uid_for(self.inode.uid_idx),
            gid: fs.gid_for(self.inode.gid_idx),
        })
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let fs = self.fs.upgrade().ok_or(FsError::InvalidFs)?;
        let SquashInodeKind::Directory {
            dir_block_index,
            dir_block_offset,
            dir_byte_len,
            ..
        } = self.inode.kind
        else {
            return Err(FsError::NotADirectory.into());
        };

        let entries = fs
            .parse_dir_entries(dir_block_index, dir_block_offset, dir_byte_len)
            .await?;

        for entry in entries {
            if entry.name == name {
                let child = fs
                    .read_inode(entry.inode_block_rel, entry.inode_block_offset)
                    .await?;
                return Ok(fs.wrap_inode(child));
            }
        }

        Err(FsError::NotFound.into())
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let fs = self.fs.upgrade().ok_or(FsError::InvalidFs)?;
        let SquashInodeKind::Directory {
            dir_block_index,
            dir_block_offset,
            dir_byte_len,
            parent_ino,
        } = self.inode.kind
        else {
            return Err(FsError::NotADirectory.into());
        };

        let raw_entries = fs
            .parse_dir_entries(dir_block_index, dir_block_offset, dir_byte_len)
            .await?;

        let mut all = Vec::with_capacity(raw_entries.len() + 2);
        all.push(Dirent::new(
            String::from("."),
            InodeId::from_fsid_and_inodeid(fs.id, self.inode.ino as u64),
            FileType::Directory,
            1,
        ));
        all.push(Dirent::new(
            String::from(".."),
            InodeId::from_fsid_and_inodeid(fs.id, parent_ino as u64),
            FileType::Directory,
            2,
        ));
        for (idx, entry) in raw_entries.into_iter().enumerate() {
            all.push(Dirent::new(
                entry.name,
                InodeId::from_fsid_and_inodeid(fs.id, entry.ino as u64),
                entry.file_type,
                (idx + 3) as u64,
            ));
        }

        let skip = (start_offset as usize).min(all.len());
        Ok(Box::new(SquashFsDirStream {
            entries: all,
            idx: skip,
        }))
    }

    async fn readlink(&self) -> Result<PathBuf> {
        let SquashInodeKind::Symlink { target } = &self.inode.kind else {
            return Err(KernelError::NotSupported);
        };
        Ok(PathBuf::from(target.as_str()))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libkernel_vfs::BlockDevice;

    struct MemBlkDev {
        data: Vec<u8>,
    }

    #[async_trait]
    impl BlockDevice for MemBlkDev {
        async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
            let start = block_id as usize * 512;
            for (i, byte) in buf.iter_mut().enumerate() {
                *byte = self.data.get(start + i).copied().unwrap_or(0);
            }
            Ok(())
        }

        async fn write(&self, _block_id: u64, _buf: &[u8]) -> Result<()> {
            Err(KernelError::NotSupported)
        }

        fn block_size(&self) -> usize {
            512
        }

        async fn sync(&self) -> Result<()> {
            Ok(())
        }
    }

    fn push_meta_block(out: &mut Vec<u8>, payload: &[u8]) -> u64 {
        let pos = out.len() as u64;
        let hdr = METADATA_UNCOMPRESSED_BIT | (payload.len() as u16);
        out.extend_from_slice(&hdr.to_le_bytes());
        out.extend_from_slice(payload);
        pos
    }

    /// Builds a valid minimal uncompressed SquashFS 4.0 image containing:
    /// - `/hello.txt` (multi-block + sparse block + fragment tail)
    /// - `/link` -> `hello.txt`
    fn build_synthetic_squashfs() -> Vec<u8> {
        let block_size: u32 = 4096;
        let mut img = vec![0u8; SUPERBLOCK_SIZE];

        // Data block 0 for `/hello.txt`: 4096 bytes of 'A', then sparse block 1 (4096 zeroes).
        let file_blocks_start = img.len() as u64;
        img.extend_from_slice(&[b'A'; 4096]);

        // Fragment 0 containing tail "TAIL!" at offset 3 (preceded by 3 pad bytes).
        let frag_data_start = img.len() as u64;
        let frag_payload = b"xxxTAIL!";
        img.extend_from_slice(frag_payload);

        // Inode table:
        //   inode 1 (offset 0): Basic File `/hello.txt` (size = 4096 + 4096 + 5 = 8197)
        //   inode 2: Basic Symlink `/link` -> `hello.txt`
        //   inode 3: Basic Directory `/` containing `hello.txt` and `link`
        let mut inode_payload = Vec::new();
        let file_inode_off = inode_payload.len() as u16;
        // Common header (16B)
        inode_payload.extend_from_slice(&INODE_BASIC_FILE.to_le_bytes());
        inode_payload.extend_from_slice(&0o644u16.to_le_bytes());
        inode_payload.extend_from_slice(&0u16.to_le_bytes());
        inode_payload.extend_from_slice(&0u16.to_le_bytes());
        inode_payload.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        inode_payload.extend_from_slice(&1u32.to_le_bytes());
        // Basic file body (16B) + 2 block sizes
        inode_payload.extend_from_slice(&(file_blocks_start as u32).to_le_bytes());
        inode_payload.extend_from_slice(&0u32.to_le_bytes()); // fragment_index = 0
        inode_payload.extend_from_slice(&3u32.to_le_bytes()); // fragment_offset = 3
        inode_payload.extend_from_slice(&(4096u32 + 4096 + 5).to_le_bytes());
        inode_payload.extend_from_slice(&(DATA_UNCOMPRESSED_BIT | 4096u32).to_le_bytes());
        inode_payload.extend_from_slice(&0u32.to_le_bytes()); // sparse zero block!

        let link_inode_off = inode_payload.len() as u16;
        inode_payload.extend_from_slice(&INODE_BASIC_SYMLINK.to_le_bytes());
        inode_payload.extend_from_slice(&0o777u16.to_le_bytes());
        inode_payload.extend_from_slice(&0u16.to_le_bytes());
        inode_payload.extend_from_slice(&0u16.to_le_bytes());
        inode_payload.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        inode_payload.extend_from_slice(&2u32.to_le_bytes());
        inode_payload.extend_from_slice(&1u32.to_le_bytes()); // nlinks
        inode_payload.extend_from_slice(&(b"hello.txt".len() as u32).to_le_bytes());
        inode_payload.extend_from_slice(b"hello.txt");

        // Build directory table payload first so we know its exact byte size.
        let mut dir_payload = Vec::new();
        // Dir header: count = 2 - 1 = 1, start_block = 0, base_ino = 1
        dir_payload.extend_from_slice(&1u32.to_le_bytes());
        dir_payload.extend_from_slice(&0u32.to_le_bytes());
        dir_payload.extend_from_slice(&1u32.to_le_bytes());
        // Entry 1: hello.txt
        dir_payload.extend_from_slice(&file_inode_off.to_le_bytes());
        dir_payload.extend_from_slice(&0i16.to_le_bytes());
        dir_payload.extend_from_slice(&INODE_BASIC_FILE.to_le_bytes());
        dir_payload.extend_from_slice(&((b"hello.txt".len() - 1) as u16).to_le_bytes());
        dir_payload.extend_from_slice(b"hello.txt");
        // Entry 2: link
        dir_payload.extend_from_slice(&link_inode_off.to_le_bytes());
        dir_payload.extend_from_slice(&1i16.to_le_bytes());
        dir_payload.extend_from_slice(&INODE_BASIC_SYMLINK.to_le_bytes());
        dir_payload.extend_from_slice(&((b"link".len() - 1) as u16).to_le_bytes());
        dir_payload.extend_from_slice(b"link");

        let root_inode_off = inode_payload.len() as u16;
        inode_payload.extend_from_slice(&INODE_BASIC_DIR.to_le_bytes());
        inode_payload.extend_from_slice(&0o755u16.to_le_bytes());
        inode_payload.extend_from_slice(&0u16.to_le_bytes());
        inode_payload.extend_from_slice(&0u16.to_le_bytes());
        inode_payload.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        inode_payload.extend_from_slice(&3u32.to_le_bytes());
        inode_payload.extend_from_slice(&0u32.to_le_bytes()); // dir_block_index
        inode_payload.extend_from_slice(&2u32.to_le_bytes()); // nlinks
        inode_payload.extend_from_slice(&((dir_payload.len() + 3) as u16).to_le_bytes());
        inode_payload.extend_from_slice(&0u16.to_le_bytes()); // dir_block_offset
        inode_payload.extend_from_slice(&3u32.to_le_bytes()); // parent_ino

        let inode_table_start = push_meta_block(&mut img, &inode_payload);
        let directory_table_start = push_meta_block(&mut img, &dir_payload);

        // Fragment metadata block + pointer table.
        let mut frag_meta = Vec::new();
        frag_meta.extend_from_slice(&frag_data_start.to_le_bytes());
        frag_meta
            .extend_from_slice(&(DATA_UNCOMPRESSED_BIT | frag_payload.len() as u32).to_le_bytes());
        frag_meta.extend_from_slice(&0u32.to_le_bytes());
        let frag_meta_pos = push_meta_block(&mut img, &frag_meta);
        let fragment_table_start = img.len() as u64;
        img.extend_from_slice(&frag_meta_pos.to_le_bytes());

        // ID metadata block + pointer table (single ID = 0).
        let id_meta_pos = push_meta_block(&mut img, &0u32.to_le_bytes());
        let id_table_start = img.len() as u64;
        img.extend_from_slice(&id_meta_pos.to_le_bytes());

        let bytes_used = img.len() as u64;
        let root_ref = root_inode_off as u64;

        // Write 96-byte SquashFS 4.0 superblock at offset 0.
        img[0x00..0x04].copy_from_slice(&SQUASHFS_MAGIC.to_le_bytes());
        img[0x04..0x08].copy_from_slice(&3u32.to_le_bytes());
        img[0x08..0x0C].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        img[0x0C..0x10].copy_from_slice(&block_size.to_le_bytes());
        img[0x10..0x14].copy_from_slice(&1u32.to_le_bytes()); // fragments
        img[0x14..0x16].copy_from_slice(&1u16.to_le_bytes()); // compression id
        img[0x16..0x18].copy_from_slice(&12u16.to_le_bytes()); // block_log (1 << 12 = 4096)
        img[0x18..0x1A].copy_from_slice(&0x000Bu16.to_le_bytes()); // NO_I | NO_D | NO_F
        img[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes()); // no_ids
        img[0x1C..0x1E].copy_from_slice(&4u16.to_le_bytes()); // major
        img[0x1E..0x20].copy_from_slice(&0u16.to_le_bytes()); // minor
        img[0x20..0x28].copy_from_slice(&root_ref.to_le_bytes());
        img[0x28..0x30].copy_from_slice(&bytes_used.to_le_bytes());
        img[0x30..0x38].copy_from_slice(&id_table_start.to_le_bytes());
        img[0x38..0x40].copy_from_slice(&INVALID_TABLE_OFFSET.to_le_bytes());
        img[0x40..0x48].copy_from_slice(&inode_table_start.to_le_bytes());
        img[0x48..0x50].copy_from_slice(&directory_table_start.to_le_bytes());
        img[0x50..0x58].copy_from_slice(&fragment_table_start.to_le_bytes());
        img[0x58..0x60].copy_from_slice(&INVALID_TABLE_OFFSET.to_le_bytes());

        img
    }

    #[tokio::test]
    async fn synthetic_squashfs_mount_lookup_readdir_read_at_and_symlink() {
        let img = build_synthetic_squashfs();
        let dev = BlockBuffer::new(Box::new(MemBlkDev { data: img }));
        let fs = SquashFs::new(dev, 42).await.expect("mount squashfs");
        assert_eq!(fs.magic(), SQUASHFS_MAGIC as u64);

        let root = fs.root_inode().await.expect("root inode");
        let root_attr = root.getattr().await.expect("root attr");
        assert_eq!(root_attr.file_type, FileType::Directory);

        let mut stream = root.readdir(0).await.expect("readdir");
        let mut names = Vec::new();
        while let Some(d) = stream.next_entry().await.expect("next_entry") {
            names.push(d.name);
        }
        assert_eq!(names, vec![".", "..", "hello.txt", "link"]);

        let file = root.lookup("hello.txt").await.expect("lookup hello.txt");
        let fattr = file.getattr().await.expect("file attr");
        assert_eq!(fattr.file_type, FileType::File);
        assert_eq!(fattr.size, 4096 + 4096 + 5);

        // Read across data block 0, sparse zero block 1, and fragment tail in one call.
        let mut out = vec![0xFFu8; 4096 + 4096 + 16];
        let n = file.read_at(0, &mut out).await.expect("read_at full");
        assert_eq!(n, 4096 + 4096 + 5);
        assert!(out[..4096].iter().all(|&b| b == b'A'));
        assert!(out[4096..8192].iter().all(|&b| b == 0));
        assert_eq!(&out[8192..8197], b"TAIL!");

        // Sub-block unaligned read spanning sparse -> fragment boundary.
        let mut tail = [0u8; 7];
        let m = file.read_at(8190, &mut tail).await.expect("read_at tail");
        assert_eq!(m, 7);
        assert_eq!(&tail, b"\0\0TAIL!");

        let link = root.lookup("link").await.expect("lookup link");
        let target = link.readlink().await.expect("readlink");
        assert_eq!(target.as_str(), "hello.txt");
    }

    /// Host twin of `kani_squashfs_superblock_parse_panic_free`: exercises
    /// malformed magic, out-of-range `block_log >= 32`, non-power-of-two
    /// `block_size`, and mismatched versions without panicking.
    #[test]
    fn squashfs_malformed_superblocks_rejected_without_panic() {
        let mut buf = [0u8; SUPERBLOCK_SIZE];
        assert!(parse_superblock(&buf).is_err());

        buf[0..4].copy_from_slice(&SQUASHFS_MAGIC.to_le_bytes());
        buf[0x1C..0x1E].copy_from_slice(&4u16.to_le_bytes());
        buf[0x1E..0x20].copy_from_slice(&0u16.to_le_bytes());
        // block_log = 32 would shift-overflow if unguarded!
        buf[0x0C..0x10].copy_from_slice(&4096u32.to_le_bytes());
        buf[0x16..0x18].copy_from_slice(&32u16.to_le_bytes());
        assert!(parse_superblock(&buf).is_err());

        // block_log = 65535
        buf[0x16..0x18].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(parse_superblock(&buf).is_err());

        // Non-power-of-two block_size
        buf[0x0C..0x10].copy_from_slice(&6000u32.to_le_bytes());
        buf[0x16..0x18].copy_from_slice(&12u16.to_le_bytes());
        assert!(parse_superblock(&buf).is_err());

        // Wrong version 3.0
        buf[0x0C..0x10].copy_from_slice(&4096u32.to_le_bytes());
        buf[0x1C..0x1E].copy_from_slice(&3u16.to_le_bytes());
        assert!(parse_superblock(&buf).is_err());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_squashfs_superblock_parse_panic_free() {
        let buf: [u8; SUPERBLOCK_SIZE] = kani::any();
        if let Ok(sb) = parse_superblock(&buf) {
            assert!(sb.block_size > 0);
            assert!(sb.block_size.is_power_of_two());
            let block_log = u16::from_le_bytes([buf[0x16], buf[0x17]]);
            assert!(block_log < 32);
            assert_eq!(1u32 << block_log, sb.block_size);
        }
    }

    #[kani::proof]
    fn kani_squashfs_block_index_arithmetic_no_overflow() {
        let block_log: u32 = kani::any();
        kani::assume((12..=20).contains(&block_log));
        let bs = 1u64 << block_log;
        let file_size: u64 = kani::any();
        kani::assume(file_size <= (1u64 << 40));
        let has_frag: bool = kani::any();
        // Exact power-of-two shift equivalents avoid a 64x64 symbolic divider in CBMC.
        let floor_blocks = file_size >> block_log;
        let ceil_blocks = (file_size + (bs - 1)) >> block_log;
        let num_blocks = if has_frag { floor_blocks } else { ceil_blocks };
        assert!(num_blocks <= floor_blocks + 1);
        assert!((num_blocks << block_log) >= (file_size & !(bs - 1)));
    }
}
