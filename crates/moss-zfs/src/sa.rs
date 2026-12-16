//! OpenZFS System Attributes (`SA`) registry, layout, and bonus/spill decoder.
//!
//! Matches OpenZFS 2.4.x `include/sys/sa_impl.h`, `include/sys/zfs_sa.h`, and `module/zfs/sa.c`.
//! Decodes both modern `DMU_OT_SA` (`ZPL` v5+) bonus/spill buffers and legacy `DMU_OT_ZNODE`
//! (`znode_phys_t`) bonus buffers, plus `xattr=sa` (`ZPL_DXATTR`) XDR nvlists.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::BlockDevice;
use crate::checksum::Endianness;
use crate::dmu::{
    DnodePhys, ObjsetPhys, read_dnode, read_dnode_spill, read_zap_entries, zap_lookup,
};
use crate::error::ZfsError;
use crate::nvlist::{NvValue, decode_xdr_nvlist};
use crate::zio::ZioReadContext;

/// `SA_MAGIC` (`0x002f505a`, ASCII `"ZP/\0"`).
pub const SA_MAGIC: u32 = 0x002f_505a;

/// `DMU_OT_ZNODE` (legacy ZPL v4 znode bonus type).
pub const DMU_OT_ZNODE: u8 = 17;

/// `DMU_OT_SA` (ZPL v5+ System Attributes bonus type).
pub const DMU_OT_SA: u8 = 44;

/// On-disk minimum size of `sa_hdr_phys_t` (`8` bytes).
pub const SA_HDR_MIN_SIZE: usize = 8;

/// Registered attribute definition from the dataset's `SA_ATTRS` -> `REGISTRY` ZAP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaAttrDef {
    pub attr_num: u16,
    pub length: u16,
    pub bswap: u8,
    pub name: String,
}

/// Dataset System Attributes registry and layout table.
#[derive(Debug, Clone, Default)]
pub struct SaTable {
    /// Registered attributes keyed by numeric `attr_num`.
    pub attrs_by_num: BTreeMap<u16, SaAttrDef>,
    /// Lookup from canonical attribute name (e.g. `"ZPL_MODE"`) to `attr_num`.
    pub num_by_name: BTreeMap<String, u16>,
    /// Attribute layouts keyed by layout number (`0..1023`).
    pub layouts: BTreeMap<u16, Vec<u16>>,
}

/// Decoded raw attributes from a dnode's bonus buffer and optional spill block.
#[derive(Debug, Clone, Default)]
pub struct SaDecoded {
    /// Raw attribute byte payloads keyed by numeric `attr_num`.
    pub values: BTreeMap<u16, Vec<u8>>,
    /// Byte order of the decoded SA buffer(s).
    pub endian: Option<Endianness>,
}

/// Decoded POSIX/ZPL inode attributes extracted from SA (or legacy `znode_phys_t`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZplSaAttrs {
    pub mode: u64,
    pub size: u64,
    pub links: u64,
    pub uid: u64,
    pub gid: u64,
    pub parent: u64,
    pub generation: u64,
    pub flags: u64,
    pub rdev: u64,
    pub xattr_dir_obj: u64,
    pub atime: [u64; 2],
    pub mtime: [u64; 2],
    pub ctime: [u64; 2],
    pub crtime: [u64; 2],
    pub symlink: Option<Vec<u8>>,
    pub dxattr_raw: Option<Vec<u8>>,
}

#[inline]
const fn align8(n: usize) -> Option<usize> {
    match n.checked_add(7) {
        Some(v) => Some(v & !7),
        None => None,
    }
}

#[inline]
const fn read_u16_e(bytes: [u8; 2], endian: Endianness) -> u16 {
    match endian {
        Endianness::Little => u16::from_le_bytes(bytes),
        Endianness::Big => u16::from_be_bytes(bytes),
    }
}

#[inline]
const fn read_u32_e(bytes: [u8; 4], endian: Endianness) -> u32 {
    match endian {
        Endianness::Little => u32::from_le_bytes(bytes),
        Endianness::Big => u32::from_be_bytes(bytes),
    }
}

/// Zero-allocation SA buffer header parser shared by [`SaTable::parse_sa_buffer`]
/// and Kani formal proofs. Returns `Ok(None)` for empty or all-zero SA headers,
/// or `Ok(Some((layout_num, hdr_size)))` with `SA_HDR_MIN_SIZE <= hdr_size <= buf.len()`.
pub(crate) fn parse_sa_header(
    buf: &[u8],
    endian: Endianness,
) -> Result<Option<(u16, usize)>, ZfsError> {
    if buf.is_empty() {
        return Ok(None);
    }
    if buf.len() < SA_HDR_MIN_SIZE {
        return Err(ZfsError::InvalidSaHeader("buffer shorter than 8 bytes"));
    }

    let magic = read_u32_e([buf[0], buf[1], buf[2], buf[3]], endian);
    let layout_info = read_u16_e([buf[4], buf[5]], endian);

    // Newly created / fully spilled SA buffers may have an all-zero header.
    if magic == 0 && layout_info == 0 {
        return Ok(None);
    }
    if magic != SA_MAGIC {
        return Err(ZfsError::InvalidSaHeader("bad SA_MAGIC"));
    }

    let raw_layout = layout_info & 0x03ff;
    let layout_num = if raw_layout == 0 { 1 } else { raw_layout };
    let hdr_size = usize::from((layout_info >> 10) & 0x3f) * 8;
    if hdr_size < SA_HDR_MIN_SIZE || hdr_size > buf.len() {
        return Err(ZfsError::InvalidSaHeader("SA header size out of bounds"));
    }
    Ok(Some((layout_num, hdr_size)))
}

/// Zero-allocation SA attribute stepper shared by [`SaTable::parse_sa_buffer`]
/// and Kani formal proofs. Validates variable-length header offset and payload
/// bounds, advances `*var_idx` and 8-byte-aligned `*off`, and returns the slice.
pub(crate) fn step_sa_attr<'a>(
    buf: &'a [u8],
    endian: Endianness,
    hdr_size: usize,
    fixed_len: u16,
    var_idx: &mut usize,
    off: &mut usize,
) -> Result<&'a [u8], ZfsError> {
    let attr_len = if fixed_len != 0 {
        usize::from(fixed_len)
    } else {
        let len_off = 6usize
            .checked_add(var_idx.checked_mul(2).ok_or(ZfsError::InvalidSaHeader(
                "SA variable length index overflow",
            ))?)
            .ok_or(ZfsError::InvalidSaHeader("SA length offset overflow"))?;
        if len_off + 2 > hdr_size {
            return Err(ZfsError::InvalidSaHeader(
                "SA variable length exceeds header size",
            ));
        }
        *var_idx += 1;
        usize::from(read_u16_e([buf[len_off], buf[len_off + 1]], endian))
    };

    let start = *off;
    let end = start
        .checked_add(attr_len)
        .ok_or(ZfsError::InvalidSaHeader("SA attribute offset overflow"))?;
    if end > buf.len() {
        return Err(ZfsError::InvalidSaHeader(
            "SA attribute extends past buffer end",
        ));
    }
    *off = align8(end).ok_or(ZfsError::InvalidSaHeader("SA alignment overflow"))?;
    Ok(&buf[start..end])
}

impl SaTable {
    /// Create an empty `SaTable` (useful for unit tests and Kani proofs).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            attrs_by_num: BTreeMap::new(),
            num_by_name: BTreeMap::new(),
            layouts: BTreeMap::new(),
        }
    }

    /// Register an attribute definition (used by `load` and synthetic tests).
    pub fn register_attr(&mut self, attr_num: u16, length: u16, bswap: u8, name: &str) {
        self.num_by_name.insert(String::from(name), attr_num);
        self.attrs_by_num.insert(
            attr_num,
            SaAttrDef {
                attr_num,
                length,
                bswap,
                name: String::from(name),
            },
        );
    }

    /// Register a layout sequence of attribute numbers.
    pub fn register_layout(&mut self, layout_num: u16, attrs: Vec<u16>) {
        self.layouts.insert(layout_num, attrs);
    }

    /// Load the System Attributes registry and layout table from a ZPL dataset's Master Node.
    ///
    /// If the dataset predates ZPL v5 (no `SA_ATTRS` entry in Master Node object 1),
    /// returns an empty `SaTable` and `decode_dnode_zpl_attrs` automatically falls back
    /// to legacy `znode_phys_t`.
    pub fn load<D: BlockDevice>(
        dev: &D,
        objset: &ObjsetPhys,
        ctx: &ZioReadContext<'_>,
    ) -> Result<Self, ZfsError> {
        let mut table = Self::new();
        // Layout 1 is the built-in empty layout in OpenZFS (`sa.c`).
        table.register_layout(1, Vec::new());

        let master_dn = read_dnode(dev, &objset.meta_dnode, 1, ctx)?;
        let sa_master_obj = match zap_lookup(dev, &master_dn, "SA_ATTRS", ctx) {
            Ok(entry) => entry.as_u64()?,
            Err(ZfsError::ZapKeyNotFound) => return Ok(table),
            Err(e) => return Err(e),
        };
        if sa_master_obj == 0 {
            return Ok(table);
        }

        let sa_master_dn = read_dnode(dev, &objset.meta_dnode, sa_master_obj, ctx)?;

        // 1. Load REGISTRY ZAP: name -> (length << 24) | (bswap << 16) | attr_num
        if let Ok(reg_entry) = zap_lookup(dev, &sa_master_dn, "REGISTRY", ctx) {
            let reg_obj = reg_entry.as_u64()?;
            if reg_obj != 0 {
                let reg_dn = read_dnode(dev, &objset.meta_dnode, reg_obj, ctx)?;
                for entry in read_zap_entries(dev, &reg_dn, ctx)? {
                    let encoded = entry.as_u64()?;
                    let attr_num = (encoded & 0xffff) as u16;
                    let bswap = ((encoded >> 16) & 0xff) as u8;
                    let length = ((encoded >> 24) & 0xffff) as u16;
                    table.register_attr(attr_num, length, bswap, &entry.name);
                }
            }
        }

        // 2. Load LAYOUTS ZAP: decimal layout_num -> u16[] of attr_nums
        if let Ok(lay_entry) = zap_lookup(dev, &sa_master_dn, "LAYOUTS", ctx) {
            let lay_obj = lay_entry.as_u64()?;
            if lay_obj != 0 {
                let lay_dn = read_dnode(dev, &objset.meta_dnode, lay_obj, ctx)?;
                for entry in read_zap_entries(dev, &lay_dn, ctx)? {
                    if let Ok(layout_num) = entry.name.parse::<u16>() {
                        let attrs = entry.as_u16_vec()?;
                        table.register_layout(layout_num, attrs);
                    }
                }
            }
        }

        Ok(table)
    }

    /// Parse a single `sa_hdr_phys_t` buffer (either bonus or spill) into `out`.
    ///
    /// Bounds-checked and panic-free on arbitrary bytes.
    pub fn parse_sa_buffer(
        &self,
        buf: &[u8],
        endian: Endianness,
        out: &mut SaDecoded,
    ) -> Result<(), ZfsError> {
        let Some((layout_num, hdr_size)) = parse_sa_header(buf, endian)? else {
            return Ok(());
        };

        let Some(layout_attrs) = self.layouts.get(&layout_num) else {
            return Err(ZfsError::UnknownSaLayout(layout_num));
        };

        out.endian = Some(endian);
        let mut var_idx = 0usize;
        let mut off = hdr_size;

        for &attr_num in layout_attrs {
            let Some(def) = self.attrs_by_num.get(&attr_num) else {
                return Err(ZfsError::InvalidSaHeader("unregistered SA attribute"));
            };
            let slice = step_sa_attr(buf, endian, hdr_size, def.length, &mut var_idx, &mut off)?;
            out.values.insert(attr_num, slice.to_vec());
        }

        Ok(())
    }

    /// Locate `attr_name` inside an existing `sa_hdr_phys_t` bonus buffer and overwrite
    /// its fixed-width payload bytes in place. Returns `Ok(true)` if present and updated,
    /// `Ok(false)` if the layout does not include `attr_name`.
    pub fn patch_sa_attr_bytes(
        &self,
        buf: &mut [u8],
        endian: Endianness,
        attr_name: &str,
        new_bytes: &[u8],
    ) -> Result<bool, ZfsError> {
        let Some(&target_num) = self.num_by_name.get(attr_name) else {
            return Ok(false);
        };
        let Some((layout_num, hdr_size)) = parse_sa_header(buf, endian)? else {
            return Ok(false);
        };
        let layout_attrs = self
            .layouts
            .get(&layout_num)
            .ok_or(ZfsError::UnknownSaLayout(layout_num))?;

        let mut var_idx = 0usize;
        let mut off = hdr_size;
        let mut found: Option<(usize, usize)> = None;

        for &attr_num in layout_attrs {
            let Some(def) = self.attrs_by_num.get(&attr_num) else {
                return Err(ZfsError::InvalidSaHeader("unregistered SA attribute"));
            };
            let start = off;
            let slice = step_sa_attr(buf, endian, hdr_size, def.length, &mut var_idx, &mut off)?;
            if attr_num == target_num {
                found = Some((start, slice.len()));
                break;
            }
        }

        if let Some((start, len)) = found {
            if len != new_bytes.len() {
                return Err(ZfsError::InvalidBufferLength {
                    expected: len,
                    actual: new_bytes.len(),
                });
            }
            buf[start..start + len].copy_from_slice(new_bytes);
            return Ok(true);
        }
        Ok(false)
    }

    /// Patch standard POSIX ZPL fields (`mode`, `size`, `links`, `uid`, `gid`, `parent`,
    /// `gen`, `atime`, `mtime`, `ctime`, `crtime`) in place inside an existing `DMU_OT_SA`
    /// bonus buffer.
    pub fn patch_zpl_bonus(
        &self,
        buf: &mut [u8],
        endian: Endianness,
        attrs: &ZplSaAttrs,
    ) -> Result<(), ZfsError> {
        let pairs: [(&str, u64); 7] = [
            ("ZPL_MODE", attrs.mode),
            ("ZPL_SIZE", attrs.size),
            ("ZPL_LINKS", attrs.links),
            ("ZPL_UID", attrs.uid),
            ("ZPL_GID", attrs.gid),
            ("ZPL_PARENT", attrs.parent),
            ("ZPL_GEN", attrs.generation),
        ];
        for (name, val) in pairs {
            let _ = self.patch_sa_attr_bytes(buf, endian, name, &endian.write_u64(val))?;
        }
        let times: [(&str, [u64; 2]); 4] = [
            ("ZPL_ATIME", attrs.atime),
            ("ZPL_MTIME", attrs.mtime),
            ("ZPL_CTIME", attrs.ctime),
            ("ZPL_CRTIME", attrs.crtime),
        ];
        for (name, ts) in times {
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&endian.write_u64(ts[0]));
            raw[8..16].copy_from_slice(&endian.write_u64(ts[1]));
            let _ = self.patch_sa_attr_bytes(buf, endian, name, &raw)?;
        }
        Ok(())
    }

    /// Decode all SA attributes (from both bonus buffer and optional spill block)
    /// for a ZPL dnode into structured [`ZplSaAttrs`].
    pub fn decode_dnode_zpl_attrs<D: BlockDevice>(
        &self,
        dev: &D,
        dnode: &DnodePhys,
        ctx: &ZioReadContext<'_>,
    ) -> Result<ZplSaAttrs, ZfsError> {
        if dnode.dn_bonustype == DMU_OT_ZNODE {
            return decode_legacy_znode_phys(&dnode.bonus, dnode.endian);
        }
        if dnode.dn_bonustype != DMU_OT_SA {
            return Err(ZfsError::InvalidDmuObject(
                "ZPL dnode bonustype is neither DMU_OT_SA nor DMU_OT_ZNODE",
            ));
        }

        let mut decoded = SaDecoded::default();
        self.parse_sa_buffer(&dnode.bonus, dnode.endian, &mut decoded)?;

        if let Some((spill_data, spill_endian)) = read_dnode_spill(dev, dnode, ctx)? {
            self.parse_sa_buffer(&spill_data, spill_endian, &mut decoded)?;
        }

        let endian = decoded.endian.unwrap_or(dnode.endian);
        let get_bytes = |name: &str| -> Option<&[u8]> {
            let num = self.num_by_name.get(name)?;
            decoded.values.get(num).map(Vec::as_slice)
        };
        let get_u64 = |name: &str| -> u64 {
            match get_bytes(name) {
                Some(b) if b.len() >= 8 => {
                    endian.read_u64([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
                }
                _ => 0,
            }
        };
        let get_time = |name: &str| -> [u64; 2] {
            match get_bytes(name) {
                Some(b) if b.len() >= 16 => [
                    endian.read_u64([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
                    endian.read_u64([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
                ],
                _ => [0, 0],
            }
        };

        Ok(ZplSaAttrs {
            mode: get_u64("ZPL_MODE"),
            size: get_u64("ZPL_SIZE"),
            links: get_u64("ZPL_LINKS"),
            uid: get_u64("ZPL_UID"),
            gid: get_u64("ZPL_GID"),
            parent: get_u64("ZPL_PARENT"),
            generation: get_u64("ZPL_GEN"),
            flags: get_u64("ZPL_FLAGS"),
            rdev: get_u64("ZPL_RDEV"),
            xattr_dir_obj: get_u64("ZPL_XATTR"),
            atime: get_time("ZPL_ATIME"),
            mtime: get_time("ZPL_MTIME"),
            ctime: get_time("ZPL_CTIME"),
            crtime: get_time("ZPL_CRTIME"),
            symlink: get_bytes("ZPL_SYMLINK").map(<[u8]>::to_vec),
            dxattr_raw: get_bytes("ZPL_DXATTR").map(<[u8]>::to_vec),
        })
    }
}

/// Decode SA-resident extended attributes (`ZPL_DXATTR`, `xattr=sa`) packed as an XDR `nvlist`.
pub fn decode_sa_dxattrs(raw: &[u8]) -> Result<Vec<(String, Vec<u8>)>, ZfsError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let (nvl, _consumed) = decode_xdr_nvlist(raw)?;
    let mut out = Vec::with_capacity(nvl.pairs.len());
    for pair in nvl.pairs {
        match pair.value {
            NvValue::ByteArray(bytes) => out.push((pair.name, bytes)),
            NvValue::String(s) => out.push((pair.name, s.into_bytes())),
            _ => {}
        }
    }
    Ok(out)
}

/// Decode a legacy ZPL v4 `znode_phys_t` bonus buffer (`DMU_OT_ZNODE`).
fn decode_legacy_znode_phys(bonus: &[u8], endian: Endianness) -> Result<ZplSaAttrs, ZfsError> {
    if bonus.len() < 144 {
        return Err(ZfsError::InvalidDmuObject("znode_phys_t bonus too short"));
    }
    let u64_at = |off: usize| {
        endian.read_u64([
            bonus[off],
            bonus[off + 1],
            bonus[off + 2],
            bonus[off + 3],
            bonus[off + 4],
            bonus[off + 5],
            bonus[off + 6],
            bonus[off + 7],
        ])
    };
    let symlink = if bonus.len() > 264 {
        Some(bonus[264..].to_vec())
    } else {
        None
    };
    Ok(ZplSaAttrs {
        atime: [u64_at(0), u64_at(8)],
        mtime: [u64_at(16), u64_at(24)],
        ctime: [u64_at(32), u64_at(40)],
        crtime: [u64_at(48), u64_at(56)],
        generation: u64_at(64),
        mode: u64_at(72),
        size: u64_at(80),
        parent: u64_at(88),
        links: u64_at(96),
        xattr_dir_obj: u64_at(104),
        rdev: u64_at(112),
        flags: u64_at(120),
        uid: u64_at(128),
        gid: u64_at(136),
        symlink,
        dxattr_raw: None,
    })
}
