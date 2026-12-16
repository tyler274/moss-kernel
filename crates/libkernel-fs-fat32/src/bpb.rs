use libkernel_core::error::{FsError, Result};
use libkernel_vfs::blk::buffer::BlockBuffer;
use log::warn;

use super::{Cluster, Sector};

const MAX_FAT_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug)]
pub struct BiosParameterBlock {
    _jump: [u8; 3],
    _oem_id: [u8; 8],

    /* DOS 2.0 BPB */
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    // Number of sectors in the Reserved Region. Usually 32.
    pub reserved_sector_count: u16,
    pub num_fats: u8,
    _root_entry_count: u16,
    _total_sectors_16: u16,
    _media_type: u8,
    _fat_size_16: u16,
    _sectors_per_track: u16,
    _head_count: u16,
    _hidden_sector_count: u32,
    _total_sectors_32: u32,

    /* FAT32 Extended BPB */
    // The size of ONE FAT in sectors.
    pub fat_size_32: u32,
    _ext_flags: u16,
    _fs_version: u16,
    // The cluster number where the root directory starts.
    pub root_cluster: Cluster,
    _fsinfo_sector: u16,
    // More stuff.  Ignored, for now.
}

impl BiosParameterBlock {
    pub async fn new(dev: &BlockBuffer) -> Result<Self> {
        let mut raw = [0u8; 50];
        dev.read_at(0, &mut raw).await?;

        let bpb = Self {
            _jump: [raw[0], raw[1], raw[2]],
            _oem_id: raw[3..11].try_into().expect("8-byte OEM ID slice"),
            bytes_per_sector: u16::from_le_bytes([raw[11], raw[12]]),
            sectors_per_cluster: raw[13],
            reserved_sector_count: u16::from_le_bytes([raw[14], raw[15]]),
            num_fats: raw[16],
            _root_entry_count: u16::from_le_bytes([raw[17], raw[18]]),
            _total_sectors_16: u16::from_le_bytes([raw[19], raw[20]]),
            _media_type: raw[21],
            _fat_size_16: u16::from_le_bytes([raw[22], raw[23]]),
            _sectors_per_track: u16::from_le_bytes([raw[24], raw[25]]),
            _head_count: u16::from_le_bytes([raw[26], raw[27]]),
            _hidden_sector_count: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            _total_sectors_32: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            fat_size_32: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            _ext_flags: u16::from_le_bytes([raw[40], raw[41]]),
            _fs_version: u16::from_le_bytes([raw[42], raw[43]]),
            root_cluster: Cluster(u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]])),
            _fsinfo_sector: u16::from_le_bytes([raw[48], raw[49]]),
        };

        if bpb._fat_size_16 != 0 || bpb._root_entry_count != 0 || bpb._total_sectors_16 != 0 {
            warn!("Not a FAT32 volume (FAT16 fields are non-zero)");
            return Err(FsError::InvalidFs.into());
        }

        if bpb._total_sectors_32 == 0 {
            warn!("FAT32 total_sectors_32 is zero");
            return Err(FsError::InvalidFs.into());
        }

        if bpb.reserved_sector_count == 0 {
            warn!("FAT32 reserved_sector_count is zero");
            return Err(FsError::InvalidFs.into());
        }

        if bpb.fat_size_32 == 0 {
            warn!("FAT32 size is zero");
            return Err(FsError::InvalidFs.into());
        }

        if bpb.num_fats == 0 {
            warn!("Volume has 0 FATs, which is invalid.");
            return Err(FsError::InvalidFs.into());
        }

        let bytes_per_sector = bpb.bytes_per_sector;
        match bytes_per_sector {
            512 | 1024 | 2048 | 4096 => {} // Good!
            _ => {
                warn!(
                    "Bytes per sector {bytes_per_sector} is not a valid value (must be 512, 1024, 2048, or 4096)."
                );
                return Err(FsError::InvalidFs.into());
            }
        }

        if !bpb.bytes_per_sector.is_power_of_two() {
            let bytes_per_sector = bpb.bytes_per_sector;

            warn!("Bytes per sector 0x{bytes_per_sector:X} not a power of two.",);
            return Err(FsError::InvalidFs.into());
        }

        if !bpb.sectors_per_cluster.is_power_of_two() {
            warn!(
                "Sectors per cluster 0x{:X} not a power of two.",
                bpb.sectors_per_cluster
            );
            return Err(FsError::InvalidFs.into());
        }

        if !bpb.root_cluster.is_valid() {
            let root_cluster = bpb.root_cluster;

            warn!("Root cluster {root_cluster} < 2.");

            return Err(FsError::InvalidFs.into());
        }

        let fat_bytes = (bpb.fat_size_32 as u64)
            .checked_mul(bpb.bytes_per_sector as u64)
            .ok_or(FsError::InvalidFs)?;
        if fat_bytes > MAX_FAT_BYTES {
            warn!("FAT32 table size ({fat_bytes} bytes) exceeds limit");
            return Err(FsError::InvalidFs.into());
        }

        let total_fat_sectors = (bpb.fat_size_32 as u64)
            .checked_mul(bpb.num_fats as u64)
            .ok_or(FsError::InvalidFs)?;
        let data_start = (bpb.reserved_sector_count as u64)
            .checked_add(total_fat_sectors)
            .ok_or(FsError::InvalidFs)?;
        if data_start >= bpb._total_sectors_32 as u64 {
            warn!("FAT32 data region starts past end of volume");
            return Err(FsError::InvalidFs.into());
        }

        let total_data_sectors = bpb._total_sectors_32 - data_start as u32;
        let max_clusters = total_data_sectors / bpb.sectors_per_cluster as u32;
        if bpb.root_cluster.0 - 2 >= max_clusters {
            warn!(
                "FAT32 root_cluster {} exceeds volume cluster count {max_clusters}",
                bpb.root_cluster
            );
            return Err(FsError::InvalidFs.into());
        }

        Ok(bpb)
    }

    pub fn sector_offset(&self, sector: Sector) -> u64 {
        sector.0 as u64 * self.bytes_per_sector as u64
    }

    pub fn fat_region(&self, fat_number: usize) -> Option<(Sector, Sector)> {
        if fat_number >= self.num_fats as usize {
            None
        } else {
            let fat_idx = u32::try_from(fat_number).ok()?;
            let offset = self.fat_size_32.checked_mul(fat_idx)?;
            let start = self.fat_region_start().0.checked_add(offset)?;
            let end = start.checked_add(self.fat_size_32)?;

            Some((Sector(start), Sector(end)))
        }
    }

    pub fn fat_region_start(&self) -> Sector {
        Sector(self.reserved_sector_count as _)
    }

    pub fn fat_len(&self) -> Sector {
        Sector(self.fat_size_32 as _)
    }

    pub fn data_region_start(&self) -> Sector {
        self.fat_region_start() + self.fat_len() * self.num_fats as usize
    }

    pub fn sector_size(&self) -> usize {
        self.bytes_per_sector as _
    }

    pub fn cluster_to_sectors(&self, cluster: Cluster) -> Result<impl Iterator<Item = Sector>> {
        let rel = cluster.0.checked_sub(2).ok_or_else(|| {
            warn!("Cannot convert sentinel cluster number");
            FsError::InvalidFs
        })?;
        let spc = self.sectors_per_cluster as u32;
        let rel_sectors = rel.checked_mul(spc).ok_or(FsError::InvalidFs)?;
        let root_sector = self
            .data_region_start()
            .0
            .checked_add(rel_sectors)
            .ok_or(FsError::InvalidFs)?;
        let end_sector = root_sector.checked_add(spc).ok_or(FsError::InvalidFs)?;

        Ok(Sector(root_sector).sectors_until(Sector(end_sector)))
    }
}

#[cfg(test)]
pub mod test {
    use super::{BiosParameterBlock, Cluster, Sector};

    // A helper to create a typical FAT32 BPB for testing.
    pub fn create_test_bpb() -> BiosParameterBlock {
        BiosParameterBlock {
            _jump: [0; 3],
            _oem_id: [0; 8],
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            reserved_sector_count: 32,
            num_fats: 2,
            _root_entry_count: 0,
            _total_sectors_16: 0,
            _media_type: 0,
            _fat_size_16: 0,
            _sectors_per_track: 0,
            _head_count: 0,
            _hidden_sector_count: 0,
            _total_sectors_32: 0,
            fat_size_32: 1000, // Size of ONE FAT in sectors
            _ext_flags: 0,
            _fs_version: 0,
            root_cluster: Cluster(2),
            _fsinfo_sector: 0,
        }
    }

    #[test]
    fn sector_iter() {
        let sec = Sector(3);
        let mut iter = sec.sectors_until(Sector(6));

        assert_eq!(iter.next(), Some(Sector(3)));
        assert_eq!(iter.next(), Some(Sector(4)));
        assert_eq!(iter.next(), Some(Sector(5)));
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn cluster_validity() {
        assert!(!Cluster(0).is_valid());
        assert!(!Cluster(1).is_valid());
        assert!(Cluster(2).is_valid());
        assert!(Cluster(u32::MAX).is_valid());
    }

    #[test]
    fn fat_layout_calculations() {
        let bpb = create_test_bpb();

        // The first FAT should start immediately after the reserved region.
        assert_eq!(bpb.fat_region_start(), Sector(32));

        assert_eq!(bpb.fat_len(), Sector(1000));

        // 32 (reserved) + 2 * 1000 (fats) = 2032
        assert_eq!(bpb.data_region_start(), Sector(2032));
    }

    #[test]
    fn fat_region_lookup() {
        let bpb = create_test_bpb();

        // First FAT (FAT 0)
        let (start0, end0) = bpb.fat_region(0).unwrap();
        assert_eq!(start0, Sector(32));
        assert_eq!(end0, Sector(32 + 1000));

        // Second FAT (FAT 1)
        let (start1, end1) = bpb.fat_region(1).unwrap();
        assert_eq!(start1, Sector(32 + 1000));
        assert_eq!(end1, Sector(32 + 1000 + 1000));

        // There is no third FAT
        assert!(bpb.fat_region(2).is_none());
    }

    #[test]
    fn cluster_to_sector_conversion() {
        let bpb = create_test_bpb();
        let data_start = bpb.data_region_start(); // 2032
        let spc = bpb.sectors_per_cluster as u32; // 8

        // Cluster 2 is the first data cluster. It should start at the beginning
        // of the data region.
        let mut cluster2_sectors = bpb.cluster_to_sectors(Cluster(2)).unwrap();
        assert_eq!(cluster2_sectors.next(), Some(Sector(data_start.0))); // 2032
        assert_eq!(
            cluster2_sectors.last(),
            Some(Sector(data_start.0 + spc - 1))
        ); // 2039

        // Cluster 3 is the second data cluster.
        let mut cluster3_sectors = bpb.cluster_to_sectors(Cluster(3)).unwrap();
        assert_eq!(cluster3_sectors.next(), Some(Sector(data_start.0 + spc))); // 2040
        assert_eq!(
            cluster3_sectors.last(),
            Some(Sector(data_start.0 + 2 * spc - 1))
        ); // 2047
    }

    #[test]
    fn cluster_to_sector_invalid_input() {
        let bpb = create_test_bpb();

        // Clusters 0 and 1 are reserved and should not be converted to sectors.
        assert!(bpb.cluster_to_sectors(Cluster(0)).is_err());
        assert!(bpb.cluster_to_sectors(Cluster(1)).is_err());
        // Overflowing cluster numbers must return Err rather than panicking.
        assert!(bpb.cluster_to_sectors(Cluster(u32::MAX)).is_err());
    }

    #[test]
    fn fat_region_overflow_returns_none() {
        let mut bpb = create_test_bpb();
        bpb.fat_size_32 = u32::MAX;
        assert!(bpb.fat_region(0).is_none());
        assert!(bpb.fat_region(1).is_none());
    }
}
