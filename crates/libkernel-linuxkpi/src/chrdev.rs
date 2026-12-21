//! Linux `dev_t` encoding, `miscdevice` metadata, and `_IOC` ioctl numbers.

/// Bit width of minor numbers in Linux `dev_t` (`MINORBITS = 20`).
pub const MINOR_BITS: u32 = 20;
/// Bitmask of minor numbers in Linux `dev_t` (`MINORMASK`).
pub const MINOR_MASK: u32 = (1 << MINOR_BITS) - 1;
/// Maximum valid major number (`12` bits in Linux `dev_t`).
pub const MAX_MAJOR: u32 = (1 << (32 - MINOR_BITS)) - 1;

/// Encoded Linux `dev_t` (`MKDEV(major, minor)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevT(u32);

impl DevT {
    /// Encodes `(major, minor)` if both fit in Linux `12:20` bitfields.
    #[must_use]
    pub const fn mkdev(major: u32, minor: u32) -> Option<Self> {
        if major <= MAX_MAJOR && minor <= MINOR_MASK {
            Some(Self((major << MINOR_BITS) | minor))
        } else {
            None
        }
    }

    /// Raw `dev_t` representation.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Decoded major number (`MAJOR(dev)`).
    #[must_use]
    pub const fn major(self) -> u32 {
        self.0 >> MINOR_BITS
    }

    /// Decoded minor number (`MINOR(dev)`).
    #[must_use]
    pub const fn minor(self) -> u32 {
        self.0 & MINOR_MASK
    }
}

/// Direction bits encoded in Linux `_IOC` ioctl request numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IocDir {
    /// No payload transfer (`_IOC_NONE = 0`).
    None = 0,
    /// Write from userspace to kernel (`_IOC_WRITE = 1`).
    Write = 1,
    /// Read from kernel to userspace (`_IOC_READ = 2`).
    Read = 2,
    /// Bidirectional transfer (`_IOC_READ | _IOC_WRITE = 3`).
    ReadWrite = 3,
}

/// Decoded Linux `_IOC` command fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IocCmd {
    /// Transfer direction.
    pub dir: IocDir,
    /// Driver magic byte (`_IOC_TYPE`).
    pub magic: u8,
    /// Function ordinal (`_IOC_NR`).
    pub nr: u8,
    /// Argument size in bytes (`_IOC_SIZE`, 14-bit).
    pub size: u16,
}

/// Mask for the 14-bit `_IOC_SIZE` field.
pub const IOC_SIZE_MASK: u16 = 0x3FFF;

impl IocCmd {
    /// Encodes this command into a 32-bit Linux ioctl request word, returning
    /// `None` if `size` exceeds 14 bits (`0x3FFF`).
    #[must_use]
    pub const fn encode(self) -> Option<u32> {
        if self.size > IOC_SIZE_MASK {
            return None;
        }
        Some(
            ((self.dir as u32) << 30)
                | ((self.size as u32) << 16)
                | ((self.magic as u32) << 8)
                | (self.nr as u32),
        )
    }

    /// Decodes a 32-bit Linux ioctl request word into [`IocCmd`].
    #[must_use]
    pub const fn decode(raw: u32) -> Self {
        let dir = match (raw >> 30) & 0x3 {
            1 => IocDir::Write,
            2 => IocDir::Read,
            3 => IocDir::ReadWrite,
            _ => IocDir::None,
        };
        Self {
            dir,
            size: ((raw >> 16) & (IOC_SIZE_MASK as u32)) as u16,
            magic: ((raw >> 8) & 0xFF) as u8,
            nr: (raw & 0xFF) as u8,
        }
    }
}

/// Descriptive metadata matching Linux `struct miscdevice`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MiscDeviceDesc {
    /// Character device major number (`10` for Linux misc, or driver major).
    pub major: u32,
    /// Character device minor number.
    pub minor: u32,
    /// Device node name under `/dev`.
    pub name: &'static str,
    /// POSIX mode bits (e.g. `0o666`).
    pub mode: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devt_and_ioc_encoding() {
        let dev = DevT::mkdev(195, 255).unwrap();
        assert_eq!(dev.major(), 195);
        assert_eq!(dev.minor(), 255);
        assert_eq!(DevT::mkdev(MAX_MAJOR + 1, 0), None);
        assert_eq!(DevT::mkdev(195, MINOR_MASK + 1), None);

        // Matches Linux `DMA_BUF_IOCTL_SYNC` = `_IOW('b', 0, struct dma_buf_sync)` = 0x4008_6200.
        let cmd = IocCmd {
            dir: IocDir::Write,
            magic: b'b',
            nr: 0,
            size: 8,
        };
        assert_eq!(cmd.encode(), Some(0x4008_6200));
        assert_eq!(IocCmd::decode(0x4008_6200), cmd);

        // Matches `DRM_IOCTL_PRIME_HANDLE_TO_FD` = 0xC00C_642D.
        let prime = IocCmd::decode(0xC00C_642D);
        assert_eq!(prime.dir, IocDir::ReadWrite);
        assert_eq!(prime.magic, b'd');
        assert_eq!(prime.nr, 0x2D);
        assert_eq!(prime.size, 12);
    }
}
