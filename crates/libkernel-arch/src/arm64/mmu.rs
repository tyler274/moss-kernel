//! Pure model of a constrained EL1 stage-1 translation regime: 4 KiB granules,
//! 48-bit VA ranges, no LPA2, and W^X per mapping. This is not the live walker:
//! it neither probes CPU features nor programs registers, keys or allocation tags.
//! The caller must establish hardware support before using an optional feature.

#![forbid(unsafe_code)]

// T0SZ = T1SZ = 16; both walks inner-shareable, WB/WA. TG0 = 00, TG1 = 10.
const TCR_BASE: u64 = 0xb510_3510;
const TBI0: u64 = 1 << 37;
const TBI1: u64 = 1 << 38;
const TBID0: u64 = 1 << 51;
const TBID1: u64 = 1 << 52;

/// Non-LPA2 `TCR_EL1.IPS` encodings supported with this granule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PaSize {
    /// 32-bit physical addresses.
    Bits32 = 0,
    /// 36-bit physical addresses.
    Bits36 = 1,
    /// 40-bit physical addresses (Moss bootstrap).
    Bits40 = 2,
    /// 42-bit physical addresses.
    Bits42 = 3,
    /// 44-bit physical addresses.
    Bits44 = 4,
    /// 48-bit physical addresses.
    Bits48 = 5,
}

impl PaSize {
    /// Exclusive end of the representable physical address space.
    pub const fn limit(self) -> u64 {
        1 << [32, 36, 40, 42, 44, 48][self as usize]
    }
}

/// Selected feature policy, not an ID-register snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmuConfig {
    /// Output and next-table address width.
    pub pa: PaSize,
    /// Require guarded executable pages (FEAT_BTI).
    pub bti: bool,
    /// Enable instruction and data pointer authentication (FEAT_PAuth).
    pub pac: bool,
    /// Enable tagged normal memory with synchronous checks (FEAT_MTE2).
    pub mte: bool,
}

/// Translation root and L0 through L3 indices for a virtual address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Walk {
    /// True for the upper VA range (TTBR1), false for TTBR0.
    pub upper: bool,
    /// Nine-bit indices, starting at the root.
    pub indices: [usize; 4],
}

impl MmuConfig {
    /// Encode `TCR_EL1`. Moss enables top-byte ignore on TTBR1. MTE also
    /// needs it on TTBR0; with PAC, restrict TBI to data addresses.
    pub const fn tcr_el1(self) -> u64 {
        let mut tcr = TCR_BASE | ((self.pa as u64) << 32) | TBI1;
        if self.mte {
            tcr |= TBI0;
        }
        if self.pac {
            tcr |= TBID1;
            if self.mte {
                tcr |= TBID0;
            }
        }
        tcr
    }

    /// Encode `MAIR_EL1`: Attr0 normal WB/WA, Attr1 Device-nGnRnE, and
    /// optionally Attr2 tagged normal WB/WA. Unused slots are zero.
    pub const fn mair_el1(self) -> u64 {
        if self.mte { 0xf0_00_ff } else { 0xff }
    }

    /// Apply WXN, PAC and MTE policy to an `SCTLR_EL1` snapshot. PAC requires
    /// initialized keys; MTE requires allocation tag access and TCF{0}=01.
    pub const fn sctlr_el1(self, old: u64) -> u64 {
        const PAC: u64 = (1 << 31) | (1 << 30) | (1 << 27) | (1 << 13); // EnIA, EnIB, EnDA, EnDB
        const ATA: u64 = (1 << 43) | (1 << 42);
        const TCF: u64 = (3 << 40) | (3 << 38);
        let mut bits = (old & !(PAC | ATA | TCF)) | (1 << 19); // WXN
        if self.pac {
            bits |= PAC;
        }
        if self.mte {
            bits |= ATA | (1 << 40) | (1 << 38);
        }
        bits
    }

    /// Split a VA after authentication. Bit 55 selects the range even when
    /// TBI applies; bits 55:48 must still be a valid extension of that range.
    pub fn walk(self, va: u64, instruction: bool) -> Option<Walk> {
        let upper = va & (1 << 55) != 0;
        let (tbi, tbid) = if upper { (TBI1, TBID1) } else { (TBI0, TBID0) };
        let tcr = self.tcr_el1();
        let ignore_tag = tcr & tbi != 0 && (!instruction || tcr & tbid == 0);
        let mask = if ignore_tag { 0xff } else { 0xffff };
        let extension = if upper { !va } else { va };
        if (extension >> 48) & mask != 0 {
            return None;
        }
        Some(Walk {
            upper,
            indices: [39, 30, 21, 12].map(|shift| ((va >> shift) & 0x1ff) as usize),
        })
    }
}

/// Four-level translation walk for a 4 KiB granule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Root; tables only.
    L0,
    /// Table or 1 GiB block.
    L1,
    /// Table or 2 MiB block.
    L2,
    /// 4 KiB page only.
    L3,
}

/// `AttrIndx` values in the modeled MAIR layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Memory {
    /// Inner-shareable normal memory.
    Normal = 0,
    /// Device-nGnRnE; never executable.
    Device = 1,
    /// Inner-shareable tagged data; requires MTE.
    Tagged = 2,
}

/// Per-leaf permissions. Writable executable mappings are unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Read-only data.
    Read,
    /// Writable data.
    ReadWrite,
    /// Code executable only at the selected privilege level.
    ReadExecute,
}

/// Descriptor subset emitted by this model. Tables carry no permission
/// overrides; leaf permissions are independent of parent descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Descriptor {
    /// Physical base of the next table.
    Table(u64),
    /// A block or page, depending on level.
    Leaf {
        /// Aligned physical base.
        pa: u64,
        /// MAIR slot.
        memory: Memory,
        /// Permit EL0 access; for code, select EL0 rather than EL1 execution.
        user: bool,
        /// Read, write and execute policy.
        access: Access,
    },
}

const ADDRESS: u64 = 0x0000_ffff_ffff_f000;
const USER: u64 = 1 << 6;
const RO: u64 = 1 << 7;
const INNER: u64 = 3 << 8;
const AF: u64 = 1 << 10;
const GP: u64 = 1 << 50;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

impl Descriptor {
    /// Encode without truncating a physical address. Reject invalid descriptor
    /// kinds, unsupported attributes, and misaligned block or page bases.
    pub fn encode(self, level: Level, config: MmuConfig) -> Option<u64> {
        let (pa, shift, bits) = match self {
            Self::Table(pa) if level != Level::L3 => (pa, 12, 0b11),
            Self::Table(_) => return None,
            Self::Leaf {
                pa,
                memory,
                user,
                access,
            } => {
                let (shift, kind) = match level {
                    Level::L0 => return None,
                    Level::L1 => (30, 0b01),
                    Level::L2 => (21, 0b01),
                    Level::L3 => (12, 0b11),
                };
                if memory == Memory::Tagged && !config.mte {
                    return None;
                }
                let mut bits = kind | AF | ((memory as u64) << 2);
                if memory != Memory::Device {
                    bits |= INNER;
                }
                if user {
                    bits |= USER;
                }
                bits |= match access {
                    Access::Read => RO | PXN | UXN,
                    Access::ReadWrite => PXN | UXN,
                    Access::ReadExecute if memory != Memory::Normal => return None,
                    Access::ReadExecute => {
                        let xn = if user { PXN } else { UXN };
                        RO | xn | if config.bti { GP } else { 0 }
                    }
                };
                (pa, shift, bits)
            }
        };
        if pa >= config.pa.limit() || pa & ((1 << shift) - 1) != 0 {
            return None;
        }
        Some(pa | bits)
    }

    /// Validate untrusted bits by reconstructing the unique encoding. This
    /// rejects invalid types, writable code, wrong-EL execution, missing AF,
    /// inconsistent GP/MAIR attributes and any unmodeled bits (including DBM).
    pub fn decode(raw: u64, level: Level, config: MmuConfig) -> Option<Self> {
        let pa = raw & ADDRESS;
        let descriptor = if level != Level::L3 && raw & 3 == 3 {
            Self::Table(pa)
        } else {
            let memory = match (raw >> 2) & 7 {
                0 => Memory::Normal,
                1 => Memory::Device,
                2 => Memory::Tagged,
                _ => return None,
            };
            let access = if raw & RO == 0 {
                Access::ReadWrite
            } else if raw & (PXN | UXN) == PXN | UXN {
                Access::Read
            } else {
                Access::ReadExecute
            };
            Self::Leaf {
                pa,
                memory,
                user: raw & USER != 0,
                access,
            }
        };
        (descriptor.encode(level, config)? == raw).then_some(descriptor)
    }
}

#[cfg(test)]
mod tests;
