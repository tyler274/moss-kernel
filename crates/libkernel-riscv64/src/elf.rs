//! Static `ELF64` RISC-V executable validation for loading a user image.
//!
//! [`parse_exec`] accepts only a little-endian `ET_EXEC` image for `EM_RISCV`
//! whose `PT_LOAD` segments lie inside a caller-supplied user window, have no
//! writable-and-executable segment, never share a 4 KiB page, and contain the
//! entry point in an executable segment. Every offset and size is checked for
//! overflow, so arbitrary input either parses or returns an error.

/// `e_machine` for RISC-V.
pub const EM_RISCV: u16 = 243;
/// `e_type` for a fixed-address executable.
pub const ET_EXEC: u16 = 2;
/// `p_type` of a loadable segment.
pub const PT_LOAD: u32 = 1;
/// Segment is executable.
pub const PF_X: u32 = 1;
/// Segment is writable.
pub const PF_W: u32 = 2;
/// Segment is readable.
pub const PF_R: u32 = 4;
/// Most `PT_LOAD` segments [`parse_exec`] accepts.
pub const MAX_SEGMENTS: usize = 4;

const PAGE: u64 = 4096;
const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;

/// Access a segment asks for, from its `p_flags`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentPerms {
    /// `PF_R`.
    pub read: bool,
    /// `PF_W`.
    pub write: bool,
    /// `PF_X`.
    pub exec: bool,
}

/// One validated `PT_LOAD` segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    /// First virtual address (`p_vaddr`).
    pub vaddr: u64,
    /// Bytes in memory (`p_memsz`); bytes past `file_len` are zero.
    pub mem_len: u64,
    /// Offset of the file bytes in the image (`p_offset`).
    pub file_offset: usize,
    /// Bytes copied from the file (`p_filesz`).
    pub file_len: usize,
    /// Requested access.
    pub perms: SegmentPerms,
}

impl Segment {
    /// First page-aligned address the segment touches.
    pub const fn page_start(&self) -> u64 {
        self.vaddr & !(PAGE - 1)
    }

    /// Page-aligned end of the segment (exclusive).
    pub const fn page_end(&self) -> u64 {
        (self.vaddr + self.mem_len).next_multiple_of(PAGE)
    }
}

/// A validated executable image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecImage {
    /// Entry point (`e_entry`).
    pub entry: u64,
    segments: [Option<Segment>; MAX_SEGMENTS],
}

impl ExecImage {
    /// The loadable segments, in program-header order.
    pub fn segments(&self) -> impl Iterator<Item = &Segment> {
        self.segments.iter().flatten()
    }
}

/// Error returned by [`parse_exec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    /// Bad magic, class, byte order, version, machine or type.
    NotRiscvExec,
    /// A header, table or segment lies outside the image or overflows.
    Truncated,
    /// More than [`MAX_SEGMENTS`] `PT_LOAD` segments, or none.
    SegmentCount,
    /// `p_filesz > p_memsz` or a zero-sized segment.
    BadSegmentSize,
    /// A segment leaves the user window.
    OutsideUserWindow,
    /// A segment is both writable and executable.
    WritableAndExecutable,
    /// A segment is neither readable nor executable, or is writable without
    /// being readable; neither has a valid Sv39 leaf encoding.
    UnmappablePerms,
    /// Two segments share a page.
    OverlappingSegments,
    /// `e_entry` is not inside an executable segment.
    BadEntry,
    /// The user window is empty or not page-aligned.
    BadWindow,
}

fn bytes<const N: usize>(image: &[u8], off: usize) -> Result<[u8; N], ElfError> {
    let end = off.checked_add(N).ok_or(ElfError::Truncated)?;
    image
        .get(off..end)
        .and_then(|s| s.try_into().ok())
        .ok_or(ElfError::Truncated)
}

fn u16_at(image: &[u8], off: usize) -> Result<u16, ElfError> {
    bytes(image, off).map(u16::from_le_bytes)
}

fn u32_at(image: &[u8], off: usize) -> Result<u32, ElfError> {
    bytes(image, off).map(u32::from_le_bytes)
}

fn u64_at(image: &[u8], off: usize) -> Result<u64, ElfError> {
    bytes(image, off).map(u64::from_le_bytes)
}

fn usize_of(v: u64) -> Result<usize, ElfError> {
    usize::try_from(v).map_err(|_| ElfError::Truncated)
}

/// Parses and validates a static RISC-V executable whose segments must lie
/// within `user_lo..user_hi` (both page-aligned).
pub fn parse_exec(image: &[u8], user_lo: u64, user_hi: u64) -> Result<ExecImage, ElfError> {
    if user_lo >= user_hi || !user_lo.is_multiple_of(PAGE) || !user_hi.is_multiple_of(PAGE) {
        return Err(ElfError::BadWindow);
    }
    let ident: [u8; 8] = bytes(image, 0)?;
    // ELFCLASS64, ELFDATA2LSB, EV_CURRENT.
    if ident[..4] != *b"\x7fELF" || ident[4] != 2 || ident[5] != 1 || ident[6] != 1 {
        return Err(ElfError::NotRiscvExec);
    }
    if u16_at(image, 16)? != ET_EXEC
        || u16_at(image, 18)? != EM_RISCV
        || u32_at(image, 20)? != 1
        || usize::from(u16_at(image, 52)?) != EHDR_SIZE
    {
        return Err(ElfError::NotRiscvExec);
    }
    let entry = u64_at(image, 24)?;
    let phoff = usize_of(u64_at(image, 32)?)?;
    let phentsize = usize::from(u16_at(image, 54)?);
    let phnum = usize::from(u16_at(image, 56)?);
    if phentsize != PHDR_SIZE {
        return Err(ElfError::NotRiscvExec);
    }
    let table_end = phnum
        .checked_mul(PHDR_SIZE)
        .and_then(|n| n.checked_add(phoff))
        .ok_or(ElfError::Truncated)?;
    if table_end > image.len() {
        return Err(ElfError::Truncated);
    }

    let mut segments = [None; MAX_SEGMENTS];
    let mut count = 0;
    for i in 0..phnum {
        let ph = phoff + i * PHDR_SIZE;
        if u32_at(image, ph)? != PT_LOAD {
            continue;
        }
        let flags = u32_at(image, ph + 4)?;
        let offset = u64_at(image, ph + 8)?;
        let vaddr = u64_at(image, ph + 16)?;
        let filesz = u64_at(image, ph + 32)?;
        let memsz = u64_at(image, ph + 40)?;

        if memsz == 0 || filesz > memsz {
            return Err(ElfError::BadSegmentSize);
        }
        let file_offset = usize_of(offset)?;
        let file_len = usize_of(filesz)?;
        if file_offset
            .checked_add(file_len)
            .is_none_or(|end| end > image.len())
        {
            return Err(ElfError::Truncated);
        }
        let end = vaddr
            .checked_add(memsz)
            .ok_or(ElfError::OutsideUserWindow)?;
        if vaddr < user_lo || end > user_hi {
            return Err(ElfError::OutsideUserWindow);
        }
        let perms = SegmentPerms {
            read: flags & PF_R != 0,
            write: flags & PF_W != 0,
            exec: flags & PF_X != 0,
        };
        if perms.write && perms.exec {
            return Err(ElfError::WritableAndExecutable);
        }
        if !(perms.read || perms.exec) || (perms.write && !perms.read) {
            return Err(ElfError::UnmappablePerms);
        }
        let seg = Segment {
            vaddr,
            mem_len: memsz,
            file_offset,
            file_len,
            perms,
        };
        for other in segments.iter().flatten() {
            let other: &Segment = other;
            if seg.page_start() < other.page_end() && other.page_start() < seg.page_end() {
                return Err(ElfError::OverlappingSegments);
            }
        }
        if count == MAX_SEGMENTS {
            return Err(ElfError::SegmentCount);
        }
        segments[count] = Some(seg);
        count += 1;
    }
    if count == 0 {
        return Err(ElfError::SegmentCount);
    }
    let entry_ok = segments
        .iter()
        .flatten()
        .any(|s| s.perms.exec && entry >= s.vaddr && entry - s.vaddr < s.mem_len);
    if !entry_ok {
        return Err(ElfError::BadEntry);
    }
    Ok(ExecImage { entry, segments })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a minimal executable with the given `(flags, vaddr, filesz, memsz)`
    /// segments; each segment's file bytes follow the program headers.
    pub(crate) fn build(entry: u64, segs: &[(u32, u64, u64, u64)]) -> Vec<u8> {
        let mut img = vec![0u8; EHDR_SIZE + segs.len() * PHDR_SIZE];
        img[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
        img[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        img[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[24..32].copy_from_slice(&entry.to_le_bytes());
        img[32..40].copy_from_slice(&(EHDR_SIZE as u64).to_le_bytes());
        img[52..54].copy_from_slice(&(EHDR_SIZE as u16).to_le_bytes());
        img[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        img[56..58].copy_from_slice(&(segs.len() as u16).to_le_bytes());
        for (i, &(flags, vaddr, filesz, memsz)) in segs.iter().enumerate() {
            let off = img.len() as u64;
            img.extend(core::iter::repeat_n(0xA5, filesz as usize));
            let ph = EHDR_SIZE + i * PHDR_SIZE;
            img[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            img[ph + 4..ph + 8].copy_from_slice(&flags.to_le_bytes());
            img[ph + 8..ph + 16].copy_from_slice(&off.to_le_bytes());
            img[ph + 16..ph + 24].copy_from_slice(&vaddr.to_le_bytes());
            img[ph + 32..ph + 40].copy_from_slice(&filesz.to_le_bytes());
            img[ph + 40..ph + 48].copy_from_slice(&memsz.to_le_bytes());
        }
        img
    }

    const LO: u64 = 0x1_0000;
    const HI: u64 = 0x20_0000;

    #[test]
    fn accepts_text_and_data() {
        let img = build(
            0x1_0010,
            &[
                (PF_R | PF_X, 0x1_0000, 0x40, 0x40),
                (PF_R | PF_W, 0x1_1000, 8, 0x2000),
            ],
        );
        let exec = parse_exec(&img, LO, HI).unwrap();
        assert_eq!(exec.entry, 0x1_0010);
        let segs: Vec<_> = exec.segments().copied().collect();
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[1].page_end(), 0x1_3000);
        assert!(segs[1].perms.write && !segs[1].perms.exec);
    }

    #[test]
    fn rejects_bad_images() {
        let text = (PF_R | PF_X, 0x1_0000, 0x40, 0x40);
        let cases: [(Vec<u8>, ElfError); 9] = [
            (
                build(0x1_0000, &[(PF_R | PF_W | PF_X, 0x1_0000, 4, 4)]),
                ElfError::WritableAndExecutable,
            ),
            (
                build(0x1_0000, &[text, (PF_R | PF_W, 0x1_0800, 4, 4)]),
                ElfError::OverlappingSegments,
            ),
            (
                build(0x1_0000, &[(PF_R | PF_X, 0x1F_F000, 4, 0x2000)]),
                ElfError::OutsideUserWindow,
            ),
            (
                build(0x1_0000, &[(PF_R | PF_X, 0x8000, 4, 4)]),
                ElfError::OutsideUserWindow,
            ),
            (
                build(0x1_0000, &[(PF_R | PF_X, 0x1_0000, 8, 4)]),
                ElfError::BadSegmentSize,
            ),
            (
                build(0x1_1000, &[text, (PF_R | PF_W, 0x1_1000, 4, 4)]),
                ElfError::BadEntry,
            ),
            (build(0x1_0000, &[]), ElfError::SegmentCount),
            (
                build(0x1_0000, &[text, (PF_W, 0x1_1000, 4, 4)]),
                ElfError::UnmappablePerms,
            ),
            (
                build(0x1_0000, &[text, (0, 0x1_1000, 4, 4)]),
                ElfError::UnmappablePerms,
            ),
        ];
        for (img, want) in cases {
            assert_eq!(parse_exec(&img, LO, HI), Err(want));
        }

        let mut wrong_machine = build(0x1_0000, &[text]);
        wrong_machine[18] = 62;
        assert_eq!(
            parse_exec(&wrong_machine, LO, HI),
            Err(ElfError::NotRiscvExec)
        );

        let mut past_end = build(0x1_0000, &[text]);
        past_end.truncate(past_end.len() - 1);
        assert_eq!(parse_exec(&past_end, LO, HI), Err(ElfError::Truncated));

        let ok = build(0x1_0000, &[text]);
        for (lo, hi) in [(LO + 1, HI), (LO, HI - 1), (HI, LO), (LO, LO)] {
            assert_eq!(parse_exec(&ok, lo, hi), Err(ElfError::BadWindow));
        }
        let x_only = build(0x1_0000, &[(PF_X, 0x1_0000, 4, 4)]);
        assert!(parse_exec(&x_only, LO, HI).is_ok());

        let mut huge_phnum = build(0x1_0000, &[text]);
        huge_phnum[56..58].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(parse_exec(&huge_phnum, LO, HI), Err(ElfError::Truncated));
    }
}
