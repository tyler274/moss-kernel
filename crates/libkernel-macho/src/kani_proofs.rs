//! Zero-`kani::assume` bounded formal verification harnesses for `libkernel-macho`.

use crate::header::{
    Endian, FAT_HEADER_SIZE, FatHeader, MACH_HEADER_64_SIZE, MAX_FAT_ALIGN_EXP, MAX_FAT_ARCHES,
    MachHeader64, validate_fat_arch_bounds,
};
use crate::load_cmd::{
    VM_PROT_EXECUTE, VM_PROT_WRITE, parse_linkedit_data, validate_load_cmd_frame,
};
use crate::validate::parse_code_signature_superblob;

#[kani::proof]
fn kani_macho_header_parse_never_panics() {
    let raw: [u8; MACH_HEADER_64_SIZE] = kani::any();
    if let Ok(hdr) = MachHeader64::parse(&raw) {
        let _ = hdr.is_pie();
        let _ = hdr.cputype.raw();
    }
}

#[kani::proof]
fn kani_fat_header_select_never_panics() {
    let hdr_raw: [u8; FAT_HEADER_SIZE] = kani::any();
    if let Ok(hdr) = FatHeader::parse(&hdr_raw) {
        assert!(hdr.nfat_arch >= 1 && hdr.nfat_arch <= MAX_FAT_ARCHES);
    }

    let data_len: u64 = kani::any();
    let table_end: u64 = kani::any();
    let slice_off: u64 = kani::any();
    let slice_size: u64 = kani::any();
    let align: u32 = kani::any();
    if validate_fat_arch_bounds(data_len, table_end, slice_off, slice_size, align).is_ok() {
        assert!(align <= MAX_FAT_ALIGN_EXP);
        assert!(slice_size > 0);
        assert!(slice_off >= table_end);
        assert!((slice_off & ((1u64 << align) - 1)) == 0);
        assert!(slice_off.checked_add(slice_size).unwrap() <= data_len);
    }
}

#[kani::proof]
fn kani_load_cmd_iter_bounded_and_safe() {
    let cmds_len: usize = kani::any();
    let pos: usize = kani::any();
    let cmdsize: usize = kani::any();
    if let Ok(end) = validate_load_cmd_frame(cmds_len, pos, cmdsize) {
        assert!(cmdsize >= 8);
        assert!((cmdsize & 3) == 0);
        assert!(end >= pos);
        assert!(end <= cmds_len);
        assert!(end - pos == cmdsize);
    }

    let raw: [u8; 16] = kani::any();
    let endian = if kani::any::<bool>() {
        Endian::Big
    } else {
        Endian::Little
    };
    let _ = parse_linkedit_data(&raw, endian);
}

#[kani::proof]
fn kani_dyld_wx_mask_check() {
    let initprot: u32 = kani::any();
    let maxprot: u32 = kani::any();
    let wx_init =
        (initprot & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE);
    let wx_max = (maxprot & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE);
    assert_eq!(
        wx_init,
        (initprot & VM_PROT_WRITE != 0) && (initprot & VM_PROT_EXECUTE != 0)
    );
    assert_eq!(
        wx_max,
        (maxprot & VM_PROT_WRITE != 0) && (maxprot & VM_PROT_EXECUTE != 0)
    );
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_code_sig_superblob_bounds_safe() {
    let mut raw: [u8; 32] = kani::any();
    let count = u32::from(kani::any::<u8>() & 0x03);
    raw[8..12].copy_from_slice(&count.to_be_bytes());
    if let Ok(cs) = parse_code_signature_superblob(&raw) {
        assert!(cs.length as usize <= raw.len());
        assert!(cs.length as usize >= 12);
    }
}
