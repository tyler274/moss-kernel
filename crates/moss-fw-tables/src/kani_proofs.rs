//! Bounded Kani panic-freedom and zero-overflow proofs for `moss-fw-tables`.

use crate::acpi::{
    ChecksumAcc, DmarEntryIter, IvrsBlockIter, MadtEntryIter, checksum_ok, parse_fadt_fields,
    parse_madt_header_fields, parse_madt_record, parse_mcfg_entry, parse_rsdp_v1,
    parse_rsdp_v2_fields, parse_sdt_header, parse_tpm2,
};
use crate::cursor::TableCursor;
use crate::fdt::{FdtStructIter, parse_fdt_header};
use crate::mp::{parse_mp_config_header, parse_mp_entry, parse_mp_floating_ptr};
use crate::pvh::{
    parse_boot_key_handoff, parse_hvm_start_info, parse_memmap_entry, parse_modlist_entry,
};

#[kani::proof]
#[kani::unwind(10)]
fn proof_cursor_primitives_never_panic() {
    let buf: [u8; 8] = kani::any();
    let seek_pos: usize = kani::any();
    let skip_len: usize = kani::any();
    let read_len: usize = kani::any();
    let align: usize = kani::any();

    let mut c = TableCursor::new(&buf);
    let _ = c.seek(seek_pos);
    let _ = c.skip(skip_len);
    let _ = c.align_up(align);
    let _ = c.peek_bytes(read_len);
    let _ = c.read_bytes(read_len);
    let _ = c.read_u8();
    let _ = c.read_u16_le();
    let _ = c.read_u32_le();
    let _ = c.read_u64_le();
    let _ = c.read_u16_be();
    let _ = c.read_u32_be();
    let _ = c.read_u64_be();
    let _ = c.read_cstr();
}

#[kani::proof]
fn proof_cursor_bounds_invariant() {
    let buf: [u8; 16] = kani::any();
    let n1: usize = kani::any();
    let n2: usize = kani::any();
    let mut c = TableCursor::new(&buf);
    if let Ok(s1) = c.read_bytes(n1) {
        assert_eq!(s1.len(), n1);
        assert_eq!(c.position(), n1);
        assert!(c.position() <= buf.len());
    }
    if let Ok(s2) = c.read_bytes(n2) {
        assert_eq!(s2.len(), n2);
        assert!(c.position() <= buf.len());
    }
}

#[kani::proof]
#[kani::unwind(22)]
fn proof_acpi_checksum_and_sdt_header() {
    let buf: [u8; 20] = kani::any();
    let mut acc = ChecksumAcc::new();
    acc.update(&buf[..8]);
    acc.update(&buf[8..]);
    assert_eq!(acc.is_valid(), checksum_ok(&buf));
    let _ = parse_rsdp_v1(&buf);

    let hdr: [u8; 36] = kani::any();
    let _ = parse_sdt_header(&hdr);
}

#[kani::proof]
#[kani::unwind(22)]
fn proof_acpi_rsdp_v2_header() {
    let buf: [u8; 36] = kani::any();
    let _ = parse_rsdp_v2_fields(&buf, true);
}

#[kani::proof]
fn proof_acpi_madt_header() {
    let hdr: [u8; 44] = kani::any();
    let _ = parse_madt_header_fields(&hdr);
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_acpi_madt_record_step() {
    // Exercise x86 MADT record types with fully symbolic length & payload bytes (zero `assume`).
    for ty in [0u8, 1, 2, 3, 4, 5, 9, 10, 0x7F] {
        let mut rec: [u8; 16] = kani::any();
        rec[0] = ty;
        if let Ok((_entry, len)) = parse_madt_record(&rec) {
            assert!(len >= 2);
            assert!(len <= rec.len());
        }
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn proof_acpi_madt_gic_record_bounds() {
    // Exercise GIC MADT record types with fully symbolic length & payload bytes (zero `assume`).
    for ty in [11u8, 12, 14, 15] {
        let mut rec: [u8; 24] = kani::any();
        rec[0] = ty;
        if let Ok((_entry, len)) = parse_madt_record(&rec) {
            assert!(len >= 2);
            assert!(len <= rec.len());
        }
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn proof_acpi_madt_zero_len_terminates() {
    let mut payload: [u8; 8] = kani::any();
    payload[1] = 0; // force zero-length record
    let mut it = MadtEntryIter::new(&payload);
    assert!(it.next().is_some_and(|r| r.is_err()));
    assert!(it.next().is_none());
}

#[kani::proof]
fn proof_acpi_mcfg_and_fadt() {
    let entry: [u8; 16] = kani::any();
    let _ = parse_mcfg_entry(&entry);

    let fadt: [u8; 129] = kani::any();
    let _ = parse_fadt_fields(&fadt);
}

#[kani::proof]
#[kani::unwind(2)]
fn proof_acpi_dmar_single_step() {
    let payload: [u8; 24] = kani::any();
    let mut it = DmarEntryIter::new(&payload);
    let _ = it.next();
}

#[kani::proof]
#[kani::unwind(2)]
fn proof_acpi_ivrs_single_step() {
    let payload: [u8; 40] = kani::any();
    let mut it = IvrsBlockIter::new(&payload);
    let _ = it.next();
}

#[kani::proof]
#[kani::unwind(56)]
fn proof_acpi_tpm2_header() {
    let buf: [u8; 52] = kani::any();
    let _ = parse_tpm2(&buf);
}

#[kani::proof]
#[kani::unwind(18)]
fn proof_mp_floating_ptr_and_config_header() {
    let fp: [u8; 16] = kani::any();
    let _ = parse_mp_floating_ptr(&fp);

    let hdr: [u8; 44] = kani::any();
    let _ = parse_mp_config_header(&hdr);
}

#[kani::proof]
fn proof_mp_entry_step() {
    let entry: [u8; 20] = kani::any();
    if let Ok((_e, len)) = parse_mp_entry(&entry) {
        assert!(len == 8 || len == 20);
        assert!(len <= entry.len());
    }
}

#[kani::proof]
fn proof_pvh_parsers_never_panic() {
    let buf: [u8; 64] = kani::any();
    let _ = parse_hvm_start_info(&buf);
    let _ = parse_memmap_entry(&buf);
    let _ = parse_modlist_entry(&buf);
    let _ = parse_boot_key_handoff(&buf);
}

#[kani::proof]
fn proof_fdt_header_never_panic() {
    let buf: [u8; 48] = kani::any();
    let _ = parse_fdt_header(&buf);
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_fdt_token_single_step() {
    let struct_blk: [u8; 12] = kani::any();
    let strings: [u8; 8] = kani::any();
    let mut it = FdtStructIter::new(&struct_blk, &strings);
    let _ = it.next();
}
