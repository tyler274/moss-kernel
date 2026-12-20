//! Host unit and adversarial tests for `moss-fw-tables`.

use moss_fw_tables::acpi::{
    ChecksumAcc, DmarEntry, IvrsBlock, MadtEntry, checksum_ok, parse_dmar, parse_fadt, parse_ivrs,
    parse_madt, parse_mcfg, parse_rsdp, parse_rsdt, parse_sdt_header, parse_tpm2, parse_xsdt,
};
use moss_fw_tables::cursor::{TableCursor, TableError};
use moss_fw_tables::fdt::{
    FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_HEADER_LEN, FDT_MAGIC, FDT_NOP, FDT_PROP, Fdt,
    FdtReserveEntry, FdtToken, parse_fdt_header,
};
use moss_fw_tables::mp::{MpEntry, parse_mp_config, parse_mp_floating_ptr};
use moss_fw_tables::pvh::{
    HVM_MEMMAP_TYPE_RAM, XEN_HVM_START_MAGIC_VALUE, parse_boot_key_handoff, parse_hvm_start_info,
    parse_memmap_entry, parse_modlist_entry,
};

fn fix_acpi_checksum(buf: &mut [u8], checksum_offset: usize) {
    buf[checksum_offset] = 0;
    let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    buf[checksum_offset] = 0u8.wrapping_sub(sum);
    assert!(checksum_ok(buf));
}

fn build_sdt(sig: &[u8; 4], revision: u8, body: &[u8]) -> Vec<u8> {
    let total = 36 + body.len();
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(sig);
    out[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    out[8] = revision;
    out[10..16].copy_from_slice(b"MOSS  ");
    out[16..24].copy_from_slice(b"FWTABLE ");
    out[24..28].copy_from_slice(&1u32.to_le_bytes());
    out[28..32].copy_from_slice(b"MOSS");
    out[32..36].copy_from_slice(&1u32.to_le_bytes());
    out[36..].copy_from_slice(body);
    fix_acpi_checksum(&mut out, 9);
    out
}

#[test]
fn cursor_bounds_and_overflow() {
    let data = [0x11, 0x22, 0x33, 0x44, b'h', b'i', 0, 0xAA];
    let mut c = TableCursor::new(&data);
    assert_eq!(c.read_u16_le().unwrap(), 0x2211);
    assert_eq!(c.read_u16_be().unwrap(), 0x3344);
    assert_eq!(c.read_cstr().unwrap(), b"hi");
    assert_eq!(c.position(), 7);
    assert_eq!(c.read_u16_le(), Err(TableError::Truncated));
    assert_eq!(c.skip(usize::MAX), Err(TableError::Overflow));
    assert_eq!(c.align_up(3), Err(TableError::Misaligned));
    assert_eq!(c.align_up(8).unwrap(), ());
    assert_eq!(c.position(), 8);
    assert!(c.is_empty());
    assert_eq!(c.read_cstr(), Err(TableError::UnterminatedString));
}

#[test]
fn acpi_checksum_streaming() {
    let mut table = vec![1, 2, 3, 4, 5, 6, 7, 8];
    fix_acpi_checksum(&mut table, 0);
    let mut acc = ChecksumAcc::new();
    acc.update(&table[..3]);
    acc.update(&table[3..]);
    assert!(acc.is_valid());
    assert!(!checksum_ok(&[]));
}

#[test]
fn rsdp_v1_and_v2_and_bad_cases() {
    let mut v1 = [0u8; 20];
    v1[0..8].copy_from_slice(b"RSD PTR ");
    v1[9..15].copy_from_slice(b"MOSS  ");
    v1[15] = 0;
    v1[16..20].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    fix_acpi_checksum(&mut v1, 8);

    let parsed_v1 = parse_rsdp(&v1).unwrap();
    assert_eq!(parsed_v1.revision, 0);
    assert_eq!(parsed_v1.rsdt_addr, 0x1234_5678);
    assert_eq!(parsed_v1.xsdt_addr, 0);
    assert_eq!(parsed_v1.length, 20);

    let mut v2 = [0u8; 36];
    v2[0..8].copy_from_slice(b"RSD PTR ");
    v2[9..15].copy_from_slice(b"MOSS  ");
    v2[15] = 2;
    v2[16..20].copy_from_slice(&0x1000_0000u32.to_le_bytes());
    v2[20..24].copy_from_slice(&36u32.to_le_bytes());
    v2[24..32].copy_from_slice(&0x0000_0000_2000_0000u64.to_le_bytes());
    fix_acpi_checksum(&mut v2[..20], 8);
    fix_acpi_checksum(&mut v2, 32);

    let parsed_v2 = parse_rsdp(&v2).unwrap();
    assert_eq!(parsed_v2.revision, 2);
    assert_eq!(parsed_v2.length, 36);
    assert_eq!(parsed_v2.xsdt_addr, 0x2000_0000);

    // Corrupt extended checksum.
    let mut bad_ext = v2;
    bad_ext[25] ^= 0xFF;
    assert_eq!(parse_rsdp(&bad_ext), Err(TableError::BadChecksum));

    // v2 with length < 36.
    let mut bad_len = v2;
    bad_len[20..24].copy_from_slice(&24u32.to_le_bytes());
    fix_acpi_checksum(&mut bad_len[..20], 8);
    fix_acpi_checksum(&mut bad_len, 32);
    assert_eq!(parse_rsdp(&bad_len), Err(TableError::InvalidLength));

    // Bad signature.
    let mut bad_sig = v1;
    bad_sig[0] = b'X';
    assert_eq!(parse_rsdp(&bad_sig), Err(TableError::BadMagic));
}

#[test]
fn rsdt_and_xsdt_iteration() {
    let mut rbody = Vec::new();
    rbody.extend_from_slice(&0x1111_0000u32.to_le_bytes());
    rbody.extend_from_slice(&0x2222_0000u32.to_le_bytes());
    let rsdt = build_sdt(b"RSDT", 1, &rbody);
    let (_hdr, riter) = parse_rsdt(&rsdt).unwrap();
    let rptrs: Vec<u32> = riter.collect();
    assert_eq!(rptrs, vec![0x1111_0000, 0x2222_0000]);

    let mut xbody = Vec::new();
    xbody.extend_from_slice(&0x0000_0001_0000_1000u64.to_le_bytes());
    xbody.extend_from_slice(&0x0000_0002_0000_2000u64.to_le_bytes());
    let xsdt = build_sdt(b"XSDT", 1, &xbody);
    let (_hdr, xiter) = parse_xsdt(&xsdt).unwrap();
    let xptrs: Vec<u64> = xiter.collect();
    assert_eq!(xptrs, vec![0x1_0000_1000, 0x2_0000_2000]);

    // Header length < 36 rejected.
    let mut short_hdr = [0u8; 36];
    short_hdr[0..4].copy_from_slice(b"RSDT");
    short_hdr[4..8].copy_from_slice(&20u32.to_le_bytes());
    assert_eq!(parse_sdt_header(&short_hdr), Err(TableError::InvalidLength));
}

#[test]
fn madt_valid_and_adversarial_zero_len() {
    let mut body = Vec::new();
    body.extend_from_slice(&0xFEE0_0000u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes()); // flags
    // Type 0: Local APIC (8B)
    body.extend_from_slice(&[0, 8, 1, 7]);
    body.extend_from_slice(&1u32.to_le_bytes());
    // Type 1: IOAPIC (12B)
    body.extend_from_slice(&[1, 12, 2, 0]);
    body.extend_from_slice(&0xFEC0_0000u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    // Type 5: LAPIC override (12B)
    body.extend_from_slice(&[5, 12, 0, 0]);
    body.extend_from_slice(&0x0000_0000_FEE0_1000u64.to_le_bytes());
    // Type 9: x2APIC (16B)
    body.extend_from_slice(&[9, 16, 0, 0]);
    body.extend_from_slice(&0x102u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&42u32.to_le_bytes());

    let madt_bytes = build_sdt(b"APIC", 5, &body);
    let madt = parse_madt(&madt_bytes).unwrap();
    assert_eq!(madt.lapic_addr, 0xFEE0_0000);
    let entries: Vec<_> = madt.entries().map(Result::unwrap).collect();
    assert_eq!(
        entries,
        vec![
            MadtEntry::LocalApic {
                processor_uid: 1,
                apic_id: 7,
                flags: 1,
            },
            MadtEntry::IoApic {
                ioapic_id: 2,
                ioapic_addr: 0xFEC0_0000,
                gsi_base: 0,
            },
            MadtEntry::LocalApicAddressOverride {
                lapic_addr: 0xFEE0_1000,
            },
            MadtEntry::LocalX2Apic {
                x2apic_id: 0x102,
                flags: 1,
                processor_uid: 42,
            },
        ]
    );

    // Zero-length entry must yield InvalidLength and terminate iteration.
    let mut bad_body = Vec::new();
    bad_body.extend_from_slice(&0xFEE0_0000u32.to_le_bytes());
    bad_body.extend_from_slice(&0u32.to_le_bytes());
    bad_body.extend_from_slice(&[0, 0, 0, 0]);
    let bad_madt = build_sdt(b"APIC", 5, &bad_body);
    let parsed = parse_madt(&bad_madt).unwrap();
    let mut it = parsed.entries();
    assert_eq!(it.next(), Some(Err(TableError::InvalidLength)));
    assert_eq!(it.next(), None);
}

#[test]
fn mcfg_and_fadt_parsing() {
    let mut mcfg_body = vec![0u8; 8 + 16]; // 8B reserved + 1 entry
    mcfg_body[8..16].copy_from_slice(&0xE000_0000u64.to_le_bytes());
    mcfg_body[16..18].copy_from_slice(&0u16.to_le_bytes());
    mcfg_body[18] = 0;
    mcfg_body[19] = 63;
    let mcfg_bytes = build_sdt(b"MCFG", 1, &mcfg_body);
    let mcfg = parse_mcfg(&mcfg_bytes).unwrap();
    let segs: Vec<_> = mcfg.entries().collect();
    assert_eq!(segs.len(), 1);
    assert_eq!(segs[0].base_phys, 0xE000_0000);
    assert_eq!(segs[0].end_bus, 63);

    // FADT with reset register (129 bytes total = 93 byte body).
    let mut fadt_body = vec![0u8; 129 - 36];
    fadt_body[76 - 36..80 - 36].copy_from_slice(&0x0608u32.to_le_bytes());
    fadt_body[112 - 36..116 - 36].copy_from_slice(&0x0000_0400u32.to_le_bytes());
    fadt_body[116 - 36] = 1; // System I/O
    fadt_body[120 - 36..128 - 36].copy_from_slice(&0x0CF9u64.to_le_bytes());
    fadt_body[128 - 36] = 0x06;
    let fadt_bytes = build_sdt(b"FACP", 6, &fadt_body);
    let fadt = parse_fadt(&fadt_bytes).unwrap();
    assert_eq!(fadt.pm_timer_blk, 0x0608);
    assert_eq!(fadt.flags, 0x0400);
    assert!(fadt.has_reset_reg);
    assert_eq!(fadt.reset_reg_space, 1);
    assert_eq!(fadt.reset_reg_addr, 0x0CF9);
    assert_eq!(fadt.reset_value, 0x06);
}

#[test]
fn dmar_ivrs_and_tpm2_parsing() {
    // DMAR: 12B fixed after SDT + 16B DRHD + 20B RHSA.
    let mut dmar_body = vec![0u8; 12];
    dmar_body[0] = 38; // HAW => 39 bits
    dmar_body[1] = 1; // INTR_REMAP
    let mut drhd = vec![0u8; 16];
    drhd[0..2].copy_from_slice(&0u16.to_le_bytes());
    drhd[2..4].copy_from_slice(&16u16.to_le_bytes());
    drhd[4] = 1;
    drhd[6..8].copy_from_slice(&0u16.to_le_bytes());
    drhd[8..16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
    dmar_body.extend_from_slice(&drhd);
    let mut rhsa = vec![0u8; 20];
    rhsa[0..2].copy_from_slice(&3u16.to_le_bytes());
    rhsa[2..4].copy_from_slice(&20u16.to_le_bytes());
    rhsa[8..16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
    rhsa[16..20].copy_from_slice(&2u32.to_le_bytes());
    dmar_body.extend_from_slice(&rhsa);
    let dmar_bytes = build_sdt(b"DMAR", 1, &dmar_body);
    let dmar = parse_dmar(&dmar_bytes).unwrap();
    assert_eq!(dmar.host_address_bits(), 39);
    let dentries: Vec<_> = dmar.entries().map(Result::unwrap).collect();
    assert_eq!(
        dentries,
        vec![
            DmarEntry::Drhd {
                flags: 1,
                segment: 0,
                register_base_addr: 0xFED9_0000,
                device_scopes: &[],
            },
            DmarEntry::Rhsa {
                base_addr: 0xFED9_0000,
                proximity_domain: 2,
            },
        ]
    );

    // IVRS: 12B fixed after SDT + 40B IVHD(0x11).
    let mut ivrs_body = vec![0u8; 12];
    let iv_info = (48u32 << 15) | (48u32 << 8);
    ivrs_body[0..4].copy_from_slice(&iv_info.to_le_bytes());
    let mut ivhd = vec![0u8; 40];
    ivhd[0] = 0x11;
    ivhd[1] = 0x05;
    ivhd[2..4].copy_from_slice(&40u16.to_le_bytes());
    ivhd[4..6].copy_from_slice(&0x0002u16.to_le_bytes());
    ivhd[8..16].copy_from_slice(&0xFEB8_0000u64.to_le_bytes());
    ivhd[24..32].copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes());
    ivrs_body.extend_from_slice(&ivhd);
    let ivrs_bytes = build_sdt(b"IVRS", 2, &ivrs_body);
    let ivrs = parse_ivrs(&ivrs_bytes).unwrap();
    assert_eq!(ivrs.va_size(), 48);
    assert_eq!(ivrs.pa_size(), 48);
    let blocks: Vec<_> = ivrs.blocks().map(Result::unwrap).collect();
    assert_eq!(
        blocks,
        vec![IvrsBlock::Ivhd {
            block_type: 0x11,
            flags: 0x05,
            device_id: 0x0002,
            cap_offset: 0,
            iommu_base_addr: 0xFEB8_0000,
            pci_segment: 0,
            iommu_info: 0,
            efr_image: Some(0xDEAD_BEEF),
            entries: &[],
        }]
    );

    // TPM2 with LAML/LASA (76 bytes total = 40 byte body).
    let mut tpm2_body = vec![0u8; 40];
    tpm2_body[0..2].copy_from_slice(&0u16.to_le_bytes()); // platform class
    tpm2_body[4..12].copy_from_slice(&0xFED4_0040u64.to_le_bytes()); // control area
    tpm2_body[12..16].copy_from_slice(&7u32.to_le_bytes()); // CRB start method
    tpm2_body[28..32].copy_from_slice(&0x10000u32.to_le_bytes()); // LAML
    tpm2_body[32..40].copy_from_slice(&0x7000_0000u64.to_le_bytes()); // LASA
    let tpm2_bytes = build_sdt(b"TPM2", 4, &tpm2_body);
    let tpm2 = parse_tpm2(&tpm2_bytes).unwrap();
    assert_eq!(tpm2.control_area_addr, 0xFED4_0040);
    assert_eq!(tpm2.start_method, 7);
    assert_eq!(tpm2.log_area_min_length, Some(0x10000));
    assert_eq!(tpm2.log_area_start_addr, Some(0x7000_0000));
}

#[test]
fn mp_table_and_pvh_and_fdt_parsing() {
    // MP floating pointer.
    let mut mp_fp = [0u8; 16];
    mp_fp[0..4].copy_from_slice(b"_MP_");
    mp_fp[4..8].copy_from_slice(&0x0009_FC40u32.to_le_bytes());
    mp_fp[8] = 1;
    mp_fp[9] = 4;
    fix_acpi_checksum(&mut mp_fp, 10);
    let fp = parse_mp_floating_ptr(&mp_fp).unwrap();
    assert_eq!(fp.config_table_addr, 0x0009_FC40);
    assert_eq!(fp.length_bytes, 16);

    // PCMP table with 1 processor + 1 IOAPIC.
    let total = 44 + 20 + 8;
    let mut pcmp = vec![0u8; total];
    pcmp[0..4].copy_from_slice(b"PCMP");
    pcmp[4..6].copy_from_slice(&(total as u16).to_le_bytes());
    pcmp[6] = 4;
    pcmp[34..36].copy_from_slice(&2u16.to_le_bytes());
    pcmp[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
    pcmp[44] = 0; // processor
    pcmp[45] = 3; // APIC ID
    pcmp[47] = 1; // enabled
    pcmp[64] = 2; // IOAPIC
    pcmp[65] = 9; // ID
    pcmp[67] = 1; // enabled
    pcmp[68..72].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
    fix_acpi_checksum(&mut pcmp, 7);
    let (hdr, iter) = parse_mp_config(&pcmp).unwrap();
    assert_eq!(hdr.entry_count, 2);
    let entries: Vec<_> = iter.map(Result::unwrap).collect();
    assert_eq!(
        entries,
        vec![
            MpEntry::Processor {
                apic_id: 3,
                apic_version: 0,
                flags: 1,
                signature: 0,
                features: 0,
            },
            MpEntry::IoApic {
                ioapic_id: 9,
                ioapic_version: 0,
                flags: 1,
                ioapic_addr: 0xFEC0_0000,
            },
        ]
    );

    // PVH structures.
    let mut hvm = [0u8; 56];
    hvm[0..4].copy_from_slice(&XEN_HVM_START_MAGIC_VALUE.to_le_bytes());
    hvm[4..8].copy_from_slice(&1u32.to_le_bytes());
    hvm[32..40].copy_from_slice(&0xE0000u64.to_le_bytes());
    hvm[48..52].copy_from_slice(&3u32.to_le_bytes());
    let parsed_hvm = parse_hvm_start_info(&hvm).unwrap();
    assert_eq!(parsed_hvm.rsdp_paddr, 0xE0000);
    assert_eq!(parsed_hvm.memmap_entries, 3);

    let mut mm = [0u8; 24];
    mm[0..8].copy_from_slice(&0x100000u64.to_le_bytes());
    mm[8..16].copy_from_slice(&0x200000u64.to_le_bytes());
    mm[16..20].copy_from_slice(&HVM_MEMMAP_TYPE_RAM.to_le_bytes());
    assert_eq!(parse_memmap_entry(&mm).unwrap().size, 0x200000);

    let mut ml = [0u8; 32];
    ml[8..16].copy_from_slice(&64u64.to_le_bytes());
    assert_eq!(parse_modlist_entry(&ml).unwrap().size, 64);

    let mut bk = [0u8; 64];
    bk[32..64].fill(0x5A);
    assert_eq!(parse_boot_key_handoff(&bk).unwrap().key, [0x5A; 32]);

    // Synthetic valid FDT blob.
    let rsv_off = FDT_HEADER_LEN; // 40 (8-byte aligned)
    let rsv_block = {
        let mut r = Vec::new();
        r.extend_from_slice(&0x4000_0000u64.to_be_bytes());
        r.extend_from_slice(&0x0001_0000u64.to_be_bytes());
        r.extend_from_slice(&0u64.to_be_bytes());
        r.extend_from_slice(&0u64.to_be_bytes());
        r
    };
    let strings = b"model\0";
    let mut struct_blk = Vec::new();
    struct_blk.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
    struct_blk.extend_from_slice(b"\0\0\0\0");
    struct_blk.extend_from_slice(&FDT_NOP.to_be_bytes());
    struct_blk.extend_from_slice(&FDT_PROP.to_be_bytes());
    struct_blk.extend_from_slice(&5u32.to_be_bytes()); // len = 5 ("moss\0")
    struct_blk.extend_from_slice(&0u32.to_be_bytes()); // nameoff = 0 ("model")
    struct_blk.extend_from_slice(b"moss\0\0\0\0"); // padded to 8
    struct_blk.extend_from_slice(&FDT_END_NODE.to_be_bytes());
    struct_blk.extend_from_slice(&FDT_END.to_be_bytes());

    let struct_off = rsv_off + rsv_block.len();
    let str_off = struct_off + struct_blk.len();
    let total_sz = str_off + strings.len();
    let mut dtb = vec![0u8; FDT_HEADER_LEN];
    dtb[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
    dtb[4..8].copy_from_slice(&(total_sz as u32).to_be_bytes());
    dtb[8..12].copy_from_slice(&(struct_off as u32).to_be_bytes());
    dtb[12..16].copy_from_slice(&(str_off as u32).to_be_bytes());
    dtb[16..20].copy_from_slice(&(rsv_off as u32).to_be_bytes());
    dtb[20..24].copy_from_slice(&17u32.to_be_bytes());
    dtb[24..28].copy_from_slice(&16u32.to_be_bytes());
    dtb[32..36].copy_from_slice(&(strings.len() as u32).to_be_bytes());
    dtb[36..40].copy_from_slice(&(struct_blk.len() as u32).to_be_bytes());
    dtb.extend_from_slice(&rsv_block);
    dtb.extend_from_slice(&struct_blk);
    dtb.extend_from_slice(strings);

    let hdr_only = moss_fw_tables::fdt::parse_fdt_header_fields(&dtb[..FDT_HEADER_LEN]).unwrap();
    assert_eq!(hdr_only.totalsize as usize, dtb.len());
    assert_eq!(
        parse_fdt_header(&dtb[..FDT_HEADER_LEN]),
        Err(TableError::Truncated)
    );

    let fdt = Fdt::parse(&dtb).unwrap();
    let rsvs: Vec<_> = fdt.reserve_entries().map(Result::unwrap).collect();
    assert_eq!(
        rsvs,
        vec![FdtReserveEntry {
            address: 0x4000_0000,
            size: 0x0001_0000,
        }]
    );
    let tokens: Vec<_> = fdt.tokens().map(Result::unwrap).collect();
    assert_eq!(
        tokens,
        vec![
            FdtToken::BeginNode { name: b"" },
            FdtToken::Nop,
            FdtToken::Prop {
                name: b"model",
                value: b"moss\0",
            },
            FdtToken::EndNode,
            FdtToken::End,
        ]
    );

    // Overflow / misalignment adversarial FDT header.
    let mut bad_dtb = dtb.clone();
    bad_dtb[8..12].copy_from_slice(&(struct_off as u32 + 1).to_be_bytes());
    assert_eq!(parse_fdt_header(&bad_dtb), Err(TableError::Misaligned));

    let mut ovf_dtb = dtb;
    ovf_dtb[36..40].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(
        parse_fdt_header(&ovf_dtb),
        Err(TableError::InvalidField | TableError::Overflow)
    ));
}
