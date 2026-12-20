//! x86_64 SMP topology and platform table discovery via ACPI (`MADT`, `MCFG`,
//! `FADT`, `IVRS`, `DMAR`) with Intel MP Specification (`_MP_` / `PCMP`)
//! fallback for Firecracker microVMs.
//!
//! All header validation, checksum verification, and record parsing are
//! delegated to the pure-safe `#![forbid(unsafe_code)]` [`moss_fw_tables`]
//! crate. Volatile physical-memory reads are isolated behind [`EarlyPhysMem`].

use core::{
    cell::SyncUnsafeCell,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

use super::{cpu_ops, percpu::MAX_CPUS};
use libkernel::pci::EcamSegment;
use moss_fw_tables::{
    TableCursor,
    acpi::{
        ChecksumAcc, FADT_RESET_MIN_LEN, MADT_HEADER_LEN, MCFG_ENTRY_LEN, MCFG_HEADER_LEN,
        RSDP_SIGNATURE, RSDP_V1_LEN, RSDP_V2_MIN_LEN, Rsdp, SDT_HEADER_LEN, TPM2_LOG_MIN_LEN,
        TPM2_MIN_LEN, parse_fadt_fields, parse_madt_header_fields, parse_madt_record,
        parse_mcfg_entry, parse_rsdp_v1, parse_rsdp_v2_fields, parse_sdt_header, parse_tpm2,
    },
    mp::{
        MP_FP_SIGNATURE, MpEntry, PCMP_HEADER_LEN, PCMP_SIGNATURE, parse_mp_config_header,
        parse_mp_entry, parse_mp_floating_ptr,
    },
};

/// Maximum number of PCIe ECAM allocation segments tracked from ACPI `MCFG`.
pub const MAX_ECAM_SEGMENTS: usize = 4;

/// Parsed ACPI `FADT` (`FACP`) power-management and reset descriptors.
#[derive(Clone, Copy, Debug, Default)]
pub struct FadtInfo {
    pub present: bool,
    pub pm_timer_blk: u32,
    pub flags: u32,
    pub reset_reg_space: u8,
    pub reset_reg_addr: u64,
    pub reset_value: u8,
}

/// Physical location of an optional ACPI IOMMU table (`IVRS` for AMD-Vi or
/// `DMAR` for Intel VT-d).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcpiTableSpan {
    pub phys_addr: u64,
    pub length: u32,
}

/// Parsed TCG ACPI `TPM2` descriptor discovered during early boot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tpm2Info {
    pub present: bool,
    pub platform_class: u16,
    pub control_area_addr: u64,
    pub start_method: u32,
    pub log_area_min_length: Option<u32>,
    pub log_area_start_addr: Option<u64>,
    pub table_span: AcpiTableSpan,
}

/// Discovered ACPI platform tables (`MCFG`, `FADT`, `IVRS`, `DMAR`, `TPM2`).
#[derive(Clone, Copy, Debug)]
pub struct AcpiTables {
    pub ecam_count: usize,
    pub ecam_segments: [EcamSegment; MAX_ECAM_SEGMENTS],
    pub fadt: FadtInfo,
    pub ivrs: Option<AcpiTableSpan>,
    pub dmar: Option<AcpiTableSpan>,
    pub tpm2: Tpm2Info,
}

impl AcpiTables {
    const fn empty() -> Self {
        Self {
            ecam_count: 0,
            ecam_segments: [EcamSegment {
                base_phys: 0,
                segment: 0,
                start_bus: 0,
                end_bus: 0,
            }; MAX_ECAM_SEGMENTS],
            fadt: FadtInfo {
                present: false,
                pm_timer_blk: 0,
                flags: 0,
                reset_reg_space: 0,
                reset_reg_addr: 0,
                reset_value: 0,
            },
            ivrs: None,
            dmar: None,
            tpm2: Tpm2Info {
                present: false,
                platform_class: 0,
                control_area_addr: 0,
                start_method: 0,
                log_area_min_length: None,
                log_area_start_addr: None,
                table_span: AcpiTableSpan {
                    phys_addr: 0,
                    length: 0,
                },
            },
        }
    }

    /// Returns the discovered PCIe ECAM allocation windows from ACPI `MCFG`.
    #[inline]
    pub fn ecam_segments(&self) -> &[EcamSegment] {
        &self.ecam_segments[..self.ecam_count]
    }
}

static ACPI_TABLES: SyncUnsafeCell<AcpiTables> = SyncUnsafeCell::new(AcpiTables::empty());
const MAX_IVRS_BYTES: usize = 8192;
static IVRS_DATA: SyncUnsafeCell<[u8; MAX_IVRS_BYTES]> = SyncUnsafeCell::new([0; MAX_IVRS_BYTES]);
static IVRS_LEN: SyncUnsafeCell<usize> = SyncUnsafeCell::new(0);

/// Returns the ACPI platform tables (`MCFG`, `FADT`, `IVRS`, `DMAR`) discovered
/// during early boot.
#[inline]
pub fn tables() -> &'static AcpiTables {
    // SAFETY: `ACPI_TABLES` is written once during single-core early boot before APs start.
    unsafe { &*ACPI_TABLES.get() }
}

/// Returns the raw `IVRS` ACPI table bytes copied during early boot, if
/// present and within `MAX_IVRS_BYTES`.
#[inline]
pub fn ivrs_bytes() -> Option<&'static [u8]> {
    if !TOPOLOGY_READY.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: `IVRS_DATA` and `IVRS_LEN` are written once on BSP before `TOPOLOGY_READY`.
    let len = unsafe { *IVRS_LEN.get() };
    if len == 0 || len > MAX_IVRS_BYTES {
        return None;
    }
    // SAFETY: `len <= MAX_IVRS_BYTES` and `IVRS_DATA` is immutable after `TOPOLOGY_READY`.
    Some(unsafe { &(&*IVRS_DATA.get())[..len] })
}

/// Upper bound of the early bootstrap 4 GiB identity mapping.
const EARLY_IDENTITY_LIMIT: usize = 0x1_0000_0000;

/// Default x86 Local APIC physical MMIO base.
pub const DEFAULT_LAPIC_PHYS: u64 = 0xFEE0_0000;
/// Default x86 IOAPIC physical MMIO base.
pub const DEFAULT_IOAPIC_PHYS: u64 = 0xFEC0_0000;

/// Source used to discover the SMP/APIC topology.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopologySource {
    AcpiMadt,
    IntelMpTable,
    SingleCpuFallback,
}

/// Discovered SMP CPU, Local APIC, and IOAPIC topology.
#[derive(Clone, Copy)]
pub struct SmpTopology {
    pub source: TopologySource,
    pub lapic_phys: u64,
    pub ioapic_phys: u64,
    pub ioapic_id: u8,
    pub ioapic_gsi_base: u32,
    pub bsp_apic_id: u32,
    pub cpu_count: usize,
    /// Dense logical `cpu_id` (`0..cpu_count`) -> hardware APIC ID (`apic_ids[0] == bsp_apic_id`).
    pub apic_ids: [u32; MAX_CPUS],
}

impl SmpTopology {
    const fn default_bsp() -> Self {
        Self {
            source: TopologySource::SingleCpuFallback,
            lapic_phys: DEFAULT_LAPIC_PHYS,
            ioapic_phys: DEFAULT_IOAPIC_PHYS,
            ioapic_id: 0,
            ioapic_gsi_base: 0,
            bsp_apic_id: 0,
            cpu_count: 1,
            apic_ids: [0; MAX_CPUS],
        }
    }

    /// Returns the slice of discovered hardware APIC IDs indexed by dense logical `cpu_id`.
    #[inline]
    pub fn apic_ids(&self) -> &[u32] {
        &self.apic_ids[..self.cpu_count]
    }

    /// Translates a dense logical `cpu_id` to its hardware APIC / x2APIC ID.
    #[inline]
    pub fn apic_id_for_cpu(&self, cpu_id: usize) -> Option<u32> {
        self.apic_ids().get(cpu_id).copied()
    }
}

static TOPOLOGY: SyncUnsafeCell<SmpTopology> = SyncUnsafeCell::new(SmpTopology::default_bsp());
static TOPOLOGY_READY: AtomicBool = AtomicBool::new(false);

/// Returns the discovered SMP topology (or a 1-CPU BSP default prior to early discovery).
#[inline]
pub fn topology() -> &'static SmpTopology {
    // SAFETY: `TOPOLOGY` is written once during single-core early boot before APs start.
    unsafe { &*TOPOLOGY.get() }
}

/// Returns the number of discovered online-capable CPUs (`>= 1`).
#[inline]
pub fn cpu_count() -> usize {
    if TOPOLOGY_READY.load(Ordering::Acquire) {
        topology().cpu_count
    } else {
        1
    }
}

#[inline]
fn range_in_early_identity(pa: usize, len: usize) -> bool {
    pa != 0
        && len > 0
        && pa
            .checked_add(len)
            .is_some_and(|end| end <= EARLY_IDENTITY_LIMIT)
}

/// Scoped capability token for volatile reads from the early bootstrap
/// identity-mapped physical window (`(0, EARLY_IDENTITY_LIMIT]`).
struct EarlyPhysMem;

impl EarlyPhysMem {
    /// Creates a token authorizing reads from early identity-mapped firmware memory.
    ///
    /// # Safety
    /// Must only be constructed during single-core BSP early boot while
    /// `[0, EARLY_IDENTITY_LIMIT)` is identity-mapped.
    unsafe fn early_identity() -> Self {
        Self
    }

    /// Copies `dst.len()` volatile bytes from physical address `pa` into `dst`.
    ///
    /// Returns `false` if `[pa, pa + dst.len())` falls outside `(0, EARLY_IDENTITY_LIMIT]`.
    fn read_phys_bytes(&self, pa: usize, dst: &mut [u8]) -> bool {
        if !range_in_early_identity(pa, dst.len()) {
            return false;
        }
        let src = ptr::with_exposed_provenance::<u8>(pa);
        for (i, slot) in dst.iter_mut().enumerate() {
            // SAFETY: `EarlyPhysMem` guarantees `[0, EARLY_IDENTITY_LIMIT)` is
            // identity-mapped during early boot, and `range_in_early_identity`
            // bounds `pa + i < EARLY_IDENTITY_LIMIT` without overflow.
            *slot = unsafe { src.add(i).read_volatile() };
        }
        true
    }

    fn matches_sig(&self, pa: usize, sig: &[u8]) -> bool {
        let mut buf = [0u8; 8];
        let Some(dst) = buf.get_mut(..sig.len()) else {
            return false;
        };
        self.read_phys_bytes(pa, dst) && dst == sig
    }

    fn checksum_ok(&self, pa: usize, len: usize) -> bool {
        if !range_in_early_identity(pa, len) {
            return false;
        }
        let mut acc = ChecksumAcc::new();
        let mut chunk = [0u8; 128];
        let mut off = 0usize;
        while off < len {
            let n = (len - off).min(chunk.len());
            if !self.read_phys_bytes(pa + off, &mut chunk[..n]) {
                return false;
            }
            acc.update(&chunk[..n]);
            off += n;
        }
        acc.is_valid()
    }

    fn read_u16_le(&self, pa: usize) -> Option<u16> {
        let mut buf = [0u8; 2];
        self.read_phys_bytes(pa, &mut buf).then_some(())?;
        TableCursor::new(&buf).read_u16_le().ok()
    }

    fn read_u32_le(&self, pa: usize) -> Option<u32> {
        let mut buf = [0u8; 4];
        self.read_phys_bytes(pa, &mut buf).then_some(())?;
        TableCursor::new(&buf).read_u32_le().ok()
    }

    fn read_u64_le(&self, pa: usize) -> Option<u64> {
        let mut buf = [0u8; 8];
        self.read_phys_bytes(pa, &mut buf).then_some(())?;
        TableCursor::new(&buf).read_u64_le().ok()
    }
}

fn ebda_base(mem: &EarlyPhysMem) -> Option<usize> {
    let seg = mem.read_u16_le(0x040E)? as usize;
    let pa = seg << 4;
    (0x0008_0000..0x000A_0000).contains(&pa).then_some(pa)
}

fn validate_rsdp(mem: &EarlyPhysMem, pa: usize) -> Option<Rsdp> {
    if !mem.matches_sig(pa, RSDP_SIGNATURE) {
        return None;
    }
    let mut v1_buf = [0u8; RSDP_V1_LEN];
    if !mem.read_phys_bytes(pa, &mut v1_buf) {
        return None;
    }
    let rsdp = parse_rsdp_v1(&v1_buf).ok()?;
    if rsdp.revision < 2 {
        return Some(rsdp);
    }
    let mut v2_buf = [0u8; RSDP_V2_MIN_LEN];
    if !mem.read_phys_bytes(pa, &mut v2_buf) {
        return None;
    }
    let declared_len = TableCursor::new(&v2_buf[RSDP_V1_LEN..])
        .read_u32_le()
        .ok()? as usize;
    if declared_len < RSDP_V2_MIN_LEN || !mem.checksum_ok(pa, declared_len) {
        return None;
    }
    parse_rsdp_v2_fields(&v2_buf, true).ok()
}

fn find_rsdp(mem: &EarlyPhysMem, rsdp_hint: usize) -> Option<Rsdp> {
    if rsdp_hint != 0
        && let Some(r) = validate_rsdp(mem, rsdp_hint)
    {
        return Some(r);
    }
    if let Some(ebda) = ebda_base(mem) {
        for off in (0..1024).step_by(16) {
            if let Some(r) = validate_rsdp(mem, ebda + off) {
                return Some(r);
            }
        }
    }
    for pa in (0x000E_0000..0x0010_0000).step_by(16) {
        if let Some(r) = validate_rsdp(mem, pa) {
            return Some(r);
        }
    }
    None
}

fn validate_acpi_table(
    mem: &EarlyPhysMem,
    pa: usize,
    expected_sig: &[u8; 4],
    min_len: usize,
) -> Option<usize> {
    let mut hdr_buf = [0u8; SDT_HEADER_LEN];
    if !mem.read_phys_bytes(pa, &mut hdr_buf) {
        return None;
    }
    let hdr = parse_sdt_header(&hdr_buf).ok()?;
    let len = hdr.length as usize;
    if &hdr.signature != expected_sig || len < min_len || !mem.checksum_ok(pa, len) {
        return None;
    }
    Some(len)
}

fn find_acpi_table(
    mem: &EarlyPhysMem,
    rsdp_hint: usize,
    sig: &[u8; 4],
    min_len: usize,
) -> Option<(usize, usize)> {
    let rsdp = find_rsdp(mem, rsdp_hint)?;

    // Prefer XSDT when ACPI 2.0+ provides a valid address within early identity memory.
    if rsdp.revision >= 2 && rsdp.xsdt_addr != 0 && rsdp.xsdt_addr < EARLY_IDENTITY_LIMIT as u64 {
        let xsdt = rsdp.xsdt_addr as usize;
        if let Some(len) = validate_acpi_table(mem, xsdt, b"XSDT", SDT_HEADER_LEN) {
            let entries = (len - SDT_HEADER_LEN) / 8;
            for i in 0..entries {
                if let Some(sdt_pa) = mem.read_u64_le(xsdt + SDT_HEADER_LEN + i * 8)
                    && let Ok(sdt_pa) = usize::try_from(sdt_pa)
                    && let Some(sdt_len) = validate_acpi_table(mem, sdt_pa, sig, min_len)
                {
                    return Some((sdt_pa, sdt_len));
                }
            }
        }
    }

    if rsdp.rsdt_addr != 0 && (rsdp.rsdt_addr as usize) < EARLY_IDENTITY_LIMIT {
        let rsdt = rsdp.rsdt_addr as usize;
        if let Some(len) = validate_acpi_table(mem, rsdt, b"RSDT", SDT_HEADER_LEN) {
            let entries = (len - SDT_HEADER_LEN) / 4;
            for i in 0..entries {
                if let Some(sdt_pa) = mem.read_u32_le(rsdt + SDT_HEADER_LEN + i * 4)
                    && let Some(sdt_len) = validate_acpi_table(mem, sdt_pa as usize, sig, min_len)
                {
                    return Some((sdt_pa as usize, sdt_len));
                }
            }
        }
    }

    None
}

fn discover_platform_tables(mem: &EarlyPhysMem, rsdp_hint: usize) -> (AcpiTables, usize) {
    let mut out = AcpiTables::empty();
    let mut ivrs_copied_len = 0usize;

    // Parse PCIe MCFG (36B ACPI header + 8B reserved + N * 16B allocation entries).
    if let Some((mcfg_pa, mcfg_len)) = find_acpi_table(mem, rsdp_hint, b"MCFG", MCFG_HEADER_LEN) {
        let mut off = MCFG_HEADER_LEN;
        let mut entry_buf = [0u8; MCFG_ENTRY_LEN];
        while off.saturating_add(MCFG_ENTRY_LEN) <= mcfg_len && out.ecam_count < MAX_ECAM_SEGMENTS {
            if !mem.read_phys_bytes(mcfg_pa + off, &mut entry_buf) {
                break;
            }
            if let Ok(entry) = parse_mcfg_entry(&entry_buf)
                && entry.base_phys != 0
                && entry.start_bus <= entry.end_bus
            {
                out.ecam_segments[out.ecam_count] = EcamSegment {
                    base_phys: entry.base_phys,
                    segment: entry.segment,
                    start_bus: entry.start_bus,
                    end_bus: entry.end_bus,
                };
                out.ecam_count += 1;
            }
            off += MCFG_ENTRY_LEN;
        }
    }

    // Parse FADT (`FACP`) for PM timer port, flags, and ACPI reset register.
    if let Some((fadt_pa, fadt_len)) = find_acpi_table(mem, rsdp_hint, b"FACP", 116) {
        let read_len = fadt_len.min(FADT_RESET_MIN_LEN);
        let mut fadt_buf = [0u8; FADT_RESET_MIN_LEN];
        if mem.read_phys_bytes(fadt_pa, &mut fadt_buf[..read_len])
            && let Ok(fadt) = parse_fadt_fields(&fadt_buf[..read_len])
        {
            out.fadt.present = true;
            out.fadt.pm_timer_blk = fadt.pm_timer_blk;
            out.fadt.flags = fadt.flags;
            if fadt.has_reset_reg {
                out.fadt.reset_reg_space = fadt.reset_reg_space;
                out.fadt.reset_reg_addr = fadt.reset_reg_addr;
                out.fadt.reset_value = fadt.reset_value;
            }
        }
    }

    // Record AMD-Vi `IVRS` and Intel VT-d `DMAR` table locations for IOMMU bringup,
    // and snapshot raw `IVRS` bytes while the early identity map is still active.
    if let Some((ivrs_pa, ivrs_len)) = find_acpi_table(mem, rsdp_hint, b"IVRS", 48) {
        out.ivrs = Some(AcpiTableSpan {
            phys_addr: ivrs_pa as u64,
            length: ivrs_len as u32,
        });
        if ivrs_len <= MAX_IVRS_BYTES {
            // SAFETY: Single-core BSP early boot before `TOPOLOGY_READY` is published.
            let dst = unsafe { &mut *IVRS_DATA.get() };
            if mem.read_phys_bytes(ivrs_pa, &mut dst[..ivrs_len]) {
                ivrs_copied_len = ivrs_len;
            }
        }
    }
    if let Some((dmar_pa, dmar_len)) = find_acpi_table(mem, rsdp_hint, b"DMAR", 48) {
        out.dmar = Some(AcpiTableSpan {
            phys_addr: dmar_pa as u64,
            length: dmar_len as u32,
        });
    }
    if let Some((tpm2_pa, tpm2_len)) = find_acpi_table(mem, rsdp_hint, b"TPM2", TPM2_MIN_LEN) {
        let read_len = tpm2_len.min(TPM2_LOG_MIN_LEN);
        let mut tpm2_buf = [0u8; TPM2_LOG_MIN_LEN];
        if mem.read_phys_bytes(tpm2_pa, &mut tpm2_buf[..read_len])
            && let Ok(parsed) = parse_tpm2(&tpm2_buf[..read_len])
        {
            out.tpm2 = Tpm2Info {
                present: true,
                platform_class: parsed.platform_class,
                control_area_addr: parsed.control_area_addr,
                start_method: parsed.start_method,
                log_area_min_length: parsed.log_area_min_length,
                log_area_start_addr: parsed.log_area_start_addr,
                table_span: AcpiTableSpan {
                    phys_addr: tpm2_pa as u64,
                    length: tpm2_len as u32,
                },
            };
        }
    }

    (out, ivrs_copied_len)
}

fn parse_acpi_madt(mem: &EarlyPhysMem, rsdp_hint: usize, bsp_apic_id: u32) -> Option<SmpTopology> {
    let (madt_pa, total_len) = find_acpi_table(mem, rsdp_hint, b"APIC", MADT_HEADER_LEN)?;
    let mut hdr_buf = [0u8; MADT_HEADER_LEN];
    if !mem.read_phys_bytes(madt_pa, &mut hdr_buf) {
        return None;
    }
    let (_hdr, lapic32, _flags) = parse_madt_header_fields(&hdr_buf).ok()?;
    let mut lapic_phys = lapic32 as u64;
    let mut ioapic_phys = DEFAULT_IOAPIC_PHYS;
    let mut ioapic_id = 0u8;
    let mut ioapic_gsi_base = 0u32;
    let mut raw_apics = [0u32; MAX_CPUS];
    let mut raw_count = 0usize;

    let mut offset = MADT_HEADER_LEN;
    let mut rec_buf = [0u8; 256];
    while offset.saturating_add(2) <= total_len {
        let mut rec_hdr = [0u8; 2];
        if !mem.read_phys_bytes(madt_pa + offset, &mut rec_hdr) {
            break;
        }
        let rec_len = rec_hdr[1] as usize;
        if rec_len < 2 || offset.saturating_add(rec_len) > total_len {
            break;
        }
        if !mem.read_phys_bytes(madt_pa + offset, &mut rec_buf[..rec_len]) {
            break;
        }
        let Ok((entry, consumed)) = parse_madt_record(&rec_buf[..rec_len]) else {
            break;
        };
        match entry {
            moss_fw_tables::acpi::MadtEntry::LocalApic { apic_id, flags, .. }
                if (flags & 0x3) != 0 && raw_count < MAX_CPUS =>
            {
                raw_apics[raw_count] = apic_id as u32;
                raw_count += 1;
            }
            moss_fw_tables::acpi::MadtEntry::IoApic {
                ioapic_id: id,
                ioapic_addr,
                gsi_base,
            } => {
                ioapic_id = id;
                ioapic_phys = ioapic_addr as u64;
                ioapic_gsi_base = gsi_base;
            }
            moss_fw_tables::acpi::MadtEntry::LocalApicAddressOverride { lapic_addr } => {
                lapic_phys = lapic_addr;
            }
            moss_fw_tables::acpi::MadtEntry::LocalX2Apic {
                x2apic_id, flags, ..
            } if (flags & 0x3) != 0 && raw_count < MAX_CPUS => {
                raw_apics[raw_count] = x2apic_id;
                raw_count += 1;
            }
            _ => {}
        }
        offset += consumed;
    }

    if raw_count == 0 {
        return None;
    }

    Some(finalize_topology(
        TopologySource::AcpiMadt,
        lapic_phys,
        ioapic_phys,
        ioapic_id,
        ioapic_gsi_base,
        bsp_apic_id,
        &raw_apics[..raw_count],
    ))
}

fn find_mp_floating_ptr(mem: &EarlyPhysMem) -> Option<u32> {
    let scan = |start: usize, end: usize| -> Option<u32> {
        let mut buf = [0u8; 256];
        for pa in (start..end).step_by(16) {
            if !mem.matches_sig(pa, MP_FP_SIGNATURE) {
                continue;
            }
            let mut hdr = [0u8; 16];
            if !mem.read_phys_bytes(pa, &mut hdr) {
                continue;
            }
            let len_bytes = (hdr[8] as usize).saturating_mul(16);
            if len_bytes < 16 || len_bytes > buf.len() {
                continue;
            }
            if !mem.read_phys_bytes(pa, &mut buf[..len_bytes]) {
                continue;
            }
            if let Ok(fp) = parse_mp_floating_ptr(&buf[..len_bytes]) {
                return Some(fp.config_table_addr);
            }
        }
        None
    };

    // Firecracker places the MP floating pointer table at 0x9FC00 (top 1 KiB of 640 KiB RAM).
    if let Some(cfg_pa) = scan(0x0009_FC00, 0x000A_0000) {
        return Some(cfg_pa);
    }
    if let Some(ebda) = ebda_base(mem)
        && let Some(cfg_pa) = scan(ebda, ebda + 1024)
    {
        return Some(cfg_pa);
    }
    scan(0x000F_0000, 0x0010_0000)
}

fn parse_mp_table(mem: &EarlyPhysMem, bsp_apic_id: u32) -> Option<SmpTopology> {
    let cfg_pa = find_mp_floating_ptr(mem)? as usize;
    if cfg_pa == 0 || !mem.matches_sig(cfg_pa, PCMP_SIGNATURE) {
        return None;
    }
    let mut hdr_buf = [0u8; PCMP_HEADER_LEN];
    if !mem.read_phys_bytes(cfg_pa, &mut hdr_buf) {
        return None;
    }
    let hdr = parse_mp_config_header(&hdr_buf).ok()?;
    let base_len = hdr.base_length as usize;
    if !mem.checksum_ok(cfg_pa, base_len) {
        return None;
    }

    let mut ioapic_phys = DEFAULT_IOAPIC_PHYS;
    let mut ioapic_id = 0u8;
    let mut raw_apics = [0u32; MAX_CPUS];
    let mut raw_count = 0usize;

    let mut offset = PCMP_HEADER_LEN;
    let mut entry_buf = [0u8; 20];
    for _ in 0..hdr.entry_count {
        if offset >= base_len {
            break;
        }
        let avail = (base_len - offset).min(entry_buf.len());
        if !mem.read_phys_bytes(cfg_pa + offset, &mut entry_buf[..avail]) {
            break;
        }
        let Ok((entry, consumed)) = parse_mp_entry(&entry_buf[..avail]) else {
            break;
        };
        match entry {
            MpEntry::Processor { apic_id, flags, .. }
                if (flags & 0x1) != 0 && raw_count < MAX_CPUS =>
            {
                raw_apics[raw_count] = apic_id as u32;
                raw_count += 1;
            }
            MpEntry::IoApic {
                ioapic_id: id,
                flags,
                ioapic_addr,
                ..
            } if (flags & 0x1) != 0 => {
                ioapic_id = id;
                ioapic_phys = ioapic_addr as u64;
            }
            _ => {}
        }
        offset += consumed;
    }

    if raw_count == 0 {
        return None;
    }

    Some(finalize_topology(
        TopologySource::IntelMpTable,
        if hdr.lapic_addr != 0 {
            hdr.lapic_addr as u64
        } else {
            DEFAULT_LAPIC_PHYS
        },
        if ioapic_phys != 0 {
            ioapic_phys
        } else {
            DEFAULT_IOAPIC_PHYS
        },
        ioapic_id,
        0,
        bsp_apic_id,
        &raw_apics[..raw_count],
    ))
}

/// Assigns `bsp_apic_id` to logical CPU 0 and all remaining unique APIC IDs
/// sorted ascending into `1..cpu_count`.
fn finalize_topology(
    source: TopologySource,
    lapic_phys: u64,
    ioapic_phys: u64,
    ioapic_id: u8,
    ioapic_gsi_base: u32,
    bsp_apic_id: u32,
    raw_apics: &[u32],
) -> SmpTopology {
    let mut apic_ids = [0u32; MAX_CPUS];
    apic_ids[0] = bsp_apic_id;
    let mut count = 1usize;

    for &id in raw_apics {
        if id == bsp_apic_id || count >= MAX_CPUS {
            continue;
        }
        if !apic_ids[..count].contains(&id) {
            apic_ids[count] = id;
            count += 1;
        }
    }

    // Insertion-sort secondary APIC IDs (indices 1..count) for deterministic logical ordering.
    for i in 2..count {
        let key = apic_ids[i];
        let mut j = i;
        while j > 1 && apic_ids[j - 1] > key {
            apic_ids[j] = apic_ids[j - 1];
            j -= 1;
        }
        apic_ids[j] = key;
    }

    SmpTopology {
        source,
        lapic_phys,
        ioapic_phys,
        ioapic_id,
        ioapic_gsi_base,
        bsp_apic_id,
        cpu_count: count,
        apic_ids,
    }
}

/// Discovers SMP topology via ACPI MADT or Intel MP tables while the early
/// 1 GiB identity mapping is still active, storing the result in `TOPOLOGY`.
///
/// # Safety
/// Must be called once on the BSP during early boot before unmapping `PML4[0]`.
pub unsafe fn discover_early(rsdp_hint: usize) -> &'static SmpTopology {
    let bsp_apic_id = cpu_ops::initial_apic_id();
    // SAFETY: Caller guarantees single-core BSP early boot with `[0, EARLY_IDENTITY_LIMIT)` mapped.
    let mem = unsafe { EarlyPhysMem::early_identity() };

    let discovered = parse_acpi_madt(&mem, rsdp_hint, bsp_apic_id)
        .or_else(|| parse_mp_table(&mem, bsp_apic_id))
        .unwrap_or_else(|| {
            let mut fallback = SmpTopology::default_bsp();
            fallback.bsp_apic_id = bsp_apic_id;
            fallback.apic_ids[0] = bsp_apic_id;
            fallback
        });

    let (platform, ivrs_len) = discover_platform_tables(&mem, rsdp_hint);

    // SAFETY: Single-core BSP early boot before APs are started or `TOPOLOGY_READY` is set.
    unsafe {
        *IVRS_LEN.get() = ivrs_len;
        *TOPOLOGY.get() = discovered;
        *ACPI_TABLES.get() = platform;
    }
    TOPOLOGY_READY.store(true, Ordering::Release);
    topology()
}
