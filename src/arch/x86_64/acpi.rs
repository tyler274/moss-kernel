//! x86_64 SMP topology discovery via ACPI MADT (`APIC`) with Intel MP
//! Specification (`_MP_` / `PCMP`) fallback for Firecracker microVMs.

use core::{
    cell::SyncUnsafeCell,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

use super::{cpu_ops, percpu::MAX_CPUS};
use libkernel::pci::EcamSegment;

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
#[derive(Clone, Copy, Debug, Default)]
pub struct AcpiTableSpan {
    pub phys_addr: u64,
    pub length: u32,
}

/// Discovered ACPI platform tables (`MCFG`, `FADT`, `IVRS`, `DMAR`).
#[derive(Clone, Copy, Debug)]
pub struct AcpiTables {
    pub ecam_count: usize,
    pub ecam_segments: [EcamSegment; MAX_ECAM_SEGMENTS],
    pub fadt: FadtInfo,
    pub ivrs: Option<AcpiTableSpan>,
    pub dmar: Option<AcpiTableSpan>,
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

#[inline]
unsafe fn read_u8(pa: usize) -> u8 {
    unsafe { ptr::with_exposed_provenance::<u8>(pa).read_volatile() }
}

#[inline]
unsafe fn read_u16_le(pa: usize) -> u16 {
    let mut buf = [0u8; 2];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = unsafe { read_u8(pa + i) };
    }
    u16::from_le_bytes(buf)
}

#[inline]
unsafe fn read_u32_le(pa: usize) -> u32 {
    let mut buf = [0u8; 4];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = unsafe { read_u8(pa + i) };
    }
    u32::from_le_bytes(buf)
}

#[inline]
unsafe fn read_u64_le(pa: usize) -> u64 {
    let mut buf = [0u8; 8];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = unsafe { read_u8(pa + i) };
    }
    u64::from_le_bytes(buf)
}

unsafe fn matches_sig(pa: usize, sig: &[u8]) -> bool {
    if !range_in_early_identity(pa, sig.len()) {
        return false;
    }
    for (i, &expected) in sig.iter().enumerate() {
        if unsafe { read_u8(pa + i) } != expected {
            return false;
        }
    }
    true
}

unsafe fn checksum_ok(pa: usize, len: usize) -> bool {
    if !range_in_early_identity(pa, len) {
        return false;
    }
    let mut sum = 0u8;
    for i in 0..len {
        sum = sum.wrapping_add(unsafe { read_u8(pa + i) });
    }
    sum == 0
}

unsafe fn ebda_base() -> Option<usize> {
    let seg = unsafe { read_u16_le(0x040E) } as usize;
    let pa = seg << 4;
    if (0x0008_0000..0x000A_0000).contains(&pa) {
        Some(pa)
    } else {
        None
    }
}

/// Validates an ACPI RSDP at `pa` and returns `(revision, rsdt_pa, xsdt_pa)`.
unsafe fn validate_rsdp(pa: usize) -> Option<(u8, u32, u64)> {
    if !unsafe { matches_sig(pa, b"RSD PTR ") } {
        return None;
    }
    if !unsafe { checksum_ok(pa, 20) } {
        return None;
    }
    let revision = unsafe { read_u8(pa + 15) };
    let rsdt_pa = unsafe { read_u32_le(pa + 16) };
    if revision >= 2 {
        let len = unsafe { read_u32_le(pa + 20) } as usize;
        if len < 36 || !unsafe { checksum_ok(pa, len) } {
            return None;
        }
        let xsdt_pa = unsafe { read_u64_le(pa + 24) };
        Some((revision, rsdt_pa, xsdt_pa))
    } else {
        Some((revision, rsdt_pa, 0))
    }
}

unsafe fn find_rsdp(rsdp_hint: usize) -> Option<(u8, u32, u64)> {
    if rsdp_hint != 0
        && let Some(r) = unsafe { validate_rsdp(rsdp_hint) }
    {
        return Some(r);
    }

    if let Some(ebda) = unsafe { ebda_base() } {
        for off in (0..1024).step_by(16) {
            if let Some(r) = unsafe { validate_rsdp(ebda + off) } {
                return Some(r);
            }
        }
    }

    for pa in (0x000E_0000..0x0010_0000).step_by(16) {
        if let Some(r) = unsafe { validate_rsdp(pa) } {
            return Some(r);
        }
    }

    None
}

unsafe fn find_acpi_table(
    rsdp_hint: usize,
    sig: &[u8; 4],
    min_len: usize,
) -> Option<(usize, usize)> {
    let (revision, rsdt_pa, xsdt_pa) = unsafe { find_rsdp(rsdp_hint)? };

    // Prefer XSDT when ACPI 2.0+ provides a valid address within early identity memory.
    if revision >= 2 && xsdt_pa != 0 && xsdt_pa < EARLY_IDENTITY_LIMIT as u64 {
        let xsdt = xsdt_pa as usize;
        if unsafe { matches_sig(xsdt, b"XSDT") } {
            let len = unsafe { read_u32_le(xsdt + 4) } as usize;
            if len >= 36 && unsafe { checksum_ok(xsdt, len) } {
                let entries = (len - 36) / 8;
                for i in 0..entries {
                    let sdt_pa = unsafe { read_u64_le(xsdt + 36 + i * 8) } as usize;
                    if unsafe { matches_sig(sdt_pa, sig) } {
                        let sdt_len = unsafe { read_u32_le(sdt_pa + 4) } as usize;
                        if sdt_len >= min_len && unsafe { checksum_ok(sdt_pa, sdt_len) } {
                            return Some((sdt_pa, sdt_len));
                        }
                    }
                }
            }
        }
    }

    if rsdt_pa != 0 && (rsdt_pa as usize) < EARLY_IDENTITY_LIMIT {
        let rsdt = rsdt_pa as usize;
        if unsafe { matches_sig(rsdt, b"RSDT") } {
            let len = unsafe { read_u32_le(rsdt + 4) } as usize;
            if len >= 36 && unsafe { checksum_ok(rsdt, len) } {
                let entries = (len - 36) / 4;
                for i in 0..entries {
                    let sdt_pa = unsafe { read_u32_le(rsdt + 36 + i * 4) } as usize;
                    if unsafe { matches_sig(sdt_pa, sig) } {
                        let sdt_len = unsafe { read_u32_le(sdt_pa + 4) } as usize;
                        if sdt_len >= min_len && unsafe { checksum_ok(sdt_pa, sdt_len) } {
                            return Some((sdt_pa, sdt_len));
                        }
                    }
                }
            }
        }
    }

    None
}

unsafe fn find_madt(rsdp_hint: usize) -> Option<usize> {
    unsafe { find_acpi_table(rsdp_hint, b"APIC", 44).map(|(pa, _)| pa) }
}

unsafe fn discover_platform_tables(rsdp_hint: usize) -> AcpiTables {
    let mut out = AcpiTables::empty();

    // Parse PCIe MCFG (36B ACPI header + 8B reserved + N * 16B allocation entries).
    if let Some((mcfg_pa, mcfg_len)) = unsafe { find_acpi_table(rsdp_hint, b"MCFG", 44) } {
        let mut off = 44usize;
        while off + 16 <= mcfg_len && out.ecam_count < MAX_ECAM_SEGMENTS {
            let base_phys = unsafe { read_u64_le(mcfg_pa + off) };
            let segment = unsafe { read_u16_le(mcfg_pa + off + 8) };
            let start_bus = unsafe { read_u8(mcfg_pa + off + 10) };
            let end_bus = unsafe { read_u8(mcfg_pa + off + 11) };
            if base_phys != 0 && start_bus <= end_bus {
                out.ecam_segments[out.ecam_count] = EcamSegment {
                    base_phys,
                    segment,
                    start_bus,
                    end_bus,
                };
                out.ecam_count += 1;
            }
            off += 16;
        }
    }

    // Parse FADT (`FACP`) for PM timer port, flags, and ACPI reset register.
    if let Some((fadt_pa, fadt_len)) = unsafe { find_acpi_table(rsdp_hint, b"FACP", 116) } {
        out.fadt.present = true;
        out.fadt.pm_timer_blk = unsafe { read_u32_le(fadt_pa + 76) };
        out.fadt.flags = unsafe { read_u32_le(fadt_pa + 112) };
        if fadt_len >= 129 {
            out.fadt.reset_reg_space = unsafe { read_u8(fadt_pa + 116) };
            out.fadt.reset_reg_addr = unsafe { read_u64_le(fadt_pa + 120) };
            out.fadt.reset_value = unsafe { read_u8(fadt_pa + 128) };
        }
    }

    // Record AMD-Vi `IVRS` and Intel VT-d `DMAR` table locations for IOMMU bringup,
    // and snapshot raw `IVRS` bytes while the early identity map is still active.
    if let Some((ivrs_pa, ivrs_len)) = unsafe { find_acpi_table(rsdp_hint, b"IVRS", 48) } {
        out.ivrs = Some(AcpiTableSpan {
            phys_addr: ivrs_pa as u64,
            length: ivrs_len as u32,
        });
        if ivrs_len <= MAX_IVRS_BYTES && range_in_early_identity(ivrs_pa, ivrs_len) {
            // SAFETY: Single-core BSP early boot before `TOPOLOGY_READY` is published.
            let buf = unsafe { &mut *IVRS_DATA.get() };
            for (i, dst) in buf[..ivrs_len].iter_mut().enumerate() {
                *dst = unsafe { read_u8(ivrs_pa + i) };
            }
            unsafe { *IVRS_LEN.get() = ivrs_len };
        }
    }
    if let Some((dmar_pa, dmar_len)) = unsafe { find_acpi_table(rsdp_hint, b"DMAR", 48) } {
        out.dmar = Some(AcpiTableSpan {
            phys_addr: dmar_pa as u64,
            length: dmar_len as u32,
        });
    }

    out
}

unsafe fn parse_acpi_madt(rsdp_hint: usize, bsp_apic_id: u32) -> Option<SmpTopology> {
    let madt_pa = unsafe { find_madt(rsdp_hint)? };
    let total_len = unsafe { read_u32_le(madt_pa + 4) } as usize;
    if total_len < 44 || !range_in_early_identity(madt_pa, total_len) {
        return None;
    }

    let mut lapic_phys = unsafe { read_u32_le(madt_pa + 36) } as u64;
    let mut ioapic_phys = DEFAULT_IOAPIC_PHYS;
    let mut ioapic_id = 0u8;
    let mut ioapic_gsi_base = 0u32;
    let mut raw_apics = [0u32; MAX_CPUS];
    let mut raw_count = 0usize;

    let mut offset = 44usize;
    while offset + 2 <= total_len {
        let entry_type = unsafe { read_u8(madt_pa + offset) };
        let entry_len = unsafe { read_u8(madt_pa + offset + 1) } as usize;
        if entry_len < 2 || offset + entry_len > total_len {
            break;
        }
        match entry_type {
            // Processor Local APIC
            0 if entry_len >= 8 => {
                let apic_id = unsafe { read_u8(madt_pa + offset + 3) } as u32;
                let flags = unsafe { read_u32_le(madt_pa + offset + 4) };
                if (flags & 0x3) != 0 && raw_count < MAX_CPUS {
                    raw_apics[raw_count] = apic_id;
                    raw_count += 1;
                }
            }
            // I/O APIC
            1 if entry_len >= 12 => {
                ioapic_id = unsafe { read_u8(madt_pa + offset + 2) };
                ioapic_phys = unsafe { read_u32_le(madt_pa + offset + 4) } as u64;
                ioapic_gsi_base = unsafe { read_u32_le(madt_pa + offset + 8) };
            }
            // Local APIC Address Override
            5 if entry_len >= 12 => {
                lapic_phys = unsafe { read_u64_le(madt_pa + offset + 4) };
            }
            // Processor Local x2APIC
            9 if entry_len >= 16 => {
                let x2apic_id = unsafe { read_u32_le(madt_pa + offset + 4) };
                let flags = unsafe { read_u32_le(madt_pa + offset + 8) };
                if (flags & 0x3) != 0 && raw_count < MAX_CPUS {
                    raw_apics[raw_count] = x2apic_id;
                    raw_count += 1;
                }
            }
            _ => {}
        }
        offset += entry_len;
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

unsafe fn find_mp_floating_ptr() -> Option<usize> {
    let scan = |start: usize, end: usize| -> Option<usize> {
        for pa in (start..end).step_by(16) {
            if unsafe { matches_sig(pa, b"_MP_") } {
                let len_paras = unsafe { read_u8(pa + 8) } as usize;
                if len_paras >= 1 && unsafe { checksum_ok(pa, len_paras * 16) } {
                    return Some(pa);
                }
            }
        }
        None
    };

    // Firecracker places the MP floating pointer table at 0x9FC00 (top 1 KiB of 640 KiB RAM).
    if let Some(pa) = scan(0x0009_FC00, 0x000A_0000) {
        return Some(pa);
    }
    if let Some(ebda) = unsafe { ebda_base() }
        && let Some(pa) = scan(ebda, ebda + 1024)
    {
        return Some(pa);
    }
    scan(0x000F_0000, 0x0010_0000)
}

unsafe fn parse_mp_table(bsp_apic_id: u32) -> Option<SmpTopology> {
    let mp_fp = unsafe { find_mp_floating_ptr()? };
    let cfg_pa = unsafe { read_u32_le(mp_fp + 4) } as usize;
    if cfg_pa == 0 || !unsafe { matches_sig(cfg_pa, b"PCMP") } {
        return None;
    }
    let base_len = unsafe { read_u16_le(cfg_pa + 4) } as usize;
    if base_len < 44 || !unsafe { checksum_ok(cfg_pa, base_len) } {
        return None;
    }

    let entry_count = unsafe { read_u16_le(cfg_pa + 34) } as usize;
    let lapic_phys = unsafe { read_u32_le(cfg_pa + 36) } as u64;
    let mut ioapic_phys = DEFAULT_IOAPIC_PHYS;
    let mut ioapic_id = 0u8;
    let mut raw_apics = [0u32; MAX_CPUS];
    let mut raw_count = 0usize;

    let mut offset = 44usize;
    for _ in 0..entry_count {
        if offset >= base_len {
            break;
        }
        let entry_type = unsafe { read_u8(cfg_pa + offset) };
        match entry_type {
            // Processor entry (20 bytes)
            0 => {
                if offset + 20 > base_len {
                    break;
                }
                let apic_id = unsafe { read_u8(cfg_pa + offset + 1) } as u32;
                let flags = unsafe { read_u8(cfg_pa + offset + 3) };
                if (flags & 0x1) != 0 && raw_count < MAX_CPUS {
                    raw_apics[raw_count] = apic_id;
                    raw_count += 1;
                }
                offset += 20;
            }
            // Bus entry (8 bytes)
            1 => offset += 8,
            // I/O APIC entry (8 bytes)
            2 => {
                if offset + 8 > base_len {
                    break;
                }
                let flags = unsafe { read_u8(cfg_pa + offset + 3) };
                if (flags & 0x1) != 0 {
                    ioapic_id = unsafe { read_u8(cfg_pa + offset + 1) };
                    ioapic_phys = unsafe { read_u32_le(cfg_pa + offset + 4) } as u64;
                }
                offset += 8;
            }
            // I/O Interrupt Assignment or Local Interrupt Assignment (8 bytes)
            3 | 4 => offset += 8,
            _ => break,
        }
    }

    if raw_count == 0 {
        return None;
    }

    Some(finalize_topology(
        TopologySource::IntelMpTable,
        if lapic_phys != 0 {
            lapic_phys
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

    let discovered = unsafe { parse_acpi_madt(rsdp_hint, bsp_apic_id) }
        .or_else(|| unsafe { parse_mp_table(bsp_apic_id) })
        .unwrap_or_else(|| {
            let mut fallback = SmpTopology::default_bsp();
            fallback.bsp_apic_id = bsp_apic_id;
            fallback.apic_ids[0] = bsp_apic_id;
            fallback
        });

    let platform = unsafe { discover_platform_tables(rsdp_hint) };

    // SAFETY: Single-core BSP early boot before APs are started.
    unsafe {
        *TOPOLOGY.get() = discovered;
        *ACPI_TABLES.get() = platform;
    }
    TOPOLOGY_READY.store(true, Ordering::Release);
    topology()
}
