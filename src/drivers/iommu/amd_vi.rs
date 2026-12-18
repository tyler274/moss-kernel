//! AMD-Vi (AMD I/O Virtualization Technology) IOMMU driver.
//!
//! Initializes IOMMU units described by ACPI `IVRS` (`IVHD` `0x10`/`0x11`/`0x40`)
//! with a 64 Ki-entry Device Table defaulting all BDFs to passthrough domain
//! `1` so early boot devices (NVMe, VirtIO, xHCI) keep functioning with active
//! IOMMU enforcement, plus 4-level I/O page table domains and command-ring
//! invalidation/completion synchronization.
//!
//! Isolated domains own their domain ID through a [`DomainRegistry`]: a device
//! is bound to at most one domain, and dropping a domain points its devices at
//! a blocked DTE and flushes the IOTLB before the ID and the I/O page tables
//! are released.

use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering, fence};

use libkernel::{
    error::{KernelError, Result},
    memory::{PAGE_SIZE, address::PA},
    pci::{
        PciBdf,
        amd_vi::{
            AmdViCommand, AmdViEvent, CTRL_CMD_BUF_EN, CTRL_COHERENT, CTRL_EVT_LOG_EN,
            CTRL_HT_TUN_EN, CTRL_IOMMU_EN, CTRL_ISOC, CTRL_PASS_PW, CTRL_RES_PASS_PW,
            DEV_TABLE_MAX_ENTRIES, DTE_SIZE, Dte, EFR_IA_SUP, IOVA_LIMIT_4LEVEL,
            IVHD_FLAG_HT_TUN_EN, IVHD_FLAG_ISOC, IVHD_FLAG_PASS_PW, IVHD_FLAG_RES_PASS_PW,
            IvhdUnit, IvrsBlock, MMIO_CMD_BUF_BASE, MMIO_CMD_HEAD, MMIO_CMD_TAIL, MMIO_CONTROL,
            MMIO_DEV_TABLE_BASE, MMIO_EVT_HEAD, MMIO_EVT_LOG_BASE, MMIO_EVT_TAIL, MMIO_EXCL_BASE,
            MMIO_EXCL_LIMIT, MMIO_EXT_FEATURES, MMIO_REGION_LEN, MMIO_STATUS, PHYS_PAGE_MASK,
            RING_ENTRY_SIZE, STATUS_CMD_BUF_RUN, STATUS_EVT_LOG_INT, STATUS_EVT_LOG_RUN,
            STATUS_EVT_OVERFLOW, bdf_to_devid, decode_event, devid_to_bdf, encode_dev_table_base,
            encode_ring_base, io_pde, io_pt_index, io_pte_4k, io_pte_decode, ivhd_supersedes,
            ivrs_blocks, parse_ivrs_header, ring_advance, ring_bytes, ring_free_entries, ring_ptr,
        },
        amd_vi_domain::{DomainError, DomainRegistry},
    },
};
use log::{debug, info, warn};

use crate::{
    arch::x86_64::acpi,
    drivers::{
        dma::DmaBuffer,
        mmio::{MmioRegion, map_mmio_region},
        pci,
    },
    sync::SpinLock,
};

/// Domain ID assigned to passthrough/identity DTE entries on boot.
pub const PASSTHROUGH_DOMAIN_ID: u16 = 1;

const CMD_LOG2: u8 = 8; // 256 * 16 B = 4 KiB
const EVT_LOG2: u8 = 8; // 256 * 16 B = 4 KiB
const FALLBACK_DEV_TABLE_ENTRIES: usize = 4096; // covers buses 0x00..=0x0F (128 KiB)
const POLL_SPIN_LIMIT: usize = 2_000_000;

/// Diagnostic snapshot of initialized AMD-Vi units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdViSummary {
    pub unit_count: usize,
    pub dev_table_entries: usize,
    pub cmd_completions: u64,
    pub total_events: usize,
    pub config_errors: usize,
}

/// An isolated 4-level AMD-Vi I/O page table domain (`Mode = 4`, 48-bit IOVA).
pub struct AmdViDomain {
    domain_id: u16,
    tables: Vec<DmaBuffer>,
    pa_to_idx: BTreeMap<u64, usize>,
}

impl AmdViDomain {
    /// Allocates a fresh 4-level I/O page-table domain with its own domain ID.
    pub fn new() -> Result<Self> {
        let root = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
        let domain_id = DOMAINS
            .lock_save_irq()
            .alloc()
            .map_err(domain_err_to_kernel)?;
        let root_pa = root.phys_addr();
        let tables = vec![root];
        let mut pa_to_idx = BTreeMap::new();
        pa_to_idx.insert(root_pa, 0);
        Ok(Self {
            domain_id,
            tables,
            pa_to_idx,
        })
    }

    #[inline]
    pub fn domain_id(&self) -> u16 {
        self.domain_id
    }

    #[inline]
    pub fn root_pa(&self) -> u64 {
        self.tables[0].phys_addr()
    }

    /// Builds a translated [`Dte`] pointing to this domain's 4-level root page table.
    #[inline]
    pub fn dte(&self, read: bool, write: bool) -> Result<Dte> {
        Dte::translated(self.domain_id, self.root_pa(), 4, read, write)
            .ok_or(KernelError::InvalidValue)
    }

    #[inline]
    fn read_entry(&self, table_idx: usize, slot: usize) -> u64 {
        let raw: u64 = self.tables[table_idx]
            .read_volatile(slot * size_of::<u64>())
            .expect("I/O page-table slot is within its 4 KiB table");
        u64::from_le(raw)
    }

    #[inline]
    fn write_entry(&mut self, table_idx: usize, slot: usize, val: u64) {
        self.tables[table_idx]
            .write_volatile(slot * size_of::<u64>(), val.to_le())
            .expect("I/O page-table slot is within its 4 KiB table");
    }

    /// Maps one 4 KiB page `iova -> pa` in this domain's I/O page table.
    pub fn map_4k(&mut self, iova: u64, pa: u64, read: bool, write: bool) -> Result<()> {
        if iova >= IOVA_LIMIT_4LEVEL || (iova & 0xFFF) != 0 || (pa & !PHYS_PAGE_MASK) != 0 {
            return Err(KernelError::InvalidValue);
        }
        let leaf_pte = io_pte_4k(pa, read, write).ok_or(KernelError::InvalidValue)?;

        let mut table_idx = 0usize;
        for level in [4u8, 3, 2] {
            let slot = io_pt_index(iova, level).ok_or(KernelError::InvalidValue)?;
            let raw = self.read_entry(table_idx, slot);
            let decoded = io_pte_decode(raw);
            if decoded.present {
                table_idx = *self
                    .pa_to_idx
                    .get(&decoded.addr)
                    .ok_or(KernelError::InvalidValue)?;
            } else {
                let child = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
                let child_pa = child.phys_addr();
                let child_idx = self.tables.len();
                self.tables.push(child);
                self.pa_to_idx.insert(child_pa, child_idx);
                let pde = io_pde(child_pa, level - 1).ok_or(KernelError::InvalidValue)?;
                fence(Ordering::SeqCst);
                self.write_entry(table_idx, slot, pde);
                table_idx = child_idx;
            }
        }

        let leaf_slot = io_pt_index(iova, 1).ok_or(KernelError::InvalidValue)?;
        fence(Ordering::SeqCst);
        self.write_entry(table_idx, leaf_slot, leaf_pte);
        fence(Ordering::SeqCst);
        Ok(())
    }

    /// Unmaps a 4 KiB page at `iova`, returning `true` if a leaf entry was present.
    pub fn unmap_4k(&mut self, iova: u64) -> Result<bool> {
        if iova >= IOVA_LIMIT_4LEVEL || (iova & 0xFFF) != 0 {
            return Err(KernelError::InvalidValue);
        }

        let mut table_idx = 0usize;
        for level in [4u8, 3, 2] {
            let slot = io_pt_index(iova, level).ok_or(KernelError::InvalidValue)?;
            let decoded = io_pte_decode(self.read_entry(table_idx, slot));
            if !decoded.present {
                return Ok(false);
            }
            table_idx = *self
                .pa_to_idx
                .get(&decoded.addr)
                .ok_or(KernelError::InvalidValue)?;
        }

        let leaf_slot = io_pt_index(iova, 1).ok_or(KernelError::InvalidValue)?;
        let decoded = io_pte_decode(self.read_entry(table_idx, leaf_slot));
        if !decoded.present {
            return Ok(false);
        }
        self.write_entry(table_idx, leaf_slot, 0);
        fence(Ordering::SeqCst);
        Ok(true)
    }
}

impl AmdViDomain {
    /// Revokes device access to this domain: every bound device is pointed at
    /// a blocked DTE and the domain's IOTLB entries are flushed. Once this
    /// returns `Ok`, no device can reach memory mapped through the domain, so
    /// that memory may be freed. On error some device may still reach it.
    pub fn revoke(&mut self) -> Result<()> {
        let mut domains = DOMAINS.lock_save_irq();
        let blocked = Dte::blocked(PASSTHROUGH_DOMAIN_ID).ok_or(KernelError::InvalidValue)?;
        while let Some(devid) = domains.any_device_of(self.domain_id) {
            write_dte_all(devid, blocked)?;
            domains
                .unbind(devid, self.domain_id)
                .map_err(domain_err_to_kernel)?;
        }
        match invalidate_domain_all(self.domain_id) {
            // Without an active IOMMU no device was ever bound or cached.
            Ok(()) | Err(KernelError::NotSupported) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

impl Drop for AmdViDomain {
    /// Revokes device access before the I/O page tables are freed. If that
    /// fails the tables and the domain ID are leaked, because a device may
    /// still be walking them.
    fn drop(&mut self) {
        if let Err(e) = self.revoke() {
            warn!(
                "amd-vi: leaking domain {} and its I/O page tables: {e}",
                self.domain_id
            );
            core::mem::forget(core::mem::take(&mut self.tables));
            return;
        }
        let _ = DOMAINS.lock_save_irq().release(self.domain_id);
    }
}

fn domain_err_to_kernel(err: DomainError) -> KernelError {
    match err {
        DomainError::Exhausted | DomainError::BindingTableFull => KernelError::NoMemory,
        DomainError::UnknownDomain(_) | DomainError::NotBound(_) => KernelError::InvalidValue,
        DomainError::DeviceBound { .. } | DomainError::DomainBusy { .. } => KernelError::InUse,
    }
}

struct AmdViController {
    iommu_devid: u16,
    pci_segment: u16,
    mmio: MmioRegion,
    efr: u64,
    dev_table: DmaBuffer,
    dev_table_entries: usize,
    cmd_buf: DmaBuffer,
    cmd_tail: usize,
    evt_log: DmaBuffer,
    evt_head: usize,
    completion_buf: DmaBuffer,
    completion_seq: u64,
    total_events: usize,
    config_errors: usize,
}

impl AmdViController {
    /// Reads a 64-bit IOMMU control register. Every caller passes one of
    /// the fixed `MMIO_*` offsets, all inside the `MMIO_REGION_LEN` window.
    #[inline]
    fn read_mmio64(&self, offset: usize) -> u64 {
        self.mmio
            .read::<u64>(offset)
            .expect("AMD-Vi register offset is inside the MMIO window")
    }

    #[inline]
    fn write_mmio64(&self, offset: usize, val: u64) {
        self.mmio
            .write::<u64>(offset, val)
            .expect("AMD-Vi register offset is inside the MMIO window");
    }

    fn init_from_ivhd(unit: &IvhdUnit<'_>) -> Result<Self> {
        let mmio_phys = resolve_mmio_base(unit).ok_or(KernelError::NotSupported)?;
        let mmio = map_mmio_region(PA::from_value(mmio_phys as usize), MMIO_REGION_LEN)?;

        let (mut dev_table, dev_table_entries) =
            match DmaBuffer::alloc_zeroed(DEV_TABLE_MAX_ENTRIES * DTE_SIZE) {
                Ok(buf) => (buf, DEV_TABLE_MAX_ENTRIES),
                Err(_) => (
                    DmaBuffer::alloc_zeroed(FALLBACK_DEV_TABLE_ENTRIES * DTE_SIZE)?,
                    FALLBACK_DEV_TABLE_ENTRIES,
                ),
            };
        let cmd_buf = DmaBuffer::alloc_zeroed(ring_bytes(CMD_LOG2))?;
        let evt_log = DmaBuffer::alloc_zeroed(ring_bytes(EVT_LOG2))?;
        let completion_buf = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;

        // Initialize every DTE to passthrough domain 1 (V=1, TV=1, Mode=0, IR=1, IW=1)
        // so active IOMMU protection permits all enumerated PCIe endpoints without
        // blocking NVMe/VirtIO/xHCI DMA while allowing per-BDF domain isolation.
        let passthrough = Dte::passthrough(PASSTHROUGH_DOMAIN_ID)
            .ok_or(KernelError::InvalidValue)?
            .to_le_bytes();
        for chunk in dev_table.as_mut_slice().as_chunks_mut::<DTE_SIZE>().0 {
            chunk.copy_from_slice(&passthrough);
        }

        let mut ctrl = Self {
            iommu_devid: unit.iommu_devid,
            pci_segment: unit.pci_segment,
            mmio,
            efr: unit.efr_image.unwrap_or(0),
            dev_table,
            dev_table_entries,
            cmd_buf,
            cmd_tail: 0,
            evt_log,
            evt_head: 0,
            completion_buf,
            completion_seq: 0,
            total_events: 0,
            config_errors: 0,
        };

        ctrl.program_hardware(unit.flags)?;
        Ok(ctrl)
    }

    fn program_hardware(&mut self, ivhd_flags: u8) -> Result<()> {
        // 1. Disable IOMMU, command buffer, and event log before programming base registers.
        let existing_ctrl = self.read_mmio64(MMIO_CONTROL);
        self.write_mmio64(
            MMIO_CONTROL,
            existing_ctrl & !(CTRL_IOMMU_EN | CTRL_CMD_BUF_EN | CTRL_EVT_LOG_EN),
        );
        for _ in 0..POLL_SPIN_LIMIT {
            let st = self.read_mmio64(MMIO_STATUS);
            if (st & (STATUS_CMD_BUF_RUN | STATUS_EVT_LOG_RUN)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // Clear any sticky status flags (W1C).
        self.write_mmio64(
            MMIO_STATUS,
            STATUS_EVT_OVERFLOW | STATUS_EVT_LOG_INT | (1 << 2),
        );

        // 2. Program Device Table, Command Buffer, and Event Log base/head/tail registers.
        let dt_reg = encode_dev_table_base(self.dev_table.phys_addr(), self.dev_table_entries)
            .ok_or(KernelError::InvalidValue)?;
        let cmd_reg = encode_ring_base(self.cmd_buf.phys_addr(), CMD_LOG2)
            .ok_or(KernelError::InvalidValue)?;
        let evt_reg = encode_ring_base(self.evt_log.phys_addr(), EVT_LOG2)
            .ok_or(KernelError::InvalidValue)?;

        self.write_mmio64(MMIO_DEV_TABLE_BASE, dt_reg);
        self.write_mmio64(MMIO_CMD_BUF_BASE, cmd_reg);
        self.write_mmio64(MMIO_CMD_HEAD, 0);
        self.write_mmio64(MMIO_CMD_TAIL, 0);
        self.write_mmio64(MMIO_EVT_LOG_BASE, evt_reg);
        self.write_mmio64(MMIO_EVT_HEAD, 0);
        self.write_mmio64(MMIO_EVT_TAIL, 0);
        self.write_mmio64(MMIO_EXCL_BASE, 0);
        self.write_mmio64(MMIO_EXCL_LIMIT, 0);

        self.cmd_tail = 0;
        self.evt_head = 0;

        // 3. Build control word and enable IOMMU + Command Buffer + Event Log.
        let mut new_ctrl = CTRL_IOMMU_EN | CTRL_CMD_BUF_EN | CTRL_EVT_LOG_EN | CTRL_COHERENT;
        if (ivhd_flags & IVHD_FLAG_HT_TUN_EN) != 0 {
            new_ctrl |= CTRL_HT_TUN_EN;
        }
        if (ivhd_flags & IVHD_FLAG_PASS_PW) != 0 {
            new_ctrl |= CTRL_PASS_PW;
        }
        if (ivhd_flags & IVHD_FLAG_RES_PASS_PW) != 0 {
            new_ctrl |= CTRL_RES_PASS_PW;
        }
        if (ivhd_flags & IVHD_FLAG_ISOC) != 0 {
            new_ctrl |= CTRL_ISOC;
        }
        fence(Ordering::SeqCst);
        self.write_mmio64(MMIO_CONTROL, new_ctrl);

        let mmio_efr = self.read_mmio64(MMIO_EXT_FEATURES);
        if mmio_efr != 0 {
            self.efr = mmio_efr;
        }

        // 4. Flush initial translation caches and prove Command Buffer execution
        // via a CompletionWait memory write.
        if (self.efr & EFR_IA_SUP) != 0 {
            self.submit_and_wait(Some(AmdViCommand::InvalidateIommuAll))?;
        } else {
            let devs = pci::devices();
            let mut pending = 0usize;
            for d in devs {
                let devid = bdf_to_devid(d.bdf.bus, d.bdf.device, d.bdf.function);
                if (devid as usize) < self.dev_table_entries {
                    self.enqueue_raw(AmdViCommand::InvalidateDevtabEntry { devid })?;
                    pending += 1;
                    // Flush halfway through the 256-entry ring so >253 PCI functions
                    // cannot deadlock waiting on MMIO_CMD_HEAD before TAIL moves.
                    if pending >= 128 {
                        self.submit_and_wait(None)?;
                        pending = 0;
                    }
                }
            }
            self.submit_and_wait(None)?;
        }

        let (bus, dev, func) = devid_to_bdf(self.iommu_devid);
        let status = self.read_mmio64(MMIO_STATUS);
        info!(
            "amd-vi: enabled IOMMU {:04x}:{:02x}:{:02x}.{} dte_entries={} efr=0x{:x} status=0x{:x}",
            self.pci_segment, bus, dev, func, self.dev_table_entries, self.efr, status
        );
        Ok(())
    }

    /// Copies one encoded command into the ring slot at `cmd_tail`.
    fn write_cmd_entry(&mut self, bytes: &[u8; RING_ENTRY_SIZE]) -> Result<()> {
        self.cmd_buf
            .as_mut_slice()
            .get_mut(self.cmd_tail..self.cmd_tail + RING_ENTRY_SIZE)
            .ok_or(KernelError::InvalidValue)?
            .copy_from_slice(bytes);
        Ok(())
    }

    fn enqueue_raw(&mut self, cmd: AmdViCommand) -> Result<()> {
        let cmd_bytes = cmd.to_le_bytes().ok_or(KernelError::InvalidValue)?;
        let len = ring_bytes(CMD_LOG2);

        // Wait until at least 2 slots remain free so a caller can always append CompletionWait.
        let mut ready = false;
        for _ in 0..POLL_SPIN_LIMIT {
            let head = ring_ptr(self.read_mmio64(MMIO_CMD_HEAD), len);
            if ring_free_entries(head, self.cmd_tail, len) >= 2 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready {
            return Err(KernelError::TimedOut);
        }

        self.write_cmd_entry(&cmd_bytes)?;
        self.cmd_tail = ring_advance(self.cmd_tail, len);
        Ok(())
    }

    fn submit_and_wait(&mut self, cmd: Option<AmdViCommand>) -> Result<()> {
        if let Some(c) = cmd {
            self.enqueue_raw(c)?;
        }

        self.completion_seq = self.completion_seq.wrapping_add(1);
        let sentinel = 0xCA7E_0000_0000_0000u64 | (self.completion_seq & 0xFFFF_FFFF);
        let store_pa = self.completion_buf.phys_addr();
        self.completion_buf.write_volatile::<u64>(0, 0)?;

        let wait_bytes = AmdViCommand::CompletionWait {
            store_pa,
            data: sentinel,
        }
        .to_le_bytes()
        .ok_or(KernelError::InvalidValue)?;

        let len = ring_bytes(CMD_LOG2);
        let mut ready = false;
        for _ in 0..POLL_SPIN_LIMIT {
            let head = ring_ptr(self.read_mmio64(MMIO_CMD_HEAD), len);
            if ring_free_entries(head, self.cmd_tail, len) >= 1 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready {
            return Err(KernelError::TimedOut);
        }

        self.write_cmd_entry(&wait_bytes)?;
        self.cmd_tail = ring_advance(self.cmd_tail, len);

        fence(Ordering::SeqCst);
        self.write_mmio64(MMIO_CMD_TAIL, self.cmd_tail as u64);

        for _ in 0..POLL_SPIN_LIMIT {
            fence(Ordering::SeqCst);
            let observed: u64 = self.completion_buf.read_volatile(0)?;
            if observed == sentinel {
                return Ok(());
            }
            core::hint::spin_loop();
        }

        let head = self.read_mmio64(MMIO_CMD_HEAD);
        let status = self.read_mmio64(MMIO_STATUS);
        warn!(
            "amd-vi: CompletionWait timeout (seq={}, cmd_head=0x{:x}, cmd_tail=0x{:x}, status=0x{:x})",
            self.completion_seq, head, self.cmd_tail, status
        );
        Err(KernelError::TimedOut)
    }

    fn write_dte(&mut self, devid: u16, dte: Dte) -> Result<()> {
        let idx = devid as usize;
        if idx >= self.dev_table_entries {
            return Err(KernelError::InvalidValue);
        }
        let bytes = dte.to_le_bytes();
        self.dev_table
            .as_mut_slice()
            .get_mut(idx * DTE_SIZE..(idx + 1) * DTE_SIZE)
            .ok_or(KernelError::InvalidValue)?
            .copy_from_slice(&bytes);
        fence(Ordering::SeqCst);
        self.submit_and_wait(Some(AmdViCommand::InvalidateDevtabEntry { devid }))
    }

    fn read_dte(&self, devid: u16) -> Result<Dte> {
        let idx = devid as usize;
        let bytes = self
            .dev_table
            .as_slice()
            .get(idx * DTE_SIZE..(idx + 1) * DTE_SIZE)
            .and_then(|b| <&[u8; DTE_SIZE]>::try_from(b).ok())
            .ok_or(KernelError::InvalidValue)?;
        Ok(Dte::from_le_bytes(bytes))
    }

    fn drain_events(&mut self) -> Vec<AmdViEvent> {
        let status = self.read_mmio64(MMIO_STATUS);
        if (status & STATUS_EVT_OVERFLOW) != 0 {
            warn!("amd-vi: Event Log overflow flag set (status=0x{status:x})");
        }

        let len = ring_bytes(EVT_LOG2);
        let hw_tail = ring_ptr(self.read_mmio64(MMIO_EVT_TAIL), len);
        let mut drained = Vec::new();
        let mut head = self.evt_head;

        while head != hw_tail && drained.len() < (1 << EVT_LOG2) {
            let mut dwords = [0u32; 4];
            for (i, dw) in dwords.iter_mut().enumerate() {
                let raw: u32 = self
                    .evt_log
                    .read_volatile(head + i * 4)
                    .expect("event-log head stays inside the ring");
                *dw = u32::from_le(raw);
            }
            let evt = decode_event(dwords);
            self.total_events += 1;
            if evt.kind.is_configuration_error() {
                self.config_errors += 1;
            }
            let (bus, dev, func) = devid_to_bdf(evt.devid);
            warn!(
                "amd-vi: event {:?} dev={:02x}:{:02x}.{} domain_or_pasid=0x{:x} flags=0x{:x} addr=0x{:x}",
                evt.kind, bus, dev, func, evt.domain_or_pasid, evt.flags, evt.address
            );
            drained.push(evt);
            head = ring_advance(head, len);
        }

        if head != self.evt_head {
            self.evt_head = head;
            self.write_mmio64(MMIO_EVT_HEAD, head as u64);
        }
        if (status & (STATUS_EVT_OVERFLOW | STATUS_EVT_LOG_INT)) != 0 {
            self.write_mmio64(MMIO_STATUS, STATUS_EVT_OVERFLOW | STATUS_EVT_LOG_INT);
        }
        drained
    }
}

fn resolve_mmio_base(unit: &IvhdUnit<'_>) -> Option<u64> {
    if unit.mmio_base != 0 {
        return Some(unit.mmio_base & !0x3FFF);
    }
    if unit.cap_offset == 0 {
        return None;
    }
    let (bus, dev, func) = devid_to_bdf(unit.iommu_devid);
    let bdf = PciBdf {
        segment: unit.pci_segment,
        bus,
        device: dev,
        function: func,
    };
    let lo = pci::config_read32(bdf, unit.cap_offset + 4);
    if lo == u32::MAX || (lo & 0x1) == 0 {
        return None;
    }
    let hi = pci::config_read32(bdf, unit.cap_offset + 8);
    let addr = (((hi as u64) << 32) | ((lo as u64) & !0x3FFFu64)) & PHYS_PAGE_MASK;
    (addr != 0).then_some(addr)
}

static AMD_VI_UNITS: SpinLock<Vec<AmdViController>> = SpinLock::new(Vec::new());
static AMD_VI_READY: AtomicBool = AtomicBool::new(false);
/// Maximum number of devices bound to isolated domains at once.
const MAX_BOUND_DEVICES: usize = 64;

/// Isolated domain IDs and device bindings. Lock order: `DOMAINS` before
/// `AMD_VI_UNITS`.
static DOMAINS: SpinLock<DomainRegistry<MAX_BOUND_DEVICES>> = SpinLock::new(DomainRegistry::new());

/// Writes `dte` for `devid` on every unit, or fails with `NotSupported` when
/// AMD-Vi is inactive.
fn write_dte_all(devid: u16, dte: Dte) -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let mut units = AMD_VI_UNITS.lock_save_irq();
    for unit in units.iter_mut() {
        unit.write_dte(devid, dte)?;
    }
    Ok(())
}

/// Discovers and initializes AMD-Vi IOMMU hardware from ACPI `IVRS`.
pub fn probe() -> bool {
    let Some(raw_ivrs) = acpi::ivrs_bytes() else {
        debug!("amd-vi: no ACPI IVRS bytes captured");
        return false;
    };

    let header = match parse_ivrs_header(raw_ivrs) {
        Ok(h) => h,
        Err(e) => {
            warn!("amd-vi: failed to parse IVRS header: {e:?}");
            return false;
        }
    };
    let blocks = match ivrs_blocks(raw_ivrs) {
        Ok(b) => b,
        Err(e) => {
            warn!("amd-vi: malformed IVRS blocks: {e:?}");
            return false;
        }
    };

    // Deduplicate IVHD units by (pci_segment, iommu_devid), preferring 0x40 > 0x11 > 0x10.
    let mut selected: Vec<IvhdUnit<'_>> = Vec::new();
    for item in blocks {
        match item {
            Ok(IvrsBlock::Ivhd(unit)) => {
                if let Some(existing) = selected.iter_mut().find(|u| {
                    u.pci_segment == unit.pci_segment && u.iommu_devid == unit.iommu_devid
                }) {
                    if ivhd_supersedes(existing.block_type, unit.block_type) {
                        *existing = unit;
                    }
                } else {
                    selected.push(unit);
                }
            }
            Ok(IvrsBlock::Ivmd { .. } | IvrsBlock::Unknown { .. }) => {}
            Err(e) => {
                warn!("amd-vi: error iterating IVRS blocks: {e:?}");
                break;
            }
        }
    }

    if selected.is_empty() {
        debug!("amd-vi: IVRS contains zero IVHD blocks");
        return false;
    }

    info!(
        "amd-vi: parsed IVRS rev={} va_bits={} pa_bits={} ivhd_units={}",
        header.revision,
        header.va_size(),
        header.pa_size(),
        selected.len()
    );

    let mut controllers = Vec::new();
    for unit in &selected {
        if unit.pci_segment != 0 {
            continue;
        }
        match AmdViController::init_from_ivhd(unit) {
            Ok(ctrl) => controllers.push(ctrl),
            Err(e) => {
                let (bus, dev, func) = devid_to_bdf(unit.iommu_devid);
                warn!(
                    "amd-vi: failed to init IOMMU {:02x}:{:02x}.{} (mmio=0x{:x}): {}",
                    bus, dev, func, unit.mmio_base, e
                );
            }
        }
    }

    if controllers.is_empty() {
        return false;
    }

    *AMD_VI_UNITS.lock_save_irq() = controllers;
    AMD_VI_READY.store(true, Ordering::Release);
    true
}

/// Requester ID of `bdf`. Only segment 0 is brought up by [`probe`].
fn segment0_devid(bdf: PciBdf) -> Result<u16> {
    if bdf.segment != 0 {
        return Err(KernelError::NotSupported);
    }
    Ok(bdf_to_devid(bdf.bus, bdf.device, bdf.function))
}

/// Binds PCIe function `bdf` to translated domain `domain`. Fails with
/// `InUse` if the device is already bound to any isolated domain.
pub fn attach_domain(bdf: PciBdf, domain: &AmdViDomain, read: bool, write: bool) -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let devid = segment0_devid(bdf)?;
    let dte = domain.dte(read, write)?;
    let blocked = Dte::blocked(PASSTHROUGH_DOMAIN_ID).ok_or(KernelError::InvalidValue)?;
    let mut domains = DOMAINS.lock_save_irq();
    domains
        .bind(devid, domain.domain_id)
        .map_err(domain_err_to_kernel)?;
    if let Err(e) = write_dte_all(devid, dte) {
        // A partial DTE update may have reached some units, so block the device
        // rather than leaving it half-bound. If blocking fails too, a unit may
        // still translate through this domain: keep the binding so that
        // dropping the domain revokes it again or leaks its page tables.
        match write_dte_all(devid, blocked) {
            Ok(()) => {
                let _ = domains.unbind(devid, domain.domain_id);
            }
            Err(block_err) => warn!(
                "amd-vi: attach of devid 0x{devid:04x} to domain {} failed ({e:?}) and blocking it failed too ({block_err:?}); keeping it bound",
                domain.domain_id
            ),
        }
        return Err(e);
    }
    Ok(())
}

/// Returns PCIe function `bdf` from `domain` to passthrough domain `1` and
/// flushes the domain's IOTLB entries, so the device can no longer reach the
/// domain's pages once this returns.
pub fn detach_to_passthrough(bdf: PciBdf, domain: &AmdViDomain) -> Result<()> {
    let devid = segment0_devid(bdf)?;
    let mut domains = DOMAINS.lock_save_irq();
    if domains.bound_domain(devid) != Some(domain.domain_id) {
        return Err(KernelError::InvalidValue);
    }
    let dte = Dte::passthrough(PASSTHROUGH_DOMAIN_ID).ok_or(KernelError::InvalidValue)?;
    write_dte_all(devid, dte)?;
    domains
        .unbind(devid, domain.domain_id)
        .map_err(domain_err_to_kernel)?;
    invalidate_domain_all(domain.domain_id)
}

/// Invalidates a single 4 KiB page mapping of `domain_id` across all initialized IOMMUs.
pub fn invalidate_domain_page(domain_id: u16, iova: u64) -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let mut units = AMD_VI_UNITS.lock_save_irq();
    for unit in units.iter_mut() {
        unit.submit_and_wait(Some(AmdViCommand::InvalidateIommuPages {
            domain_id,
            iova,
            all: false,
        }))?;
    }
    Ok(())
}

/// Invalidates all IOTLB/page-walk entries for `domain_id`.
pub fn invalidate_domain_all(domain_id: u16) -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let mut units = AMD_VI_UNITS.lock_save_irq();
    for unit in units.iter_mut() {
        unit.submit_and_wait(Some(AmdViCommand::InvalidateIommuPages {
            domain_id,
            iova: 0,
            all: true,
        }))?;
    }
    Ok(())
}

/// Drains pending Event Log entries across all active units and returns
/// `(total_events, configuration_error_events)`.
pub fn drain_and_check_events() -> (usize, usize) {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return (0, 0);
    }
    let mut units = AMD_VI_UNITS.lock_save_irq();
    let mut total = 0usize;
    let mut cfg_errs = 0usize;
    for unit in units.iter_mut() {
        let _ = unit.drain_events();
        total += unit.total_events;
        cfg_errs += unit.config_errors;
    }
    (total, cfg_errs)
}

/// Exercises 4-level I/O page table allocation + command invalidation +
/// `CompletionWait` on a scratch domain against the live IOMMU hardware without
/// altering any active device DTE.
///
/// When `idle` names a function that no driver is using, it is also bound to
/// the domain, checked in every unit's Device Table, refused a second binding,
/// detached, rebound, and finally blocked by dropping the domain, after which
/// the domain ID is reusable.
pub fn run_domain_command_selftest(idle: Option<PciBdf>) -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let mut domain = AmdViDomain::new()?;
    let dom_id = domain.domain_id();
    let page = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
    let pa = page.phys_addr();
    let test_iova = 0x0010_0000_0000u64; // distinct L4/L3/L2/L1 indices
    domain.map_4k(test_iova, pa, true, true)?;
    invalidate_domain_page(dom_id, test_iova)?;
    assert!(domain.unmap_4k(test_iova)?);
    invalidate_domain_all(dom_id)?;

    let Some(bdf) = idle else {
        return Ok(());
    };
    let devid = segment0_devid(bdf)?;
    let expect = |want: Dte| -> Result<()> {
        if read_dte_all(devid)?.iter().all(|d| *d == want) {
            Ok(())
        } else {
            Err(KernelError::Fault)
        }
    };
    let passthrough = Dte::passthrough(PASSTHROUGH_DOMAIN_ID).ok_or(KernelError::InvalidValue)?;
    let blocked = Dte::blocked(PASSTHROUGH_DOMAIN_ID).ok_or(KernelError::InvalidValue)?;

    attach_domain(bdf, &domain, true, true)?;
    expect(domain.dte(true, true)?)?;
    let other = AmdViDomain::new()?;
    if attach_domain(bdf, &other, true, true) != Err(KernelError::InUse) {
        return Err(KernelError::Fault);
    }
    expect(domain.dte(true, true)?)?;
    drop(other);

    detach_to_passthrough(bdf, &domain)?;
    expect(passthrough)?;
    attach_domain(bdf, &domain, true, false)?;
    drop(domain);
    expect(blocked)?;

    // The dropped domain's ID is free again and the device is unbound.
    let again = AmdViDomain::new()?;
    if again.domain_id() != dom_id {
        return Err(KernelError::Fault);
    }
    attach_domain(bdf, &again, true, true)?;
    detach_to_passthrough(bdf, &again)?;
    expect(passthrough)?;
    info!(
        "amd-vi: domain bind self-test passed on {:02x}:{:02x}.{} (domain {dom_id})",
        bdf.bus, bdf.device, bdf.function
    );
    Ok(())
}

/// The DTE for `devid` in every unit's Device Table.
fn read_dte_all(devid: u16) -> Result<Vec<Dte>> {
    let units = AMD_VI_UNITS.lock_save_irq();
    units.iter().map(|u| u.read_dte(devid)).collect()
}

/// Returns a summary of active AMD-Vi units, or `None` if AMD-Vi is dormant.
pub fn summary() -> Option<AmdViSummary> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return None;
    }
    let mut units = AMD_VI_UNITS.lock_save_irq();
    if units.is_empty() {
        return None;
    }
    let mut dev_table_entries = 0usize;
    let mut cmd_completions = 0u64;
    let mut total_events = 0usize;
    let mut config_errors = 0usize;
    for unit in units.iter_mut() {
        let _ = unit.drain_events();
        dev_table_entries = dev_table_entries.max(unit.dev_table_entries);
        cmd_completions += unit.completion_seq;
        total_events += unit.total_events;
        config_errors += unit.config_errors;
    }
    Some(AmdViSummary {
        unit_count: units.len(),
        dev_table_entries,
        cmd_completions,
        total_events,
        config_errors,
    })
}
