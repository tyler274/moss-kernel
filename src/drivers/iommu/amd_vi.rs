//! AMD-Vi (AMD I/O Virtualization Technology) IOMMU driver.
//!
//! Initializes IOMMU units described by ACPI `IVRS` (`IVHD` `0x10`/`0x11`/`0x40`)
//! with a 64 Ki-entry Device Table defaulting all BDFs to passthrough domain
//! `1` so early boot devices (NVMe, VirtIO, xHCI) keep functioning with active
//! IOMMU enforcement, plus 4-level I/O page table domains and command-ring
//! invalidation/completion synchronization.

use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::{
    ptr,
    sync::atomic::{AtomicBool, AtomicU16, Ordering, fence},
};

use libkernel::{
    error::{KernelError, Result},
    memory::{
        PAGE_SIZE,
        address::{PA, VA},
        address_space::{KernAddressSpace, VirtualMemory},
        region::PhysMemoryRegion,
    },
    pci::{
        PciBdf,
        amd_vi::{
            AmdViCommand, AmdViEvent, CTRL_CMD_BUF_EN, CTRL_COHERENT, CTRL_EVT_LOG_EN,
            CTRL_HT_TUN_EN, CTRL_IOMMU_EN, CTRL_ISOC, CTRL_PASS_PW, CTRL_RES_PASS_PW,
            DEV_TABLE_MAX_ENTRIES, DTE_SIZE, Dte, EFR_IA_SUP, IOVA_LIMIT_4LEVEL,
            IVHD_FLAG_HT_TUN_EN, IVHD_FLAG_ISOC, IVHD_FLAG_PASS_PW, IVHD_FLAG_RES_PASS_PW,
            IvhdUnit, IvrsBlock, MAX_DOMAIN_ID, MMIO_CMD_BUF_BASE, MMIO_CMD_HEAD, MMIO_CMD_TAIL,
            MMIO_CONTROL, MMIO_DEV_TABLE_BASE, MMIO_EVT_HEAD, MMIO_EVT_LOG_BASE, MMIO_EVT_TAIL,
            MMIO_EXCL_BASE, MMIO_EXCL_LIMIT, MMIO_EXT_FEATURES, MMIO_REGION_LEN, MMIO_STATUS,
            PHYS_PAGE_MASK, RING_ENTRY_SIZE, STATUS_CMD_BUF_RUN, STATUS_EVT_LOG_INT,
            STATUS_EVT_LOG_RUN, STATUS_EVT_OVERFLOW, bdf_to_devid, decode_event, devid_to_bdf,
            encode_dev_table_base, encode_ring_base, io_pde, io_pt_index, io_pte_4k, io_pte_decode,
            ivhd_supersedes, ivrs_blocks, parse_ivrs_header, ring_advance, ring_bytes,
            ring_free_entries, ring_ptr,
        },
    },
};
use log::{debug, info, warn};

use crate::{
    arch::x86_64::{X86_64, acpi},
    drivers::{dma::DmaBuffer, pci},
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
    /// Allocates a fresh 4-level I/O page-table domain for `domain_id` (`2..=MAX_DOMAIN_ID`).
    pub fn new(domain_id: u16) -> Result<Self> {
        if domain_id <= PASSTHROUGH_DOMAIN_ID || domain_id > MAX_DOMAIN_ID {
            return Err(KernelError::InvalidValue);
        }
        let root = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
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
        let base = self.tables[table_idx].as_slice().as_ptr() as *const u64;
        // SAFETY: `table_idx < self.tables.len()` and `slot < 512` within a 4 KiB page.
        let raw = unsafe { ptr::read_volatile(base.add(slot)) };
        u64::from_le(raw)
    }

    #[inline]
    fn write_entry(&mut self, table_idx: usize, slot: usize, val: u64) {
        let base = self.tables[table_idx].as_mut_ptr() as *mut u64;
        // SAFETY: `table_idx < self.tables.len()` and `slot < 512` within a 4 KiB page.
        unsafe { ptr::write_volatile(base.add(slot), val.to_le()) };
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

struct AmdViController {
    iommu_devid: u16,
    pci_segment: u16,
    mmio_va: VA,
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
    #[inline]
    fn read_mmio64(&self, offset: usize) -> u64 {
        let addr = (self.mmio_va.value() + offset) as *const u64;
        // SAFETY: `offset < MMIO_REGION_LEN` and `mmio_va` is UC-mapped for `MMIO_REGION_LEN`.
        unsafe { ptr::read_volatile(addr) }
    }

    #[inline]
    fn write_mmio64(&self, offset: usize, val: u64) {
        let addr = (self.mmio_va.value() + offset) as *mut u64;
        // SAFETY: `offset < MMIO_REGION_LEN` and `mmio_va` is UC-mapped for `MMIO_REGION_LEN`.
        unsafe { ptr::write_volatile(addr, val) }
    }

    fn init_from_ivhd(unit: &IvhdUnit<'_>) -> Result<Self> {
        let mmio_phys = resolve_mmio_base(unit).ok_or(KernelError::NotSupported)?;
        let mmio_va =
            X86_64::kern_address_space()
                .lock_save_irq()
                .map_mmio(PhysMemoryRegion::new(
                    PA::from_value(mmio_phys as usize),
                    MMIO_REGION_LEN,
                ))?;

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
            mmio_va,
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

        // SAFETY: `self.cmd_tail + RING_ENTRY_SIZE <= len` and `cmd_buf` has size `len`.
        unsafe {
            ptr::copy_nonoverlapping(
                cmd_bytes.as_ptr(),
                self.cmd_buf.as_mut_ptr().add(self.cmd_tail),
                RING_ENTRY_SIZE,
            );
        }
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
        let store_va = self.completion_buf.as_mut_ptr() as *mut u64;
        // SAFETY: `completion_buf` is a valid zeroed 4 KiB page.
        unsafe { ptr::write_volatile(store_va, 0) };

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

        unsafe {
            ptr::copy_nonoverlapping(
                wait_bytes.as_ptr(),
                self.cmd_buf.as_mut_ptr().add(self.cmd_tail),
                RING_ENTRY_SIZE,
            );
        }
        self.cmd_tail = ring_advance(self.cmd_tail, len);

        fence(Ordering::SeqCst);
        self.write_mmio64(MMIO_CMD_TAIL, self.cmd_tail as u64);

        for _ in 0..POLL_SPIN_LIMIT {
            fence(Ordering::SeqCst);
            let observed = unsafe { ptr::read_volatile(store_va) };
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
        // SAFETY: `idx < self.dev_table_entries` and `dev_table` holds `dev_table_entries * DTE_SIZE`.
        unsafe {
            ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                self.dev_table.as_mut_ptr().add(idx * DTE_SIZE),
                DTE_SIZE,
            );
        }
        fence(Ordering::SeqCst);
        self.submit_and_wait(Some(AmdViCommand::InvalidateDevtabEntry { devid }))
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
            let evt_base = self.evt_log.as_slice().as_ptr();
            for (i, dw) in dwords.iter_mut().enumerate() {
                // SAFETY: `head + i * 4 < len` within `evt_log`.
                let raw = unsafe { ptr::read_volatile(evt_base.add(head + i * 4) as *const u32) };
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
static NEXT_DOMAIN_ID: AtomicU16 = AtomicU16::new(PASSTHROUGH_DOMAIN_ID + 1);

/// Allocates a unique isolated domain ID in `2..=MAX_DOMAIN_ID`.
pub fn allocate_domain_id() -> Option<u16> {
    loop {
        let cur = NEXT_DOMAIN_ID.load(Ordering::Relaxed);
        if cur > MAX_DOMAIN_ID {
            return None;
        }
        if NEXT_DOMAIN_ID
            .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            return Some(cur);
        }
    }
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

/// Attaches PCIe function `bdf` to translated domain `domain`.
pub fn attach_domain(bdf: PciBdf, domain: &AmdViDomain, read: bool, write: bool) -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let devid = bdf_to_devid(bdf.bus, bdf.device, bdf.function);
    let dte = domain.dte(read, write)?;
    let mut units = AMD_VI_UNITS.lock_save_irq();
    let mut matched = false;
    for unit in units.iter_mut().filter(|u| u.pci_segment == bdf.segment) {
        unit.write_dte(devid, dte)?;
        matched = true;
    }
    if matched {
        Ok(())
    } else {
        Err(KernelError::NotSupported)
    }
}

/// Restores PCIe function `bdf` to passthrough domain `1`.
pub fn detach_to_passthrough(bdf: PciBdf) -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let devid = bdf_to_devid(bdf.bus, bdf.device, bdf.function);
    let dte = Dte::passthrough(PASSTHROUGH_DOMAIN_ID).ok_or(KernelError::InvalidValue)?;
    let mut units = AMD_VI_UNITS.lock_save_irq();
    let mut matched = false;
    for unit in units.iter_mut().filter(|u| u.pci_segment == bdf.segment) {
        unit.write_dte(devid, dte)?;
        matched = true;
    }
    if matched {
        Ok(())
    } else {
        Err(KernelError::NotSupported)
    }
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
pub fn run_domain_command_selftest() -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let dom_id = allocate_domain_id().ok_or(KernelError::NoMemory)?;
    let mut domain = AmdViDomain::new(dom_id)?;
    let page = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
    let pa = page.phys_addr();
    let test_iova = 0x0010_0000_0000u64; // distinct L4/L3/L2/L1 indices
    domain.map_4k(test_iova, pa, true, true)?;
    invalidate_domain_page(dom_id, test_iova)?;
    assert!(domain.unmap_4k(test_iova)?);
    invalidate_domain_all(dom_id)?;
    Ok(())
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
