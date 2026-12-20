//! AMD-Vi (AMD I/O Virtualization Technology) IOMMU protocol, table, ring, and
//! domain state machine.
//!
//! The kernel facade supplies concrete coherent DMA buffers, mapped 64-bit MMIO
//! windows, PCI config reads, and locking through [`IommuDmaBuf`], [`IommuMmio`],
//! and [`IommuPlatform`].

use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::sync::atomic::{Ordering, fence};

use libkernel_core::{
    PAGE_SIZE,
    error::{KernelError, Result},
};
use libkernel_pci::{
    PciBdf,
    amd_vi::{
        AmdViCommand, AmdViEvent, CTRL_CMD_BUF_EN, CTRL_COHERENT, CTRL_EVT_LOG_EN, CTRL_HT_TUN_EN,
        CTRL_IOMMU_EN, CTRL_ISOC, CTRL_PASS_PW, CTRL_RES_PASS_PW, DEV_TABLE_MAX_ENTRIES, DTE_SIZE,
        Dte, EFR_IA_SUP, IOVA_LIMIT_4LEVEL, IVHD_FLAG_HT_TUN_EN, IVHD_FLAG_ISOC, IVHD_FLAG_PASS_PW,
        IVHD_FLAG_RES_PASS_PW, IvhdUnit, IvrsBlock, MMIO_CMD_BUF_BASE, MMIO_CMD_HEAD,
        MMIO_CMD_TAIL, MMIO_CONTROL, MMIO_DEV_TABLE_BASE, MMIO_EVT_HEAD, MMIO_EVT_LOG_BASE,
        MMIO_EVT_TAIL, MMIO_EXCL_BASE, MMIO_EXCL_LIMIT, MMIO_EXT_FEATURES, MMIO_REGION_LEN,
        MMIO_STATUS, PHYS_PAGE_MASK, RING_ENTRY_SIZE, STATUS_CMD_BUF_RUN, STATUS_EVT_LOG_INT,
        STATUS_EVT_LOG_RUN, STATUS_EVT_OVERFLOW, bdf_to_devid, decode_event, devid_to_bdf,
        encode_dev_table_base, encode_ring_base, io_pde, io_pt_index, io_pte_4k, io_pte_decode,
        ivhd_supersedes, ivrs_blocks, parse_ivrs_header, ring_advance, ring_bytes,
        ring_free_entries, ring_ptr,
    },
    amd_vi_domain::{DomainError, DomainRegistry},
};
use log::{debug, info, warn};

/// Domain ID assigned to passthrough/identity DTE entries on boot.
pub const PASSTHROUGH_DOMAIN_ID: u16 = 1;

/// Log2 command-buffer ring capacity (256 * 16 B = 4 KiB).
pub const CMD_LOG2: u8 = 8;

/// Log2 event-log ring capacity (256 * 16 B = 4 KiB).
pub const EVT_LOG2: u8 = 8;

/// Fallback device-table size covering buses `0x00..=0x0F` (128 KiB).
pub const FALLBACK_DEV_TABLE_ENTRIES: usize = 4096;

/// Default MMIO/completion spin limit per wait loop.
pub const POLL_SPIN_LIMIT: usize = 2_000_000;

/// Default maximum number of devices bound to isolated domains concurrently.
pub const MAX_BOUND_DEVICES: usize = 64;

/// Coherent, zeroed, page-aligned DMA buffer used for AMD-Vi tables and rings.
pub trait IommuDmaBuf: Sized {
    /// Allocates a zero-initialized coherent buffer of `len` bytes.
    fn alloc_zeroed(len: usize) -> Result<Self>;
    /// Returns the buffer's DMA-visible physical base address.
    fn phys_addr(&self) -> u64;
    /// Returns an immutable byte slice covering the buffer.
    fn as_slice(&self) -> &[u8];
    /// Returns a mutable byte slice covering the buffer.
    fn as_mut_slice(&mut self) -> &mut [u8];
    /// Performs a volatile little-endian 32-bit read at byte `offset`.
    fn read_volatile_u32(&self, offset: usize) -> Result<u32>;
    /// Performs a volatile little-endian 64-bit read at byte `offset`.
    fn read_volatile_u64(&self, offset: usize) -> Result<u64>;
    /// Performs a volatile little-endian 64-bit write at byte `offset`.
    fn write_volatile_u64(&mut self, offset: usize, val: u64) -> Result<()>;
}

/// Mapped 64-bit AMD-Vi MMIO register window.
pub trait IommuMmio {
    /// Reads a 64-bit register at `offset` within the IOMMU MMIO window.
    fn read64(&self, offset: usize) -> u64;
    /// Writes a 64-bit register at `offset` within the IOMMU MMIO window.
    fn write64(&self, offset: usize, val: u64);
}

/// Platform operations required to discover, map, and drive AMD-Vi controllers.
pub trait IommuPlatform: Sized {
    /// Concrete DMA buffer type.
    type Dma: IommuDmaBuf;
    /// Concrete MMIO window type.
    type Mmio: IommuMmio;

    /// Maps `len` bytes of uncached MMIO registers at physical address `phys`.
    fn map_mmio(phys: u64, len: usize) -> Result<Self::Mmio>;
    /// Reads a 32-bit PCI configuration dword at `(bdf, offset)`.
    fn config_read32(bdf: PciBdf, offset: u16) -> u32;
    /// Returns the enumerated PCIe functions to flush when `EFR.IASup == 0`.
    fn enumerated_bdfs() -> Vec<PciBdf>;
    /// Spin limit for hardware readiness and completion polling loops.
    fn poll_spin_limit() -> usize {
        POLL_SPIN_LIMIT
    }
}

/// Diagnostic snapshot of initialized AMD-Vi units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdViSummary {
    /// Number of active initialized AMD-Vi controller units.
    pub unit_count: usize,
    /// Largest device table capacity across active units.
    pub dev_table_entries: usize,
    /// Total command completion sequences submitted across active units.
    pub cmd_completions: u64,
    /// Total event-log entries drained across active units.
    pub total_events: usize,
    /// Total configuration-error events observed across active units.
    pub config_errors: usize,
}

/// Maps a [`DomainError`] into the matching [`KernelError`].
#[inline]
pub fn domain_err_to_kernel(err: DomainError) -> KernelError {
    match err {
        DomainError::Exhausted | DomainError::BindingTableFull => KernelError::NoMemory,
        DomainError::UnknownDomain(_) | DomainError::NotBound(_) => KernelError::InvalidValue,
        DomainError::DeviceBound { .. } | DomainError::DomainBusy { .. } => KernelError::InUse,
    }
}

/// Requester ID of `bdf`. Only segment `0` is brought up by [`probe_units`].
#[inline]
pub fn segment0_devid(bdf: PciBdf) -> Result<u16> {
    if bdf.segment != 0 {
        return Err(KernelError::NotSupported);
    }
    Ok(bdf_to_devid(bdf.bus, bdf.device, bdf.function))
}

/// Pure-safe 4-level AMD-Vi I/O page-table domain (`Mode = 4`, 48-bit IOVA).
pub struct AmdViDomainState<D: IommuDmaBuf> {
    domain_id: u16,
    tables: Vec<D>,
    pa_to_idx: BTreeMap<u64, usize>,
}

impl<D: IommuDmaBuf> AmdViDomainState<D> {
    /// Allocates a fresh 4-level I/O page-table domain and reserves its ID in `domains`.
    pub fn new<const MAX_BOUND: usize>(domains: &mut DomainRegistry<MAX_BOUND>) -> Result<Self> {
        let root = D::alloc_zeroed(PAGE_SIZE)?;
        let domain_id = domains.alloc().map_err(domain_err_to_kernel)?;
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

    /// Returns this domain's unique hardware domain ID.
    #[inline]
    pub fn domain_id(&self) -> u16 {
        self.domain_id
    }

    /// Returns the physical base address of the root L4 page table.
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

    /// Consumes and returns the owned DMA page-table buffers (used when leaking on failed revoke).
    #[inline]
    pub fn take_tables(&mut self) -> Vec<D> {
        core::mem::take(&mut self.tables)
    }

    #[inline]
    fn read_entry(&self, table_idx: usize, slot: usize) -> u64 {
        let raw = self.tables[table_idx]
            .read_volatile_u64(slot * size_of::<u64>())
            .expect("I/O page-table slot is within its 4 KiB table");
        u64::from_le(raw)
    }

    #[inline]
    fn write_entry(&mut self, table_idx: usize, slot: usize, val: u64) {
        self.tables[table_idx]
            .write_volatile_u64(slot * size_of::<u64>(), val.to_le())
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
            let decoded = io_pte_decode(self.read_entry(table_idx, slot));
            if decoded.present {
                table_idx = *self
                    .pa_to_idx
                    .get(&decoded.addr)
                    .ok_or(KernelError::InvalidValue)?;
            } else {
                let child = D::alloc_zeroed(PAGE_SIZE)?;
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

/// Active AMD-Vi controller state machine over platform DMA and MMIO traits.
pub struct AmdViController<P: IommuPlatform> {
    iommu_devid: u16,
    pci_segment: u16,
    mmio: P::Mmio,
    efr: u64,
    dev_table: P::Dma,
    dev_table_entries: usize,
    cmd_buf: P::Dma,
    cmd_tail: usize,
    evt_log: P::Dma,
    evt_head: usize,
    completion_buf: P::Dma,
    completion_seq: u64,
    total_events: usize,
    config_errors: usize,
}

impl<P: IommuPlatform> AmdViController<P> {
    /// Reads a 64-bit IOMMU control register inside the `MMIO_REGION_LEN` window.
    #[inline]
    fn read_mmio64(&self, offset: usize) -> u64 {
        self.mmio.read64(offset)
    }

    #[inline]
    fn write_mmio64(&self, offset: usize, val: u64) {
        self.mmio.write64(offset, val);
    }

    /// Initializes an AMD-Vi controller from a selected ACPI `IVHD` block.
    pub fn init_from_ivhd(unit: &IvhdUnit<'_>) -> Result<Self> {
        let mmio_phys = resolve_mmio_base::<P>(unit).ok_or(KernelError::NotSupported)?;
        let mmio = P::map_mmio(mmio_phys, MMIO_REGION_LEN)?;

        let (mut dev_table, dev_table_entries) =
            match P::Dma::alloc_zeroed(DEV_TABLE_MAX_ENTRIES * DTE_SIZE) {
                Ok(buf) => (buf, DEV_TABLE_MAX_ENTRIES),
                Err(_) => (
                    P::Dma::alloc_zeroed(FALLBACK_DEV_TABLE_ENTRIES * DTE_SIZE)?,
                    FALLBACK_DEV_TABLE_ENTRIES,
                ),
            };
        let cmd_buf = P::Dma::alloc_zeroed(ring_bytes(CMD_LOG2))?;
        let evt_log = P::Dma::alloc_zeroed(ring_bytes(EVT_LOG2))?;
        let completion_buf = P::Dma::alloc_zeroed(PAGE_SIZE)?;

        // Initialize every DTE to passthrough domain 1 (V=1, TV=1, Mode=0, IR=1, IW=1)
        // so active IOMMU protection permits enumerated endpoints while allowing
        // per-BDF domain isolation.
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

    /// Programs base registers, enables the IOMMU, and proves command execution.
    pub fn program_hardware(&mut self, ivhd_flags: u8) -> Result<()> {
        let spin_limit = P::poll_spin_limit();

        // 1. Disable IOMMU, command buffer, and event log before programming bases.
        let existing_ctrl = self.read_mmio64(MMIO_CONTROL);
        self.write_mmio64(
            MMIO_CONTROL,
            existing_ctrl & !(CTRL_IOMMU_EN | CTRL_CMD_BUF_EN | CTRL_EVT_LOG_EN),
        );
        for _ in 0..spin_limit {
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
            let devs = P::enumerated_bdfs();
            let mut pending = 0usize;
            for bdf in devs {
                let devid = bdf_to_devid(bdf.bus, bdf.device, bdf.function);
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

    fn write_cmd_entry(&mut self, bytes: &[u8; RING_ENTRY_SIZE]) -> Result<()> {
        self.cmd_buf
            .as_mut_slice()
            .get_mut(self.cmd_tail..self.cmd_tail + RING_ENTRY_SIZE)
            .ok_or(KernelError::InvalidValue)?
            .copy_from_slice(bytes);
        Ok(())
    }

    /// Enqueues a single raw command into the ring without ringing `MMIO_CMD_TAIL`.
    pub fn enqueue_raw(&mut self, cmd: AmdViCommand) -> Result<()> {
        let cmd_bytes = cmd.to_le_bytes().ok_or(KernelError::InvalidValue)?;
        let len = ring_bytes(CMD_LOG2);
        let spin_limit = P::poll_spin_limit();

        // Wait until at least 2 slots remain free so a caller can always append CompletionWait.
        let mut ready = false;
        for _ in 0..spin_limit {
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

    /// Optionally enqueues `cmd`, appends `CompletionWait`, advances `MMIO_CMD_TAIL`,
    /// and spins until the hardware writes back the completion sentinel.
    pub fn submit_and_wait(&mut self, cmd: Option<AmdViCommand>) -> Result<()> {
        if let Some(c) = cmd {
            self.enqueue_raw(c)?;
        }

        self.completion_seq = self.completion_seq.wrapping_add(1);
        let sentinel = 0xCA7E_0000_0000_0000u64 | (self.completion_seq & 0xFFFF_FFFF);
        let store_pa = self.completion_buf.phys_addr();
        self.completion_buf.write_volatile_u64(0, 0)?;

        let wait_bytes = AmdViCommand::CompletionWait {
            store_pa,
            data: sentinel,
        }
        .to_le_bytes()
        .ok_or(KernelError::InvalidValue)?;

        let len = ring_bytes(CMD_LOG2);
        let spin_limit = P::poll_spin_limit();
        let mut ready = false;
        for _ in 0..spin_limit {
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

        for _ in 0..spin_limit {
            fence(Ordering::SeqCst);
            let observed = self.completion_buf.read_volatile_u64(0)?;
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

    /// Writes `dte` for `devid` and waits for `InvalidateDevtabEntry` completion.
    pub fn write_dte(&mut self, devid: u16, dte: Dte) -> Result<()> {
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

    /// Reads the [`Dte`] currently stored for `devid`.
    pub fn read_dte(&self, devid: u16) -> Result<Dte> {
        let idx = devid as usize;
        let bytes = self
            .dev_table
            .as_slice()
            .get(idx * DTE_SIZE..(idx + 1) * DTE_SIZE)
            .and_then(|b| <&[u8; DTE_SIZE]>::try_from(b).ok())
            .ok_or(KernelError::InvalidValue)?;
        Ok(Dte::from_le_bytes(bytes))
    }

    /// Drains all pending Event Log entries and updates cumulative counters.
    pub fn drain_events(&mut self) -> Vec<AmdViEvent> {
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
                let raw = self
                    .evt_log
                    .read_volatile_u32(head + i * 4)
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

    /// Returns the number of Device Table entries managed by this unit.
    #[inline]
    pub fn dev_table_entries(&self) -> usize {
        self.dev_table_entries
    }

    /// Returns the cumulative number of `CompletionWait` sequences submitted.
    #[inline]
    pub fn completion_seq(&self) -> u64 {
        self.completion_seq
    }

    /// Returns the total number of Event Log entries drained on this unit.
    #[inline]
    pub fn total_events(&self) -> usize {
        self.total_events
    }

    /// Returns the total number of configuration-error events drained on this unit.
    #[inline]
    pub fn config_errors(&self) -> usize {
        self.config_errors
    }
}

/// Resolves an AMD-Vi unit's aligned MMIO base address from its IVHD entry or
/// PCI capability registers.
pub fn resolve_mmio_base<P: IommuPlatform>(unit: &IvhdUnit<'_>) -> Option<u64> {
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
    let lo = P::config_read32(bdf, unit.cap_offset + 4);
    if lo == u32::MAX || (lo & 0x1) == 0 {
        return None;
    }
    let hi = P::config_read32(bdf, unit.cap_offset + 8);
    let addr = (((hi as u64) << 32) | ((lo as u64) & !0x3FFFu64)) & PHYS_PAGE_MASK;
    (addr != 0).then_some(addr)
}

/// Parses `raw_ivrs` and deduplicates `IVHD` units by `(pci_segment, iommu_devid)`,
/// preferring block type `0x40 > 0x11 > 0x10`.
pub fn select_ivhd_units<'a>(raw_ivrs: &'a [u8]) -> Option<Vec<IvhdUnit<'a>>> {
    let header = match parse_ivrs_header(raw_ivrs) {
        Ok(h) => h,
        Err(e) => {
            warn!("amd-vi: failed to parse IVRS header: {e:?}");
            return None;
        }
    };
    let blocks = match ivrs_blocks(raw_ivrs) {
        Ok(b) => b,
        Err(e) => {
            warn!("amd-vi: malformed IVRS blocks: {e:?}");
            return None;
        }
    };

    let mut selected: Vec<IvhdUnit<'a>> = Vec::new();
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
        return None;
    }

    info!(
        "amd-vi: parsed IVRS rev={} va_bits={} pa_bits={} ivhd_units={}",
        header.revision,
        header.va_size(),
        header.pa_size(),
        selected.len()
    );
    Some(selected)
}

/// Discovers and initializes all segment-0 AMD-Vi controllers described by `raw_ivrs`.
pub fn probe_units<P: IommuPlatform>(raw_ivrs: &[u8]) -> Vec<AmdViController<P>> {
    let Some(selected) = select_ivhd_units(raw_ivrs) else {
        return Vec::new();
    };

    let mut controllers = Vec::new();
    for unit in &selected {
        if unit.pci_segment != 0 {
            continue;
        }
        match AmdViController::<P>::init_from_ivhd(unit) {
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
    controllers
}

/// Writes `dte` for `devid` across every controller in `units`.
pub fn write_dte_all<P: IommuPlatform>(
    units: &mut [AmdViController<P>],
    devid: u16,
    dte: Dte,
) -> Result<()> {
    for unit in units.iter_mut() {
        unit.write_dte(devid, dte)?;
    }
    Ok(())
}

/// Reads the DTE for `devid` across every controller in `units`.
pub fn read_dte_all<P: IommuPlatform>(
    units: &[AmdViController<P>],
    devid: u16,
) -> Result<Vec<Dte>> {
    units.iter().map(|u| u.read_dte(devid)).collect()
}

/// Invalidates a single 4 KiB page mapping of `domain_id` across every unit.
pub fn invalidate_domain_page<P: IommuPlatform>(
    units: &mut [AmdViController<P>],
    domain_id: u16,
    iova: u64,
) -> Result<()> {
    for unit in units.iter_mut() {
        unit.submit_and_wait(Some(AmdViCommand::InvalidateIommuPages {
            domain_id,
            iova,
            all: false,
        }))?;
    }
    Ok(())
}

/// Invalidates all IOTLB/page-walk entries for `domain_id` across every unit.
pub fn invalidate_domain_all<P: IommuPlatform>(
    units: &mut [AmdViController<P>],
    domain_id: u16,
) -> Result<()> {
    for unit in units.iter_mut() {
        unit.submit_and_wait(Some(AmdViCommand::InvalidateIommuPages {
            domain_id,
            iova: 0,
            all: true,
        }))?;
    }
    Ok(())
}

/// Binds segment-0 `bdf` to translated `domain` with fail-closed rollback on partial
/// DTE update failure.
pub fn attach_domain_locked<D: IommuDmaBuf, const MAX_BOUND: usize>(
    domains: &mut DomainRegistry<MAX_BOUND>,
    write_all: impl FnOnce(u16, Dte) -> Result<()>,
    block_all: impl FnOnce(u16, Dte) -> Result<()>,
    bdf: PciBdf,
    domain: &AmdViDomainState<D>,
    read: bool,
    write: bool,
) -> Result<()> {
    let devid = segment0_devid(bdf)?;
    let dte = domain.dte(read, write)?;
    let blocked = Dte::blocked(PASSTHROUGH_DOMAIN_ID).ok_or(KernelError::InvalidValue)?;
    domains
        .bind(devid, domain.domain_id())
        .map_err(domain_err_to_kernel)?;
    if let Err(e) = write_all(devid, dte) {
        // A partial DTE update may have reached some units, so block the device
        // rather than leaving it half-bound. If blocking fails too, keep the
        // binding so dropping the domain revokes it again or leaks its tables.
        match block_all(devid, blocked) {
            Ok(()) => {
                let _ = domains.unbind(devid, domain.domain_id());
            }
            Err(block_err) => warn!(
                "amd-vi: attach of devid 0x{devid:04x} to domain {} failed ({e:?}) and blocking it failed too ({block_err:?}); keeping it bound",
                domain.domain_id()
            ),
        }
        return Err(e);
    }
    Ok(())
}

/// Returns segment-0 `bdf` from `domain` to passthrough domain `1` and flushes
/// the domain's IOTLB entries.
pub fn detach_to_passthrough_locked<D: IommuDmaBuf, const MAX_BOUND: usize>(
    domains: &mut DomainRegistry<MAX_BOUND>,
    write_all: impl FnOnce(u16, Dte) -> Result<()>,
    invalidate_all: impl FnOnce(u16) -> Result<()>,
    bdf: PciBdf,
    domain: &AmdViDomainState<D>,
) -> Result<()> {
    let devid = segment0_devid(bdf)?;
    if domains.bound_domain(devid) != Some(domain.domain_id()) {
        return Err(KernelError::InvalidValue);
    }
    let dte = Dte::passthrough(PASSTHROUGH_DOMAIN_ID).ok_or(KernelError::InvalidValue)?;
    write_all(devid, dte)?;
    domains
        .unbind(devid, domain.domain_id())
        .map_err(domain_err_to_kernel)?;
    invalidate_all(domain.domain_id())
}

/// Revokes device access to `domain_id`: points every bound device at a blocked
/// DTE, unbinds it, and flushes the domain's IOTLB entries.
pub fn revoke_domain_locked<const MAX_BOUND: usize>(
    domains: &mut DomainRegistry<MAX_BOUND>,
    domain_id: u16,
    mut write_all: impl FnMut(u16, Dte) -> Result<()>,
    invalidate_all: impl FnOnce(u16) -> Result<()>,
) -> Result<()> {
    let blocked = Dte::blocked(PASSTHROUGH_DOMAIN_ID).ok_or(KernelError::InvalidValue)?;
    while let Some(devid) = domains.any_device_of(domain_id) {
        write_all(devid, blocked)?;
        domains
            .unbind(devid, domain_id)
            .map_err(domain_err_to_kernel)?;
    }
    match invalidate_all(domain_id) {
        // Without an active IOMMU no device was ever bound or cached.
        Ok(()) | Err(KernelError::NotSupported) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Drains pending Event Log entries across `units` and returns
/// `(total_events, configuration_error_events)`.
pub fn drain_and_check_events<P: IommuPlatform>(
    units: &mut [AmdViController<P>],
) -> (usize, usize) {
    let mut total = 0usize;
    let mut cfg_errs = 0usize;
    for unit in units.iter_mut() {
        let _ = unit.drain_events();
        total += unit.total_events;
        cfg_errs += unit.config_errors;
    }
    (total, cfg_errs)
}

/// Drains pending Event Log entries and builds an [`AmdViSummary`] snapshot.
pub fn summary_of<P: IommuPlatform>(units: &mut [AmdViController<P>]) -> Option<AmdViSummary> {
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

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use core::cell::RefCell;
    use core::sync::atomic::{AtomicU64, Ordering};

    use libkernel_pci::amd_vi::{CMD_COMPLETION_WAIT, IVHD_TYPE_10, IVHD_TYPE_11, IVHD_TYPE_40};

    use super::*;

    static NEXT_PA: AtomicU64 = AtomicU64::new(0x1000_0000);

    fn alloc_pa(len: usize) -> u64 {
        let aligned = len.next_multiple_of(PAGE_SIZE) as u64;
        NEXT_PA.fetch_add(aligned, Ordering::Relaxed)
    }

    struct MockMemory {
        regions: BTreeMap<u64, Vec<u8>>,
        regs: BTreeMap<usize, u64>,
        auto_complete: bool,
        fail_config_reads: bool,
        cfg_reads: BTreeMap<(PciBdf, u16), u32>,
        bdfs: Vec<PciBdf>,
        spin_limit: usize,
        cmd_ring_pa: u64,
        cmd_ring_bytes: usize,
        event_written: bool,
    }

    impl Default for MockMemory {
        fn default() -> Self {
            let mut regs = BTreeMap::new();
            regs.insert(MMIO_EXT_FEATURES, EFR_IA_SUP);
            Self {
                regions: BTreeMap::new(),
                regs,
                auto_complete: true,
                fail_config_reads: false,
                cfg_reads: BTreeMap::new(),
                bdfs: Vec::new(),
                spin_limit: 8,
                cmd_ring_pa: 0,
                cmd_ring_bytes: 0,
                event_written: false,
            }
        }
    }

    impl MockMemory {
        fn process_cmd_tail(&mut self, new_tail: usize) {
            if !self.auto_complete || self.cmd_ring_bytes == 0 {
                return;
            }
            let mut head = self.regs.get(&MMIO_CMD_HEAD).copied().unwrap_or(0) as usize;
            let len = self.cmd_ring_bytes;
            let mut steps = 0usize;
            while head != new_tail && steps < len / RING_ENTRY_SIZE {
                let entry = {
                    let ring = self
                        .regions
                        .get(&self.cmd_ring_pa)
                        .expect("mock cmd ring exists");
                    let mut buf = [0u8; RING_ENTRY_SIZE];
                    buf.copy_from_slice(&ring[head..head + RING_ENTRY_SIZE]);
                    buf
                };
                let d0 = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
                let d1 = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
                let d2 = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
                let d3 = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]);
                let opcode = (d1 >> 28) as u8;
                if u32::from(opcode) == CMD_COMPLETION_WAIT && (d0 & 0x1) != 0 {
                    let store_pa = (((d1 & 0x000F_FFFF) as u64) << 32) | ((d0 & !0x7u32) as u64);
                    let data = ((d3 as u64) << 32) | (d2 as u64);
                    if let Some(target) = self.regions.get_mut(&store_pa) {
                        target[0..8].copy_from_slice(&data.to_le_bytes());
                    }
                }
                head = ring_advance(head, len);
                steps += 1;
            }
            self.regs.insert(MMIO_CMD_HEAD, head as u64);
        }
    }

    thread_local! {
        static MOCK_MEM: RefCell<MockMemory> = RefCell::new(MockMemory::default());
    }

    fn reset_mock() {
        MOCK_MEM.with(|m| *m.borrow_mut() = MockMemory::default());
    }

    struct OwnedDma {
        pa: u64,
        data: Vec<u8>,
    }

    impl IommuDmaBuf for OwnedDma {
        fn alloc_zeroed(len: usize) -> Result<Self> {
            Ok(Self {
                pa: alloc_pa(len),
                data: vec![0u8; len],
            })
        }

        fn phys_addr(&self) -> u64 {
            self.pa
        }

        fn as_slice(&self) -> &[u8] {
            &self.data
        }

        fn as_mut_slice(&mut self) -> &mut [u8] {
            &mut self.data
        }

        fn read_volatile_u32(&self, offset: usize) -> Result<u32> {
            let b = self
                .data
                .get(offset..offset + 4)
                .ok_or(KernelError::InvalidValue)?;
            Ok(u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
        }

        fn read_volatile_u64(&self, offset: usize) -> Result<u64> {
            let b = self
                .data
                .get(offset..offset + 8)
                .ok_or(KernelError::InvalidValue)?;
            Ok(u64::from_ne_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }

        fn write_volatile_u64(&mut self, offset: usize, val: u64) -> Result<()> {
            let b = self
                .data
                .get_mut(offset..offset + 8)
                .ok_or(KernelError::InvalidValue)?;
            b.copy_from_slice(&val.to_ne_bytes());
            Ok(())
        }
    }

    struct MockMmio;

    impl IommuMmio for MockMmio {
        fn read64(&self, offset: usize) -> u64 {
            MOCK_MEM.with(|m| m.borrow().regs.get(&offset).copied().unwrap_or(0))
        }

        fn write64(&self, offset: usize, val: u64) {
            MOCK_MEM.with(|m| {
                let mut mem = m.borrow_mut();
                if offset == MMIO_CMD_BUF_BASE {
                    mem.cmd_ring_pa = val & PHYS_PAGE_MASK;
                    mem.cmd_ring_bytes = ring_bytes(CMD_LOG2);
                }
                mem.regs.insert(offset, val);
                if offset == MMIO_CMD_TAIL {
                    mem.process_cmd_tail(val as usize);
                }
                if offset == MMIO_STATUS && !mem.event_written {
                    // W1C clears sticky bits.
                    let cur = mem.regs.get(&MMIO_STATUS).copied().unwrap_or(0);
                    mem.regs.insert(MMIO_STATUS, cur & !val);
                }
            });
        }
    }

    /// Standalone owned controller-test DMA buffer synced through `MOCK_MEM` so
    /// hardware `CompletionWait` stores and `as_mut_slice` both work safely.
    struct SyncedDma {
        pa: u64,
        data: Vec<u8>,
    }

    impl IommuDmaBuf for SyncedDma {
        fn alloc_zeroed(len: usize) -> Result<Self> {
            let pa = alloc_pa(len);
            MOCK_MEM.with(|m| {
                m.borrow_mut().regions.insert(pa, vec![0u8; len]);
            });
            Ok(Self {
                pa,
                data: vec![0u8; len],
            })
        }

        fn phys_addr(&self) -> u64 {
            self.pa
        }

        fn as_slice(&self) -> &[u8] {
            &self.data
        }

        fn as_mut_slice(&mut self) -> &mut [u8] {
            &mut self.data
        }

        fn read_volatile_u32(&self, offset: usize) -> Result<u32> {
            MOCK_MEM.with(|m| {
                let mem = m.borrow();
                let buf = mem.regions.get(&self.pa).ok_or(KernelError::Fault)?;
                let b = buf
                    .get(offset..offset + 4)
                    .ok_or(KernelError::InvalidValue)?;
                Ok(u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
            })
        }

        fn read_volatile_u64(&self, offset: usize) -> Result<u64> {
            MOCK_MEM.with(|m| {
                let mem = m.borrow();
                let buf = mem.regions.get(&self.pa).ok_or(KernelError::Fault)?;
                let b = buf
                    .get(offset..offset + 8)
                    .ok_or(KernelError::InvalidValue)?;
                Ok(u64::from_ne_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ]))
            })
        }

        fn write_volatile_u64(&mut self, offset: usize, val: u64) -> Result<()> {
            let b = self
                .data
                .get_mut(offset..offset + 8)
                .ok_or(KernelError::InvalidValue)?;
            b.copy_from_slice(&val.to_ne_bytes());
            MOCK_MEM.with(|m| {
                let mut mem = m.borrow_mut();
                if let Some(buf) = mem.regions.get_mut(&self.pa) {
                    buf[offset..offset + 8].copy_from_slice(&val.to_ne_bytes());
                }
            });
            Ok(())
        }
    }

    struct MockPlatform;

    impl IommuPlatform for MockPlatform {
        type Dma = SyncedDma;
        type Mmio = MockMmio;

        fn map_mmio(_phys: u64, _len: usize) -> Result<Self::Mmio> {
            Ok(MockMmio)
        }

        fn config_read32(bdf: PciBdf, offset: u16) -> u32 {
            MOCK_MEM.with(|m| {
                let mem = m.borrow();
                if mem.fail_config_reads {
                    return u32::MAX;
                }
                mem.cfg_reads.get(&(bdf, offset)).copied().unwrap_or(0)
            })
        }

        fn enumerated_bdfs() -> Vec<PciBdf> {
            MOCK_MEM.with(|m| m.borrow().bdfs.clone())
        }

        fn poll_spin_limit() -> usize {
            MOCK_MEM.with(|m| m.borrow().spin_limit)
        }
    }

    /// Builds a minimal valid IVRS table containing the given IVHD blocks.
    fn build_ivrs(blocks: &[(u8, u16, u16, u64)]) -> Vec<u8> {
        let mut table = vec![0u8; 48];
        table[0..4].copy_from_slice(b"IVRS");
        table[8] = 2; // revision
        table[36..40].copy_from_slice(&0x0020_3000u32.to_le_bytes()); // IVInfo (VA/PA sizes)
        for &(block_type, seg, devid, mmio_base) in blocks {
            let block_len: u16 = match block_type {
                IVHD_TYPE_10 => 24,
                _ => 40,
            };
            let mut blk = vec![0u8; block_len as usize];
            blk[0] = block_type;
            blk[1] = IVHD_FLAG_HT_TUN_EN | IVHD_FLAG_PASS_PW;
            blk[2..4].copy_from_slice(&block_len.to_le_bytes());
            blk[4..6].copy_from_slice(&devid.to_le_bytes());
            blk[6..8].copy_from_slice(&0x40u16.to_le_bytes()); // cap_offset
            blk[8..16].copy_from_slice(&mmio_base.to_le_bytes());
            blk[16..18].copy_from_slice(&seg.to_le_bytes());
            table.extend_from_slice(&blk);
        }
        let total = table.len() as u32;
        table[4..8].copy_from_slice(&total.to_le_bytes());
        let sum = table.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        table[9] = 0u8.wrapping_sub(sum);
        table
    }

    #[test]
    fn select_ivhd_deduplicates_and_prefers_newer_types() {
        let ivrs = build_ivrs(&[
            (IVHD_TYPE_10, 0, 0x0002, 0xFED8_0000),
            (IVHD_TYPE_40, 0, 0x0002, 0xFED8_4000),
            (IVHD_TYPE_11, 0, 0x0002, 0xFED8_8000),
            (IVHD_TYPE_10, 1, 0x0002, 0xFED9_0000),
        ]);
        let units = select_ivhd_units(&ivrs).expect("valid IVRS");
        assert_eq!(units.len(), 2);
        assert_eq!(units[0].block_type, IVHD_TYPE_40);
        assert_eq!(units[0].mmio_base, 0xFED8_4000);
        assert_eq!(units[1].pci_segment, 1);

        assert!(select_ivhd_units(b"BAD").is_none());
        let empty = build_ivrs(&[]);
        assert!(select_ivhd_units(&empty).is_none());
    }

    #[test]
    fn resolve_mmio_base_uses_ivhd_or_pci_cap_fallback() {
        reset_mock();
        let ivrs = build_ivrs(&[(IVHD_TYPE_10, 0, 0x0002, 0xFED8_1234)]);
        let units = select_ivhd_units(&ivrs).expect("valid IVRS");
        assert_eq!(
            resolve_mmio_base::<MockPlatform>(&units[0]),
            Some(0xFED8_0000)
        );

        let ivrs_zero = build_ivrs(&[(IVHD_TYPE_10, 0, 0x0002, 0)]);
        let zero_units = select_ivhd_units(&ivrs_zero).expect("valid IVRS");
        assert_eq!(resolve_mmio_base::<MockPlatform>(&zero_units[0]), None);

        let bdf = PciBdf {
            segment: 0,
            bus: 0,
            device: 0,
            function: 2,
        };
        MOCK_MEM.with(|m| {
            let mut mem = m.borrow_mut();
            mem.cfg_reads.insert((bdf, 0x44), 0xFED8_4001);
            mem.cfg_reads.insert((bdf, 0x48), 0x0000_0000);
        });
        assert_eq!(
            resolve_mmio_base::<MockPlatform>(&zero_units[0]),
            Some(0xFED8_4000)
        );
    }

    #[test]
    fn domain_state_maps_reuses_and_unmaps_4k_pages() {
        let mut domains = DomainRegistry::<4>::new();
        let mut dom = AmdViDomainState::<OwnedDma>::new(&mut domains).expect("alloc domain");
        assert_eq!(dom.domain_id(), 2);

        let iova1 = 0x0010_0000_0000u64;
        let iova2 = iova1 + PAGE_SIZE as u64;
        let pa1 = 0x0000_0002_0000_0000u64;
        let pa2 = 0x0000_0002_0000_1000u64;

        // Invalid alignments / bounds fail closed.
        assert_eq!(
            dom.map_4k(iova1 + 1, pa1, true, true),
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            dom.map_4k(IOVA_LIMIT_4LEVEL, pa1, true, true),
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            dom.map_4k(iova1, pa1 + 8, true, true),
            Err(KernelError::InvalidValue)
        );
        assert_eq!(dom.unmap_4k(iova1 + 4), Err(KernelError::InvalidValue));
        assert_eq!(dom.unmap_4k(iova1), Ok(false));

        dom.map_4k(iova1, pa1, true, true).expect("map 1");
        assert_eq!(dom.tables.len(), 4); // L4 + L3 + L2 + L1
        dom.map_4k(iova2, pa2, true, false).expect("map 2");
        assert_eq!(dom.tables.len(), 4); // reuses all intermediate tables

        assert_eq!(dom.unmap_4k(iova1), Ok(true));
        assert_eq!(dom.unmap_4k(iova1), Ok(false));
        assert_eq!(dom.unmap_4k(iova2), Ok(true));
        let dte = dom.dte(true, true).expect("translated dte");
        assert!(dte.to_le_bytes().iter().any(|&b| b != 0));
    }

    #[test]
    fn attach_detach_revoke_and_rollback_invariants() {
        let mut domains = DomainRegistry::<4>::new();
        let dom_a = AmdViDomainState::<OwnedDma>::new(&mut domains).expect("dom A");
        let dom_b = AmdViDomainState::<OwnedDma>::new(&mut domains).expect("dom B");
        let bdf = PciBdf {
            segment: 0,
            bus: 1,
            device: 0,
            function: 0,
        };
        let remote_bdf = PciBdf {
            segment: 1,
            bus: 0,
            device: 0,
            function: 0,
        };

        assert_eq!(
            attach_domain_locked(
                &mut domains,
                |_, _| Ok(()),
                |_, _| Ok(()),
                remote_bdf,
                &dom_a,
                true,
                true,
            ),
            Err(KernelError::NotSupported)
        );
        let devid = segment0_devid(bdf).expect("seg 0 devid");
        let dte_a = dom_a.dte(true, true).expect("dte A");
        let blocked = Dte::blocked(PASSTHROUGH_DOMAIN_ID).expect("blocked dte");

        // Partial attach failure where blocking succeeds unbinds cleanly.
        assert_eq!(domains.bound_domain(devid), None);
        let res = attach_domain_locked(
            &mut domains,
            |_, _| Err(KernelError::Fault),
            |_, d| {
                assert_eq!(d, blocked);
                Ok(())
            },
            bdf,
            &dom_a,
            true,
            true,
        );
        assert_eq!(res, Err(KernelError::Fault));
        assert_eq!(domains.bound_domain(devid), None);

        // Partial attach failure where blocking ALSO fails keeps the binding.
        let res = attach_domain_locked(
            &mut domains,
            |_, _| Err(KernelError::Fault),
            |_, _| Err(KernelError::TimedOut),
            bdf,
            &dom_a,
            true,
            true,
        );
        assert_eq!(res, Err(KernelError::Fault));
        assert_eq!(domains.bound_domain(devid), Some(dom_a.domain_id()));

        // Double bind to another domain fails with InUse.
        assert_eq!(
            attach_domain_locked(
                &mut domains,
                |_, _| Ok(()),
                |_, _| Ok(()),
                bdf,
                &dom_b,
                true,
                true,
            ),
            Err(KernelError::InUse)
        );

        // Detach restores passthrough DTE and invalidates domain IOTLB.
        let mut flushed = None;
        let mut detached_dte = None;
        assert_eq!(
            detach_to_passthrough_locked(
                &mut domains,
                |_, d| {
                    detached_dte = Some(d);
                    Ok(())
                },
                |id| {
                    flushed = Some(id);
                    Ok(())
                },
                bdf,
                &dom_a,
            ),
            Ok(())
        );
        assert_eq!(detached_dte, Dte::passthrough(PASSTHROUGH_DOMAIN_ID));
        assert_eq!(flushed, Some(dom_a.domain_id()));
        assert_eq!(domains.bound_domain(devid), None);

        // Re-bind then revoke writes blocked DTE and unbinds.
        assert_eq!(
            attach_domain_locked(
                &mut domains,
                |_, d| {
                    assert_eq!(d, dte_a);
                    Ok(())
                },
                |_, _| Ok(()),
                bdf,
                &dom_a,
                true,
                true,
            ),
            Ok(())
        );
        let mut revoked_dte = None;
        let mut revoked_id = None;
        assert_eq!(
            revoke_domain_locked(
                &mut domains,
                dom_a.domain_id(),
                |_, d| {
                    revoked_dte = Some(d);
                    Ok(())
                },
                |id| {
                    revoked_id = Some(id);
                    Ok(())
                },
            ),
            Ok(())
        );
        assert_eq!(revoked_dte, Some(blocked));
        assert_eq!(revoked_id, Some(dom_a.domain_id()));
        assert_eq!(domains.bound_domain(devid), None);
    }

    #[test]
    fn controller_dte_timeout_and_event_drain() {
        reset_mock();
        MOCK_MEM.with(|m| {
            let mut mem = m.borrow_mut();
            mem.auto_complete = false;
            mem.spin_limit = 2;
        });

        let dev_table = SyncedDma::alloc_zeroed(4 * DTE_SIZE).expect("dte table");
        let cmd_buf = SyncedDma::alloc_zeroed(ring_bytes(CMD_LOG2)).expect("cmd buf");
        let evt_log = SyncedDma::alloc_zeroed(ring_bytes(EVT_LOG2)).expect("evt log");
        let completion_buf = SyncedDma::alloc_zeroed(PAGE_SIZE).expect("completion");

        let mut ctrl = AmdViController::<MockPlatform> {
            iommu_devid: 0x0002,
            pci_segment: 0,
            mmio: MockMmio,
            efr: EFR_IA_SUP,
            dev_table,
            dev_table_entries: 4,
            cmd_buf,
            cmd_tail: 0,
            evt_log,
            evt_head: 0,
            completion_buf,
            completion_seq: 0,
            total_events: 0,
            config_errors: 0,
        };

        // Writing an out-of-bounds devid fails closed.
        let pt = Dte::passthrough(PASSTHROUGH_DOMAIN_ID).expect("pt dte");
        assert_eq!(ctrl.write_dte(4, pt), Err(KernelError::InvalidValue));
        assert_eq!(ctrl.read_dte(4), Err(KernelError::InvalidValue));

        // Without auto-completion, submit_and_wait times out deterministically.
        assert_eq!(ctrl.write_dte(1, pt), Err(KernelError::TimedOut));
        assert_eq!(ctrl.read_dte(1), Ok(pt));
        assert_eq!(ctrl.completion_seq(), 1);

        // Inject one IllegalDevTableEntry event (type=0x1, config error) into evt_log.
        let evt_pa = ctrl.evt_log.phys_addr();
        MOCK_MEM.with(|m| {
            let mut mem = m.borrow_mut();
            let buf = mem.regions.get_mut(&evt_pa).expect("evt log backing");
            buf[0..4].copy_from_slice(&0x0000_0102u32.to_le_bytes()); // devid=0x0102
            buf[4..8].copy_from_slice(&(1u32 << 28).to_le_bytes()); // event code 1
            mem.regs.insert(MMIO_EVT_TAIL, RING_ENTRY_SIZE as u64);
            mem.regs
                .insert(MMIO_STATUS, STATUS_EVT_OVERFLOW | STATUS_EVT_LOG_INT);
        });
        let drained = ctrl.drain_events();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].devid, 0x0102);
        assert_eq!(ctrl.total_events(), 1);
        assert_eq!(ctrl.config_errors(), 1);
        assert_eq!(
            MOCK_MEM.with(|m| m.borrow().regs.get(&MMIO_EVT_HEAD).copied().unwrap_or(0)),
            RING_ENTRY_SIZE as u64
        );
        assert_eq!(
            MOCK_MEM.with(|m| m.borrow().regs.get(&MMIO_STATUS).copied().unwrap_or(0)),
            0
        );

        let summary = summary_of(core::slice::from_mut(&mut ctrl)).expect("summary");
        assert_eq!(
            summary,
            AmdViSummary {
                unit_count: 1,
                dev_table_entries: 4,
                cmd_completions: 1,
                total_events: 1,
                config_errors: 1,
            }
        );
    }

    #[test]
    fn domain_error_mapping_covers_all_variants() {
        assert_eq!(
            domain_err_to_kernel(DomainError::Exhausted),
            KernelError::NoMemory
        );
        assert_eq!(
            domain_err_to_kernel(DomainError::BindingTableFull),
            KernelError::NoMemory
        );
        assert_eq!(
            domain_err_to_kernel(DomainError::UnknownDomain(7)),
            KernelError::InvalidValue
        );
        assert_eq!(
            domain_err_to_kernel(DomainError::NotBound(3)),
            KernelError::InvalidValue
        );
        assert_eq!(
            domain_err_to_kernel(DomainError::DeviceBound {
                devid: 1,
                domain: 2
            }),
            KernelError::InUse
        );
        assert_eq!(
            domain_err_to_kernel(DomainError::DomainBusy {
                domain: 2,
                attached: 1
            }),
            KernelError::InUse
        );
    }
}
