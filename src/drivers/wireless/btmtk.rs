#![forbid(unsafe_code)]
#![allow(dead_code)]

//! MediaTek USB Bluetooth (`0e8d:0717`, `btmtk`) controller scaffold.
//!
//! Built entirely without `unsafe` on top of [`libkernel_wireless::btmtk`].
//! Tracks discovered MT7925 Bluetooth combo controllers, enforces quirk lookup
//! and `rfkill` gating before patch downloads or WMT-over-HCI transitions, and
//! stays dormant when no matching USB device is registered.

use alloc::{sync::Arc, vec::Vec};

use libkernel::error::{KernelError, Result};
use libkernel_wireless::{
    BtMtkQuirks, EffectiveRadioState, HciError, HciEvent, PatchPhase, PatchStateMachine, RadioKind,
    WmtEvent, lookup_btmtk_quirks,
};
use log::{debug, info};

use crate::{drivers::wireless, sync::SpinLock};

static BTMTK_CONTROLLERS: SpinLock<Vec<Arc<SpinLock<BtMtkController>>>> = SpinLock::new(Vec::new());

/// Read-only snapshot of a registered MediaTek `btmtk` USB Bluetooth adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtMtkInfo {
    pub vendor: u16,
    pub product: u16,
    pub bus_addr: u8,
    pub quirks: BtMtkQuirks,
    pub phase: PatchPhase,
    pub rfkill_state: EffectiveRadioState,
}

/// Registered MediaTek USB Bluetooth controller state machine.
pub struct BtMtkController {
    pub vendor: u16,
    pub product: u16,
    pub bus_addr: u8,
    pub quirks: BtMtkQuirks,
    patch: PatchStateMachine,
}

fn map_hci_error(err: HciError) -> KernelError {
    match err {
        HciError::BufferTooSmall => KernelError::NoSpace,
        HciError::BufferTooShort
        | HciError::InvalidPacketType
        | HciError::InvalidLength
        | HciError::InvalidWmtEvent
        | HciError::InvalidState
        | HciError::InvalidChunkSize
        | HciError::SequenceMismatch
        | HciError::SizeOverflow => KernelError::InvalidValue,
    }
}

impl BtMtkController {
    /// Creates a new controller handle if `(vendor, product)` matches the
    /// known `btmtk` quirk table.
    pub fn new(vendor: u16, product: u16, bus_addr: u8) -> Result<Self> {
        let quirks = lookup_btmtk_quirks(vendor, product).ok_or(KernelError::NotSupported)?;
        Ok(Self {
            vendor,
            product,
            bus_addr,
            quirks,
            patch: PatchStateMachine::new(),
        })
    }

    /// Begins querying the ROM/patch version (rejected when Bluetooth is blocked).
    pub fn begin_query_version(&mut self) -> Result<()> {
        if !wireless::is_tx_allowed(RadioKind::Bluetooth) {
            return Err(KernelError::NotPermitted);
        }
        self.patch.begin_query_version().map_err(map_hci_error)
    }

    /// Starts streaming an externally supplied Bluetooth firmware patch image.
    pub fn begin_patch_download(&mut self, total_bytes: u32) -> Result<()> {
        if !wireless::is_tx_allowed(RadioKind::Bluetooth) {
            self.enforce_rfkill_block();
            return Err(KernelError::NotPermitted);
        }
        self.patch
            .begin_download(total_bytes)
            .map_err(map_hci_error)
    }

    /// Records one transmitted WMT-over-HCI patch chunk, enforcing bounds and
    /// monotonic chunk sequence numbers.
    pub fn push_patch_chunk(&mut self, seq: u16, chunk_len: usize) -> Result<()> {
        if !wireless::is_tx_allowed(RadioKind::Bluetooth) {
            self.enforce_rfkill_block();
            return Err(KernelError::NotPermitted);
        }
        self.patch.push_chunk(seq, chunk_len).map_err(map_hci_error)
    }

    /// Activates the uploaded patch once all expected bytes are sent.
    pub fn activate_patch(&mut self) -> Result<()> {
        if !wireless::is_tx_allowed(RadioKind::Bluetooth) {
            self.enforce_rfkill_block();
            return Err(KernelError::NotPermitted);
        }
        self.patch.activate_patch().map_err(map_hci_error)
    }

    /// Advances `Activating -> FuncOn -> Ready` after a successful WMT response.
    pub fn handle_wmt_event(&mut self, event: &HciEvent, params: &[u8]) -> Result<WmtEvent> {
        if !wireless::is_tx_allowed(RadioKind::Bluetooth) {
            self.enforce_rfkill_block();
            return Err(KernelError::NotPermitted);
        }
        let wmt = WmtEvent::parse(event, params).map_err(map_hci_error)?;
        if wmt.status != 0 {
            self.patch.mark_failed();
            return Err(KernelError::InvalidValue);
        }
        match self.patch.phase() {
            PatchPhase::Activating => self.patch.begin_func_on().map_err(map_hci_error)?,
            PatchPhase::FuncOn => self.patch.mark_ready().map_err(map_hci_error)?,
            _ => {}
        }
        Ok(wmt)
    }

    /// Resets the patch state machine back to `Idle` when Bluetooth is blocked.
    pub fn enforce_rfkill_block(&mut self) {
        self.patch.reset();
    }

    /// Returns a read-only snapshot of this controller.
    pub fn snapshot(&self) -> BtMtkInfo {
        BtMtkInfo {
            vendor: self.vendor,
            product: self.product,
            bus_addr: self.bus_addr,
            quirks: self.quirks,
            phase: self.patch.phase(),
            rfkill_state: wireless::rfkill_effective(RadioKind::Bluetooth),
        }
    }
}

/// Registers a USB Bluetooth device matching the `btmtk` quirk table.
pub fn register_usb_btmtk(
    vendor: u16,
    product: u16,
    bus_addr: u8,
) -> Result<Arc<SpinLock<BtMtkController>>> {
    let ctrl = Arc::new(SpinLock::new(BtMtkController::new(
        vendor, product, bus_addr,
    )?));
    let mut list = BTMTK_CONTROLLERS.lock_save_irq();
    if let Some(existing) = list.iter().find(|c| {
        let g = c.lock_save_irq();
        g.vendor == vendor && g.product == product && g.bus_addr == bus_addr
    }) {
        return Ok(existing.clone());
    }
    list.push(ctrl.clone());
    let rfkill_state = wireless::rfkill_effective(RadioKind::Bluetooth);
    info!(
        "btmtk: registered {vendor:04x}:{product:04x} bus_addr={bus_addr} rfkill={rfkill_state:?} phase=Idle"
    );
    Ok(ctrl)
}

/// Returns the number of registered `btmtk` controllers (stays dormant when `0`).
pub fn probe_usb_btmtk() -> usize {
    let count = BTMTK_CONTROLLERS.lock_save_irq().len();
    if count == 0 {
        debug!("btmtk: no 0e8d:0717 USB Bluetooth controller registered; staying dormant");
    }
    count
}

/// Returns snapshots of all registered `btmtk` controllers.
pub fn controllers() -> Vec<BtMtkInfo> {
    let list: Vec<_> = BTMTK_CONTROLLERS.lock_save_irq().iter().cloned().collect();
    list.into_iter()
        .map(|c| c.lock_save_irq().snapshot())
        .collect()
}

/// Resets all registered `btmtk` patch state machines when Bluetooth is blocked.
pub fn enforce_bt_rfkill_block() {
    let list: Vec<_> = BTMTK_CONTROLLERS.lock_save_irq().iter().cloned().collect();
    for ctrl in list {
        ctrl.lock_save_irq().enforce_rfkill_block();
    }
}
