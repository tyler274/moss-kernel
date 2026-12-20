#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]

//! Wireless radio subsystem (`M6.8f`) — pure-safe kernel integration layer over
//! [`libkernel_wireless`].
//!
//! Coordinates MediaTek `MT7925` Wi-Fi 7 (`14c3:0717`), `btmtk` USB Bluetooth
//! (`0e8d:0717`), and the unified fail-closed `rfkill` lattice (both radios
//! default to soft-blocked until explicitly unblocked, and hardware blocks
//! strictly dominate software toggles).

pub mod btmtk;
pub mod mt7925;
pub mod rfkill_dev;

pub use libkernel_wireless::*;

use crate::sync::SpinLock;

/// Unified global `rfkill` kill-switch controller.
///
/// Lock ordering: `RFKILL` is strictly a leaf lock. Never call into `mt7925` or
/// `btmtk` while holding `RFKILL`; drop it first before enforcing teardowns so
/// device locks may safely query [`is_tx_allowed`] without lock inversion.
static RFKILL: SpinLock<RfkillController> = SpinLock::new(RfkillController::new());

/// Returns the raw `(soft_blocked, hard_blocked)` kill-switch state for `kind`.
pub fn rfkill_state(kind: RadioKind) -> KillSwitchState {
    RFKILL.lock_save_irq().state(kind)
}

/// Returns the effective lattice state for `kind`.
pub fn rfkill_effective(kind: RadioKind) -> EffectiveRadioState {
    RFKILL.lock_save_irq().effective(kind)
}

/// Returns `true` iff neither soft nor hard kill switch blocks `kind`.
pub fn is_tx_allowed(kind: RadioKind) -> bool {
    RFKILL.lock_save_irq().is_tx_allowed(kind)
}

/// Total number of `rfkill` state transitions observed since boot.
pub fn rfkill_transitions() -> u64 {
    RFKILL.lock_save_irq().transitions()
}

/// Returns the initial `Add` snapshot events for Wi-Fi and Bluetooth.
pub fn rfkill_snapshot_events() -> [RfkillEvent; 2] {
    RFKILL.lock_save_irq().snapshot_events()
}

/// Updates the software kill switch for `kind`.
///
/// If the resulting effective state blocks transmission, the matching radio
/// controller is immediately torn down to its fail-closed idle/down state.
pub fn set_soft_block(kind: RadioKind, blocked: bool) -> EffectiveRadioState {
    let (eff, ev) = {
        let mut ctrl = RFKILL.lock_save_irq();
        let before = ctrl.transitions();
        let eff = ctrl.set_soft_block(kind, blocked);
        let ev = (ctrl.transitions() != before).then(|| ctrl.event_for(kind, RfkillOp::Change));
        (eff, ev)
    };
    if let Some(ev) = ev {
        rfkill_dev::record_rfkill_event(ev);
    }
    if eff != EffectiveRadioState::Unblocked {
        enforce_block_for(kind);
    }
    eff
}

/// Updates the hardware kill switch for `kind`.
///
/// Hardware blocks dominate software toggles; asserting a hardware block
/// immediately tears down the matching radio controller.
pub fn set_hard_block(kind: RadioKind, blocked: bool) -> EffectiveRadioState {
    let (eff, ev) = {
        let mut ctrl = RFKILL.lock_save_irq();
        let before = ctrl.transitions();
        let eff = ctrl.set_hard_block(kind, blocked);
        let ev = (ctrl.transitions() != before).then(|| ctrl.event_for(kind, RfkillOp::Change));
        (eff, ev)
    };
    if let Some(ev) = ev {
        rfkill_dev::record_rfkill_event(ev);
    }
    if eff != EffectiveRadioState::Unblocked {
        enforce_block_for(kind);
    }
    eff
}

/// Toggles the software kill switch for `kind`.
///
/// Hard-blocked state still dominates the returned effective state.
pub fn toggle_soft_block(kind: RadioKind) -> EffectiveRadioState {
    let (eff, ev) = {
        let mut ctrl = RFKILL.lock_save_irq();
        let before = ctrl.transitions();
        let eff = ctrl.toggle_soft_block(kind);
        let ev = (ctrl.transitions() != before).then(|| ctrl.event_for(kind, RfkillOp::Change));
        (eff, ev)
    };
    if let Some(ev) = ev {
        rfkill_dev::record_rfkill_event(ev);
    }
    if eff != EffectiveRadioState::Unblocked {
        enforce_block_for(kind);
    }
    eff
}

/// Applies the same software kill-switch state to both Wi-Fi and Bluetooth.
pub fn set_all_soft_block(blocked: bool) {
    let (wifi_eff, bt_eff, wifi_ev, bt_ev) = {
        let mut ctrl = RFKILL.lock_save_irq();
        let w_before = ctrl.state(RadioKind::Wifi);
        let b_before = ctrl.state(RadioKind::Bluetooth);
        ctrl.set_all_soft_block(blocked);
        let wifi_ev = (ctrl.state(RadioKind::Wifi) != w_before)
            .then(|| ctrl.event_for(RadioKind::Wifi, RfkillOp::Change));
        let bt_ev = (ctrl.state(RadioKind::Bluetooth) != b_before)
            .then(|| ctrl.event_for(RadioKind::Bluetooth, RfkillOp::Change));
        (
            ctrl.effective(RadioKind::Wifi),
            ctrl.effective(RadioKind::Bluetooth),
            wifi_ev,
            bt_ev,
        )
    };
    if let Some(ev) = wifi_ev {
        rfkill_dev::record_rfkill_event(ev);
    }
    if let Some(ev) = bt_ev {
        rfkill_dev::record_rfkill_event(ev);
    }
    if wifi_eff != EffectiveRadioState::Unblocked {
        mt7925::enforce_wifi_rfkill_block();
    }
    if bt_eff != EffectiveRadioState::Unblocked {
        btmtk::enforce_bt_rfkill_block();
    }
}

/// Applies a validated `/dev/rfkill` userspace write event (soft-block only).
pub fn apply_rfkill_write_event(event: &RfkillEvent) -> Result<(), RfkillError> {
    let (wifi_blocked, bt_blocked, wifi_ev, bt_ev) = {
        let mut ctrl = RFKILL.lock_save_irq();
        let w_before = ctrl.state(RadioKind::Wifi);
        let b_before = ctrl.state(RadioKind::Bluetooth);
        let (wb, bb) = ctrl.apply_write_event(event)?;
        let wifi_ev = (ctrl.state(RadioKind::Wifi) != w_before)
            .then(|| ctrl.event_for(RadioKind::Wifi, RfkillOp::Change));
        let bt_ev = (ctrl.state(RadioKind::Bluetooth) != b_before)
            .then(|| ctrl.event_for(RadioKind::Bluetooth, RfkillOp::Change));
        (wb, bb, wifi_ev, bt_ev)
    };
    if let Some(ev) = wifi_ev {
        rfkill_dev::record_rfkill_event(ev);
    }
    if let Some(ev) = bt_ev {
        rfkill_dev::record_rfkill_event(ev);
    }
    if wifi_blocked {
        mt7925::enforce_wifi_rfkill_block();
    }
    if bt_blocked {
        btmtk::enforce_bt_rfkill_block();
    }
    Ok(())
}

fn enforce_block_for(kind: RadioKind) {
    match kind {
        RadioKind::Wifi => mt7925::enforce_wifi_rfkill_block(),
        RadioKind::Bluetooth => btmtk::enforce_bt_rfkill_block(),
    }
}

/// Probes wireless controllers (PCIe `MT7925` Wi-Fi 7 and USB `btmtk`
/// Bluetooth), returning `(wifi_attached, bt_registered)`.
///
/// Gracefully dormant when no matching hardware is attached.
pub fn probe_wireless() -> (usize, usize) {
    let wifi = mt7925::probe_pci_mt7925();
    let bt = btmtk::probe_usb_btmtk();
    (wifi, bt)
}
