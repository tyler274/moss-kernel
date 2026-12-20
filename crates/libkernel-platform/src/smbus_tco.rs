//! Pure-safe AMD FCH SMBus (`1022:790b` `i2c_piix4`) transaction/PEC codec and
//! `sp5100_tco` watchdog register/state machine.

/// AMD FCH SMBus PCI vendor ID.
pub const AMD_SMBUS_VENDOR_ID: u16 = 0x1022;
/// AMD FCH SMBus PCI device ID (`i2c_piix4`).
pub const AMD_FCH_SMBUS_DEVICE_ID: u16 = 0x790b;

/// SMBus Host Status register offset.
pub const SMBHSTSTS: usize = 0x00;
/// SMBus Host Control register offset.
pub const SMBHSTCNT: usize = 0x02;
/// SMBus Host Command register offset.
pub const SMBHSTCMD: usize = 0x03;
/// SMBus Host Address register offset (`(addr << 1) | rw`).
pub const SMBHSTADD: usize = 0x04;
/// SMBus Host Data 0 register offset.
pub const SMBHSTDAT0: usize = 0x05;
/// SMBus Host Data 1 register offset.
pub const SMBHSTDAT1: usize = 0x06;
/// SMBus Block Data register offset.
pub const SMBBLKDAT: usize = 0x07;

/// `SMBHSTSTS`: Host busy.
pub const SMB_STS_HOST_BUSY: u8 = 0x01;
/// `SMBHSTSTS`: Transaction complete interrupt flag.
pub const SMB_STS_INTR: u8 = 0x02;
/// `SMBHSTSTS`: Device error.
pub const SMB_STS_DEV_ERR: u8 = 0x04;
/// `SMBHSTSTS`: Bus collision/arbitration error.
pub const SMB_STS_BUS_ERR: u8 = 0x08;
/// `SMBHSTSTS`: Transaction failed (kill/timeout).
pub const SMB_STS_FAILED: u8 = 0x10;
/// `SMBHSTSTS`: Write-1-to-clear mask for all status flags.
pub const SMB_STS_CLEAR_MASK: u8 = 0x1E;

/// `SMBHSTCNT`: Enable interrupt.
pub const SMB_CNT_INTREN: u8 = 0x01;
/// `SMBHSTCNT`: Kill current transaction.
pub const SMB_CNT_KILL: u8 = 0x02;
/// `SMBHSTCNT`: Start transaction.
pub const SMB_CNT_START: u8 = 0x40;
/// `SMBHSTCNT`: Enable PEC (Packet Error Checking).
pub const SMB_CNT_PEC_EN: u8 = 0x80;

/// Maximum SMBus block transfer length per SMBus 2.0 spec (32 bytes).
pub const SMBUS_MAX_BLOCK_LEN: usize = 32;

/// SMBus protocol selector (`SMBHSTCNT[4:2]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmbusProtocol {
    /// Quick command (address + R/W bit only).
    Quick,
    /// Single byte read/write.
    Byte,
    /// Command + byte data.
    ByteData,
    /// Command + 16-bit word data.
    WordData,
    /// Command + block data (`1..=32` bytes).
    BlockData,
}

impl SmbusProtocol {
    /// Encodes the `SMBHSTCNT[4:2]` protocol code.
    #[inline]
    pub const fn to_cnt_bits(self) -> u8 {
        match self {
            Self::Quick => 0x00,
            Self::Byte => 0x04,
            Self::ByteData => 0x08,
            Self::WordData => 0x0C,
            Self::BlockData => 0x14,
        }
    }
}

/// Error returned by SMBus transaction builders or status decoders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmbusError {
    /// 7-bit SMBus target address exceeds `0x7F`.
    InvalidAddress,
    /// Block transfer length is zero or exceeds 32 bytes.
    InvalidBlockLength,
    /// Target device did not acknowledge or signaled `DEV_ERR`.
    DeviceError,
    /// Bus collision (`BUS_ERR`).
    BusError,
    /// Transaction aborted (`FAILED`).
    Failed,
    /// PEC CRC-8 mismatch.
    PecMismatch,
}

/// Prepared SMBus register values for issuing a transaction on `i2c_piix4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmbusTransaction {
    /// `SMBHSTADD` value (`(addr7 << 1) | read`).
    pub host_add: u8,
    /// `SMBHSTCMD` command byte.
    pub host_cmd: u8,
    /// `SMBHSTCNT` control byte (including `START` and optional `PEC_EN`).
    pub host_cnt: u8,
    /// `SMBHSTDAT0` payload byte.
    pub data0: u8,
    /// `SMBHSTDAT1` payload byte.
    pub data1: u8,
}

impl SmbusTransaction {
    /// Builds a `ByteData` read or write transaction.
    pub const fn byte_data(
        addr7: u8,
        read: bool,
        cmd: u8,
        value: u8,
        use_pec: bool,
    ) -> Result<Self, SmbusError> {
        if addr7 > 0x7F {
            return Err(SmbusError::InvalidAddress);
        }
        let host_add = (addr7 << 1) | if read { 1 } else { 0 };
        let pec = if use_pec { SMB_CNT_PEC_EN } else { 0 };
        Ok(Self {
            host_add,
            host_cmd: cmd,
            host_cnt: SmbusProtocol::ByteData.to_cnt_bits() | SMB_CNT_START | pec,
            data0: if read { 0 } else { value },
            data1: 0,
        })
    }

    /// Builds a `WordData` read or write transaction (little-endian word).
    pub const fn word_data(
        addr7: u8,
        read: bool,
        cmd: u8,
        value: u16,
        use_pec: bool,
    ) -> Result<Self, SmbusError> {
        if addr7 > 0x7F {
            return Err(SmbusError::InvalidAddress);
        }
        let host_add = (addr7 << 1) | if read { 1 } else { 0 };
        let pec = if use_pec { SMB_CNT_PEC_EN } else { 0 };
        let b = value.to_le_bytes();
        Ok(Self {
            host_add,
            host_cmd: cmd,
            host_cnt: SmbusProtocol::WordData.to_cnt_bits() | SMB_CNT_START | pec,
            data0: if read { 0 } else { b[0] },
            data1: if read { 0 } else { b[1] },
        })
    }

    /// Builds a `BlockData` read or write transaction (`1..=32` bytes).
    pub const fn block_data(
        addr7: u8,
        read: bool,
        cmd: u8,
        len: usize,
        use_pec: bool,
    ) -> Result<Self, SmbusError> {
        if addr7 > 0x7F {
            return Err(SmbusError::InvalidAddress);
        }
        if len == 0 || len > SMBUS_MAX_BLOCK_LEN {
            return Err(SmbusError::InvalidBlockLength);
        }
        let host_add = (addr7 << 1) | if read { 1 } else { 0 };
        let pec = if use_pec { SMB_CNT_PEC_EN } else { 0 };
        Ok(Self {
            host_add,
            host_cmd: cmd,
            host_cnt: SmbusProtocol::BlockData.to_cnt_bits() | SMB_CNT_START | pec,
            data0: len as u8,
            data1: 0,
        })
    }
}

/// Evaluates an `SMBHSTSTS` register snapshot after polling.
///
/// Returns `Ok(true)` when completed cleanly, `Ok(false)` while still busy.
#[inline]
pub const fn decode_smbus_status(sts: u8) -> Result<bool, SmbusError> {
    if (sts & SMB_STS_HOST_BUSY) != 0 {
        return Ok(false);
    }
    if (sts & SMB_STS_FAILED) != 0 {
        return Err(SmbusError::Failed);
    }
    if (sts & SMB_STS_BUS_ERR) != 0 {
        return Err(SmbusError::BusError);
    }
    if (sts & SMB_STS_DEV_ERR) != 0 {
        return Err(SmbusError::DeviceError);
    }
    if (sts & SMB_STS_INTR) != 0 {
        return Ok(true);
    }
    Ok(false)
}

/// Computes SMBus PEC CRC-8 (polynomial `x^8 + x^2 + x + 1`, `0x07`).
pub const fn smbus_pec_crc8(bytes: &[u8]) -> u8 {
    let mut crc = 0u8;
    let mut i = 0;
    while i < bytes.len() {
        crc ^= bytes[i];
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x07;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    crc
}

// ---------------------------------------------------------------------------
// AMD `sp5100_tco` Watchdog Timer
// ---------------------------------------------------------------------------

/// `sp5100_tco` MMIO offset: Watchdog Control (`u32`).
pub const SP5100_WDT_CONTROL: usize = 0x00;
/// `sp5100_tco` MMIO offset: Watchdog Count (`u32`).
pub const SP5100_WDT_COUNT: usize = 0x04;

/// `WDT_CONTROL`: Run/Stop enable bit (`1` = running).
pub const SP5100_WDT_RUN_STOP: u32 = 1 << 0;
/// `WDT_CONTROL`: Watchdog fired on previous boot (`1` = fired).
pub const SP5100_WDT_FIRED: u32 = 1 << 1;
/// `WDT_CONTROL`: Action bit (`0` = system reset, `1` = no action).
pub const SP5100_WDT_ACTION_NO_RESET: u32 = 1 << 2;
/// `WDT_CONTROL`: Watchdog disabled by strap/BIOS.
pub const SP5100_WDT_DISABLED: u32 = 1 << 3;
/// `WDT_CONTROL`: Trigger / pet watchdog reload.
pub const SP5100_WDT_TRIGGER: u32 = 1 << 7;

/// Minimum allowed watchdog timeout (seconds).
pub const SP5100_MIN_TIMEOUT_SECS: u32 = 1;
/// Maximum allowed watchdog timeout (seconds, 16-bit counter at 1 Hz).
pub const SP5100_MAX_TIMEOUT_SECS: u32 = 0xFFFF;

/// Error returned by `sp5100_tco` state machine operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcoError {
    /// Hardware disabled the watchdog (`WDT_DISABLED`).
    HardwareDisabled,
    /// Requested timeout is outside `1..=65535` seconds.
    InvalidTimeout,
    /// Cannot ping or trigger while stopped.
    NotRunning,
}

/// Pure-safe `sp5100_tco` watchdog timer state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sp5100Watchdog {
    running: bool,
    disabled_by_hw: bool,
    reset_on_expire: bool,
    boot_fired: bool,
    timeout_secs: u32,
    remaining_secs: u32,
    ping_count: u64,
    expired_count: u64,
}

impl Sp5100Watchdog {
    /// Initializes watchdog model from boot-time `WDT_CONTROL` register value.
    #[inline]
    pub const fn from_boot_control(ctrl_raw: u32, default_timeout_secs: u32) -> Self {
        let clamped = if default_timeout_secs < SP5100_MIN_TIMEOUT_SECS {
            SP5100_MIN_TIMEOUT_SECS
        } else if default_timeout_secs > SP5100_MAX_TIMEOUT_SECS {
            SP5100_MAX_TIMEOUT_SECS
        } else {
            default_timeout_secs
        };
        Self {
            running: false,
            disabled_by_hw: (ctrl_raw & SP5100_WDT_DISABLED) != 0,
            reset_on_expire: (ctrl_raw & SP5100_WDT_ACTION_NO_RESET) == 0,
            boot_fired: (ctrl_raw & SP5100_WDT_FIRED) != 0,
            timeout_secs: clamped,
            remaining_secs: clamped,
            ping_count: 0,
            expired_count: 0,
        }
    }

    /// Returns `true` if the previous reset was caused by this watchdog.
    #[inline]
    pub const fn boot_fired(&self) -> bool {
        self.boot_fired
    }

    /// Returns `true` if the watchdog is currently armed and counting down.
    #[inline]
    pub const fn is_running(&self) -> bool {
        self.running
    }

    /// Remaining seconds before expiration.
    #[inline]
    pub const fn remaining_secs(&self) -> u32 {
        self.remaining_secs
    }

    /// Updates timeout and returns register value to write to `WDT_COUNT`.
    pub fn set_timeout(&mut self, secs: u32) -> Result<u32, TcoError> {
        if !(SP5100_MIN_TIMEOUT_SECS..=SP5100_MAX_TIMEOUT_SECS).contains(&secs) {
            return Err(TcoError::InvalidTimeout);
        }
        self.timeout_secs = secs;
        self.remaining_secs = secs;
        Ok(secs)
    }

    /// Starts the watchdog and returns the `WDT_CONTROL` word to write.
    pub fn start(&mut self) -> Result<u32, TcoError> {
        if self.disabled_by_hw {
            return Err(TcoError::HardwareDisabled);
        }
        self.running = true;
        self.remaining_secs = self.timeout_secs;
        let mut ctrl = SP5100_WDT_RUN_STOP | SP5100_WDT_TRIGGER;
        if !self.reset_on_expire {
            ctrl |= SP5100_WDT_ACTION_NO_RESET;
        }
        Ok(ctrl)
    }

    /// Pets/reloads the watchdog and returns the trigger `WDT_CONTROL` word.
    pub fn ping(&mut self) -> Result<u32, TcoError> {
        if !self.running {
            return Err(TcoError::NotRunning);
        }
        self.remaining_secs = self.timeout_secs;
        self.ping_count = self.ping_count.saturating_add(1);
        let mut ctrl = SP5100_WDT_RUN_STOP | SP5100_WDT_TRIGGER;
        if !self.reset_on_expire {
            ctrl |= SP5100_WDT_ACTION_NO_RESET;
        }
        Ok(ctrl)
    }

    /// Advances the modeled countdown by `elapsed_secs`. Returns `true` if the
    /// watchdog expired on this tick.
    pub fn tick(&mut self, elapsed_secs: u32) -> bool {
        if !self.running {
            return false;
        }
        if elapsed_secs >= self.remaining_secs {
            self.remaining_secs = 0;
            self.running = false;
            self.expired_count = self.expired_count.saturating_add(1);
            true
        } else {
            self.remaining_secs -= elapsed_secs;
            false
        }
    }

    /// Stops the watchdog and returns the `WDT_CONTROL` value with `RUN_STOP` cleared.
    #[inline]
    pub fn stop(&mut self) -> u32 {
        self.running = false;
        if self.reset_on_expire {
            0
        } else {
            SP5100_WDT_ACTION_NO_RESET
        }
    }

    /// Total ping count.
    #[inline]
    pub const fn ping_count(&self) -> u64 {
        self.ping_count
    }

    /// Total expiration count.
    #[inline]
    pub const fn expired_count(&self) -> u64 {
        self.expired_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smbus_transactions_status_and_pec() {
        let tx = SmbusTransaction::byte_data(0x50, true, 0x31, 0, true).unwrap();
        assert_eq!(tx.host_add, 0xA1);
        assert_eq!(tx.host_cnt, 0x08 | SMB_CNT_START | SMB_CNT_PEC_EN);
        assert_eq!(
            SmbusTransaction::byte_data(0x80, true, 0, 0, false),
            Err(SmbusError::InvalidAddress)
        );
        assert_eq!(
            SmbusTransaction::block_data(0x50, false, 0, 33, false),
            Err(SmbusError::InvalidBlockLength)
        );

        assert_eq!(decode_smbus_status(SMB_STS_HOST_BUSY), Ok(false));
        assert_eq!(decode_smbus_status(SMB_STS_INTR), Ok(true));
        assert_eq!(
            decode_smbus_status(SMB_STS_DEV_ERR),
            Err(SmbusError::DeviceError)
        );
        assert_eq!(
            decode_smbus_status(SMB_STS_BUS_ERR),
            Err(SmbusError::BusError)
        );
        assert_eq!(smbus_pec_crc8(&[0x00]), 0x00);
        assert_eq!(smbus_pec_crc8(&[0x01]), 0x07);
    }

    #[test]
    fn sp5100_watchdog_lifecycle() {
        let mut wdt = Sp5100Watchdog::from_boot_control(SP5100_WDT_FIRED, 30);
        assert!(wdt.boot_fired());
        assert_eq!(wdt.ping(), Err(TcoError::NotRunning));
        assert_eq!(wdt.set_timeout(0), Err(TcoError::InvalidTimeout));
        assert_eq!(wdt.set_timeout(10), Ok(10));

        let start_ctrl = wdt.start().unwrap();
        assert_ne!(start_ctrl & SP5100_WDT_RUN_STOP, 0);
        assert!(!wdt.tick(6));
        assert_eq!(wdt.remaining_secs(), 4);
        wdt.ping().unwrap();
        assert_eq!(wdt.remaining_secs(), 10);
        assert!(wdt.tick(10));
        assert!(!wdt.is_running());
        assert_eq!(wdt.expired_count(), 1);

        let disabled = Sp5100Watchdog::from_boot_control(SP5100_WDT_DISABLED, 30);
        let mut d = disabled;
        assert_eq!(d.start(), Err(TcoError::HardwareDisabled));
    }
}
