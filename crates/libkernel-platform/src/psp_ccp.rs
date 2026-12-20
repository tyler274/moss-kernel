//! Pure-safe AMD PSP/CCP (`1022:1649`) mailbox command/response codec,
//! capability/SEV status decoder, and doorbell/TRNG state machine.

/// AMD Family 19h/1Ah Zen 5 PSP/CCP PCI vendor ID.
pub const AMD_VENDOR_ID: u16 = 0x1022;
/// AMD Zen 5 PSP/CCP PCI device ID.
pub const AMD_PSP_CCP_DEVICE_ID: u16 = 0x1649;

/// CCP v5 command queue mask register offset.
pub const CCP_V5_Q_MASK_REG: usize = 0x0000;
/// CCP v5 command queue priority register offset.
pub const CCP_V5_Q_PRIO_REG: usize = 0x0004;
/// CCP v5 request ID register offset.
pub const CCP_V5_REQID_REG: usize = 0x0008;
/// CCP v5 hardware TRNG output register offset (`TRNG_OUT_REG`).
pub const CCP_V5_TRNG_OUT_REG: usize = 0x000C;
/// CCP v5 command status register offset.
pub const CCP_V5_CMD_STATUS_REG: usize = 0x0010;
/// CCP v5 LSB public mask low register offset (`LSB_PUBLIC_MASK_LO_OFFSET`).
pub const CCP_V5_LSB_PUBLIC_MASK_LO: usize = 0x0018;

/// PSP mailbox `C2PMSG_0` base offset in BAR2.
pub const PSP_C2PMSG_0_BASE: usize = 0x10500;
/// PSP `C2PMSG_10` register offset (`0x10500 + 10 * 4`).
pub const PSP_C2PMSG_10: usize = 0x10528;
/// PSP `C2PMSG_20` register offset (`0x10500 + 20 * 4`).
pub const PSP_C2PMSG_20: usize = 0x10550;
/// PSP v1 (`sevv1`) mailbox command/response register (`C2PMSG_32`).
pub const PSP_V1_CMD_RESP: usize = 0x10580;
/// PSP v1 (`sevv1`) command buffer low physical address (`C2PMSG_56`).
pub const PSP_V1_BUF_ADDR_LO: usize = 0x105E0;
/// PSP v1 (`sevv1`) command buffer high physical address (`C2PMSG_57`).
pub const PSP_V1_BUF_ADDR_HI: usize = 0x105E4;
/// PSP v2 (`sevv2`) mailbox command/response register.
pub const PSP_V2_CMD_RESP: usize = 0x10980;
/// PSP v2 (`sevv2`) command buffer low physical address.
pub const PSP_V2_BUF_ADDR_LO: usize = 0x109E0;
/// PSP v2 (`sevv2`) command buffer high physical address.
pub const PSP_V2_BUF_ADDR_HI: usize = 0x109E4;

/// `C2PMSG_CMD_RESP`: PSP ready / response complete bit.
pub const PSP_RESP_READY: u32 = 1 << 31;
/// `C2PMSG_CMD_RESP`: Command ID shift (bits 25:16).
pub const PSP_CMD_ID_SHIFT: u32 = 16;
/// `C2PMSG_CMD_RESP`: Command ID mask (10 bits).
pub const PSP_CMD_ID_MASK: u32 = 0x03FF;
/// `C2PMSG_CMD_RESP`: Status code mask (bits 15:0).
pub const PSP_STATUS_MASK: u32 = 0xFFFF;

/// Maximum PSP mailbox command buffer size validated by this core (64 KiB).
pub const PSP_MAX_CMD_BUF_SIZE: u32 = 64 * 1024;
/// Wire size of a PSP command buffer header (`size: u32`, `status: u32`).
pub const PSP_CMD_HEADER_LEN: usize = 8;

/// PSP mailbox status codes (lower 16 bits of `C2PMSG_CMD_RESP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PspStatus {
    /// Success (`0x0000`).
    Success,
    /// Invalid platform state (`0x0001`).
    InvalidPlatformState,
    /// Invalid guest/command state (`0x0002`).
    InvalidCommandState,
    /// Invalid length (`0x0004`).
    InvalidLength,
    /// Invalid address (`0x0005`).
    InvalidAddress,
    /// Hardware error (`0x0009`).
    HardwareError,
    /// Unknown/vendor status code.
    Other(u16),
}

impl PspStatus {
    /// Decodes the 16-bit status code from `C2PMSG_CMD_RESP`.
    #[inline]
    pub const fn from_raw(code: u16) -> Self {
        match code {
            0x0000 => Self::Success,
            0x0001 => Self::InvalidPlatformState,
            0x0002 => Self::InvalidCommandState,
            0x0004 => Self::InvalidLength,
            0x0005 => Self::InvalidAddress,
            0x0009 => Self::HardwareError,
            other => Self::Other(other),
        }
    }
}

/// Decoded AMD PSP capability/security feature flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PspCapabilities {
    /// Firmware-based TPM (fTPM) supported.
    pub ftpm_present: bool,
    /// SEV / SEV-ES / SEV-SNP engine supported.
    pub sev_present: bool,
    /// Transparent SME (TSME) active.
    pub tsme_active: bool,
    /// Hardware TRNG available via CCP/PSP.
    pub trng_present: bool,
}

impl PspCapabilities {
    /// Decodes feature bits from the raw feature status register.
    #[inline]
    pub const fn decode(raw: u32) -> Self {
        Self {
            ftpm_present: (raw & (1 << 0)) != 0,
            sev_present: (raw & (1 << 1)) != 0,
            tsme_active: (raw & (1 << 2)) != 0,
            trng_present: (raw & (1 << 3)) != 0,
        }
    }
}

/// Error returned by PSP/CCP mailbox operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PspError {
    /// Mailbox is busy with an uncompleted command.
    Busy,
    /// No command is currently in flight.
    NotInFlight,
    /// Command ID exceeds 10-bit field (`0..=0x3FF`).
    InvalidCommandId,
    /// Buffer address is null, unaligned, or length is invalid/overflowing.
    InvalidBuffer,
    /// Truncated slice.
    Truncated,
    /// Firmware returned a non-zero status code.
    FirmwareStatus(PspStatus),
}

/// Encodes a `C2PMSG_CMD_RESP` doorbell word for `cmd_id`.
#[inline]
pub const fn encode_mailbox_cmd(cmd_id: u16) -> Result<u32, PspError> {
    if cmd_id > PSP_CMD_ID_MASK as u16 {
        return Err(PspError::InvalidCommandId);
    }
    Ok((cmd_id as u32) << PSP_CMD_ID_SHIFT)
}

/// Decodes a `C2PMSG_CMD_RESP` response word into `(ready, cmd_id, status)`.
#[inline]
pub const fn decode_mailbox_resp(raw: u32) -> (bool, u16, PspStatus) {
    let ready = (raw & PSP_RESP_READY) != 0;
    let cmd_id = ((raw >> PSP_CMD_ID_SHIFT) & PSP_CMD_ID_MASK) as u16;
    let status = PspStatus::from_raw((raw & PSP_STATUS_MASK) as u16);
    (ready, cmd_id, status)
}

/// 8-byte PSP command buffer header (`len: u32 LE`, `status: u32 LE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PspCmdHeader {
    /// Total command buffer length in bytes (`8..=PSP_MAX_CMD_BUF_SIZE`).
    pub length: u32,
    /// Firmware status field written back upon completion.
    pub status: u32,
}

impl PspCmdHeader {
    /// Encodes header into 8 little-endian bytes.
    #[inline]
    pub const fn encode_le(self) -> Result<[u8; PSP_CMD_HEADER_LEN], PspError> {
        if self.length < PSP_CMD_HEADER_LEN as u32 || self.length > PSP_MAX_CMD_BUF_SIZE {
            return Err(PspError::InvalidBuffer);
        }
        let l = self.length.to_le_bytes();
        let s = self.status.to_le_bytes();
        Ok([l[0], l[1], l[2], l[3], s[0], s[1], s[2], s[3]])
    }

    /// Decodes header from 8 little-endian bytes.
    #[inline]
    pub fn decode_le(buf: &[u8]) -> Result<Self, PspError> {
        if buf.len() < PSP_CMD_HEADER_LEN {
            return Err(PspError::Truncated);
        }
        let length = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let status = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if length < PSP_CMD_HEADER_LEN as u32 || length > PSP_MAX_CMD_BUF_SIZE {
            return Err(PspError::InvalidBuffer);
        }
        Ok(Self { length, status })
    }
}

/// Pure-safe PSP mailbox doorbell state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PspMailbox {
    in_flight: Option<u16>,
    submitted: u64,
    completed: u64,
    errors: u64,
    aborted: u64,
}

impl PspMailbox {
    /// Creates an idle PSP mailbox tracker.
    #[inline]
    pub const fn new() -> Self {
        Self {
            in_flight: None,
            submitted: 0,
            completed: 0,
            errors: 0,
            aborted: 0,
        }
    }

    /// Currently active command ID, if any.
    #[inline]
    pub const fn in_flight(&self) -> Option<u16> {
        self.in_flight
    }

    /// Validates a command buffer and returns `(cmd_resp, addr_lo, addr_hi)` to
    /// program into the active PSP mailbox registers (`PSP_V1_*` / `PSP_V2_*`).
    pub fn submit(
        &mut self,
        cmd_id: u16,
        buf_phys: u64,
        buf_len: u32,
    ) -> Result<(u32, u32, u32), PspError> {
        if self.in_flight.is_some() {
            return Err(PspError::Busy);
        }
        if buf_phys == 0 || (buf_phys & 0x0F) != 0 {
            return Err(PspError::InvalidBuffer);
        }
        if buf_len < PSP_CMD_HEADER_LEN as u32 || buf_len > PSP_MAX_CMD_BUF_SIZE {
            return Err(PspError::InvalidBuffer);
        }
        if buf_phys.checked_add(buf_len as u64).is_none() {
            return Err(PspError::InvalidBuffer);
        }
        let doorbell = encode_mailbox_cmd(cmd_id)?;
        self.in_flight = Some(cmd_id);
        self.submitted = self.submitted.saturating_add(1);
        Ok((doorbell, buf_phys as u32, (buf_phys >> 32) as u32))
    }

    /// Polls a `C2PMSG_CMD_RESP` value. Returns `Ok(None)` while busy.
    pub fn poll(&mut self, raw_resp: u32) -> Result<Option<PspStatus>, PspError> {
        let Some(_active) = self.in_flight else {
            return Err(PspError::NotInFlight);
        };
        let (ready, _cmd_id, status) = decode_mailbox_resp(raw_resp);
        if !ready {
            return Ok(None);
        }
        self.in_flight = None;
        if status == PspStatus::Success {
            self.completed = self.completed.saturating_add(1);
            Ok(Some(status))
        } else {
            self.errors = self.errors.saturating_add(1);
            Err(PspError::FirmwareStatus(status))
        }
    }

    /// Resets mailbox tracking on timeout or controller reset.
    pub fn abort(&mut self) -> bool {
        if self.in_flight.take().is_some() {
            self.aborted = self.aborted.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Total submitted commands.
    #[inline]
    pub const fn submitted(&self) -> u64 {
        self.submitted
    }

    /// Total successfully completed commands.
    #[inline]
    pub const fn completed(&self) -> u64 {
        self.completed
    }

    /// Total firmware error completions.
    #[inline]
    pub const fn errors(&self) -> u64 {
        self.errors
    }

    /// Total aborted commands.
    #[inline]
    pub const fn aborted(&self) -> u64 {
        self.aborted
    }
}

impl Default for PspMailbox {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_round_trip_and_abort() {
        let mut mbox = PspMailbox::new();
        let (doorbell, lo, hi) = mbox.submit(0x15, 0x0000_0001_2000_0000, 64).unwrap();
        assert_eq!(lo, 0x2000_0000);
        assert_eq!(hi, 0x0000_0001);
        assert_eq!(doorbell, 0x0015_0000);
        assert_eq!(mbox.submit(0x16, 0x1000, 64), Err(PspError::Busy));

        assert_eq!(mbox.poll(0x0015_0000), Ok(None));
        assert_eq!(
            mbox.poll(PSP_RESP_READY | 0x0015_0000),
            Ok(Some(PspStatus::Success))
        );
        assert_eq!(mbox.completed(), 1);

        mbox.submit(0x03, 0x1000, 32).unwrap();
        assert_eq!(
            mbox.poll(PSP_RESP_READY | 0x0003_0009),
            Err(PspError::FirmwareStatus(PspStatus::HardwareError))
        );
        assert_eq!(mbox.errors(), 1);

        mbox.submit(0x04, 0x1000, 32).unwrap();
        assert!(mbox.abort());
        assert_eq!(mbox.aborted(), 1);
        assert_eq!(
            mbox.submitted(),
            mbox.completed() + mbox.errors() + mbox.aborted()
        );
    }

    #[test]
    fn header_and_caps_validation() {
        let hdr = PspCmdHeader {
            length: 128,
            status: 0,
        };
        assert_eq!(PspCmdHeader::decode_le(&hdr.encode_le().unwrap()), Ok(hdr));
        assert_eq!(encode_mailbox_cmd(0x400), Err(PspError::InvalidCommandId));
        let caps = PspCapabilities::decode(0b1011);
        assert!(caps.ftpm_present);
        assert!(caps.sev_present);
        assert!(!caps.tsme_active);
        assert!(caps.trng_present);
        assert_ne!(CCP_V5_TRNG_OUT_REG, CCP_V5_LSB_PUBLIC_MASK_LO);
        assert_eq!(PSP_C2PMSG_10, PSP_C2PMSG_0_BASE + 10 * 4);
        assert_eq!(PSP_C2PMSG_20, PSP_C2PMSG_0_BASE + 20 * 4);
        assert_eq!(PSP_V1_CMD_RESP, PSP_C2PMSG_0_BASE + 32 * 4);
        assert_eq!(PSP_V1_BUF_ADDR_LO, PSP_C2PMSG_0_BASE + 56 * 4);
        assert_eq!(PSP_V1_BUF_ADDR_HI, PSP_C2PMSG_0_BASE + 57 * 4);
        assert_eq!(PSP_V2_BUF_ADDR_HI, PSP_V2_BUF_ADDR_LO + 4);
    }
}
