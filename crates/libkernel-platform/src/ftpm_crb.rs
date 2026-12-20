//! Pure-safe ACPI `MSFT0101` fTPM 2.0 Command Response Buffer (CRB) register
//! constants, control-area layout validator, locality/command state machine,
//! and TPM 2.0 command/response header codec.

/// ACPI HID for Microsoft/AMD firmware TPM 2.0 CRB device.
pub const FTPM_ACPI_HID: &str = "MSFT0101";

/// CRB register offset: Locality State (`u32`).
pub const CRB_LOC_STATE: usize = 0x00;
/// CRB register offset: Locality Control (`u32`).
pub const CRB_LOC_CTRL: usize = 0x08;
/// CRB register offset: Locality Status (`u32`).
pub const CRB_LOC_STS: usize = 0x0C;
/// CRB register offset: Control Area Request (`u32`).
pub const CRB_CTRL_REQ: usize = 0x40;
/// CRB register offset: Control Area Status (`u32`).
pub const CRB_CTRL_STS: usize = 0x44;
/// CRB register offset: Control Area Cancel (`u32`).
pub const CRB_CTRL_CANCEL: usize = 0x48;
/// CRB register offset: Control Area Start (`u32`).
pub const CRB_CTRL_START: usize = 0x4C;
/// CRB register offset: Interrupt Enable (`u32`).
pub const CRB_INT_ENABLE: usize = 0x50;
/// CRB register offset: Interrupt Status (`u32`).
pub const CRB_INT_STS: usize = 0x54;
/// CRB register offset: Command Buffer Size (`u32`).
pub const CRB_CTRL_CMD_SIZE: usize = 0x58;
/// CRB register offset: Command Buffer Low Physical Address (`u32`).
pub const CRB_CTRL_CMD_LADDR: usize = 0x5C;
/// CRB register offset: Command Buffer High Physical Address (`u32`).
pub const CRB_CTRL_CMD_HADDR: usize = 0x60;
/// CRB register offset: Response Buffer Size (`u32`).
pub const CRB_CTRL_RSP_SIZE: usize = 0x64;
/// CRB register offset: Response Buffer 64-bit Physical Address (`u64`).
pub const CRB_CTRL_RSP_ADDR: usize = 0x68;
/// CRB register offset: Default start of Command/Response Data Buffer.
pub const CRB_DATA_BUFFER: usize = 0x80;

/// `CRB_LOC_STATE`: TPM establishment flag.
pub const CRB_LOC_STATE_TPM_EST: u32 = 1 << 0;
/// `CRB_LOC_STATE`: Active locality assigned.
pub const CRB_LOC_STATE_LOC_ASSIGNED: u32 = 1 << 1;
/// `CRB_LOC_STATE`: Active locality mask (bits 4:2).
pub const CRB_LOC_STATE_ACTIVE_LOC_MASK: u32 = 0b111 << 2;
/// `CRB_LOC_STATE`: TPM registers valid status bit.
pub const CRB_LOC_STATE_TPM_REG_VALID_STS: u32 = 1 << 7;

/// `CRB_LOC_CTRL`: Request locality access.
pub const CRB_LOC_CTRL_REQUEST_ACCESS: u32 = 1 << 0;
/// `CRB_LOC_CTRL`: Relinquish locality.
pub const CRB_LOC_CTRL_RELINQUISH: u32 = 1 << 1;
/// `CRB_LOC_CTRL`: Seize locality.
pub const CRB_LOC_CTRL_SEIZE: u32 = 1 << 2;

/// `CRB_LOC_STS`: Locality granted.
pub const CRB_LOC_STS_GRANTED: u32 = 1 << 0;
/// `CRB_LOC_STS`: Locality has been seized.
pub const CRB_LOC_STS_BEEN_SEIZED: u32 = 1 << 1;

/// `CRB_CTRL_REQ`: Transition TPM to ready state (`cmdReady`).
pub const CRB_CTRL_REQ_CMD_READY: u32 = 1 << 0;
/// `CRB_CTRL_REQ`: Transition TPM to idle state (`goIdle`).
pub const CRB_CTRL_REQ_GO_IDLE: u32 = 1 << 1;

/// `CRB_CTRL_STS`: Fatal TPM error (`tpmSts`).
pub const CRB_CTRL_STS_ERROR: u32 = 1 << 0;
/// `CRB_CTRL_STS`: TPM is in idle state (`tpmIdle`).
pub const CRB_CTRL_STS_IDLE: u32 = 1 << 1;

/// `CRB_CTRL_CANCEL`: Cancel active command.
pub const CRB_CTRL_CANCEL_BIT: u32 = 1 << 0;
/// `CRB_CTRL_START`: Start executing command in buffer.
pub const CRB_CTRL_START_BIT: u32 = 1 << 0;

/// TPM 2.0 command/response header length in bytes (big-endian).
pub const TPM2_HEADER_LEN: usize = 10;
/// Maximum standard TPM 2.0 CRB buffer size enforced by validation (4 KiB).
pub const TPM2_MAX_CRB_BUFFER_SIZE: u32 = 4096;

/// TPM 2.0 structure tag: no authorization sessions.
pub const TPM2_ST_NO_SESSIONS: u16 = 0x8001;
/// TPM 2.0 structure tag: one or more authorization sessions.
pub const TPM2_ST_SESSIONS: u16 = 0x8002;

/// Common TPM 2.0 command ordinals.
pub const TPM2_CC_SELF_TEST: u32 = 0x0000_0143;
/// `TPM2_Startup` ordinal.
pub const TPM2_CC_STARTUP: u32 = 0x0000_0144;
/// `TPM2_GetCapability` ordinal.
pub const TPM2_CC_GET_CAPABILITY: u32 = 0x0000_017A;
/// `TPM2_GetRandom` ordinal.
pub const TPM2_CC_GET_RANDOM: u32 = 0x0000_017B;
/// `TPM2_PCR_Read` ordinal.
pub const TPM2_CC_PCR_READ: u32 = 0x0000_017E;
/// `TPM2_PCR_Extend` ordinal.
pub const TPM2_CC_PCR_EXTEND: u32 = 0x0000_0182;

/// TPM 2.0 success return code.
pub const TPM2_RC_SUCCESS: u32 = 0x0000_0000;

/// Error returned by CRB or TPM 2.0 header helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrbError {
    /// Input slice is shorter than required.
    Truncated,
    /// Invalid TPM 2.0 tag (expected `0x8001` or `0x8002`).
    InvalidTag,
    /// Declared command/response size is smaller than 10 or exceeds buffer limit.
    InvalidSize,
    /// CRB control-area command/response geometry is invalid or overflows `u64`.
    InvalidControlArea,
    /// Operation is illegal in the current CRB state.
    InvalidState,
    /// Hardware locality was seized or denied.
    LocalityDenied,
    /// Hardware signaled `CRB_CTRL_STS.tpmSts` error.
    HardwareFault,
    /// Command wait exceeded poll/timeout budget.
    Timeout,
}

/// Validated CRB command/response buffer geometry from control area registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrbBufferLayout {
    /// Command buffer physical base address.
    pub cmd_phys: u64,
    /// Command buffer size in bytes.
    pub cmd_size: u32,
    /// Response buffer physical base address.
    pub rsp_phys: u64,
    /// Response buffer size in bytes.
    pub rsp_size: u32,
}

impl CrbBufferLayout {
    /// Validates and constructs a CRB buffer layout from raw register fields.
    pub const fn new(
        cmd_laddr: u32,
        cmd_haddr: u32,
        cmd_size: u32,
        rsp_addr: u64,
        rsp_size: u32,
    ) -> Result<Self, CrbError> {
        let cmd_phys = ((cmd_haddr as u64) << 32) | (cmd_laddr as u64);
        if cmd_phys == 0 || rsp_addr == 0 {
            return Err(CrbError::InvalidControlArea);
        }
        if cmd_size < TPM2_HEADER_LEN as u32 || rsp_size < TPM2_HEADER_LEN as u32 {
            return Err(CrbError::InvalidControlArea);
        }
        if cmd_size > TPM2_MAX_CRB_BUFFER_SIZE || rsp_size > TPM2_MAX_CRB_BUFFER_SIZE {
            return Err(CrbError::InvalidControlArea);
        }
        if cmd_phys.checked_add(cmd_size as u64).is_none()
            || rsp_addr.checked_add(rsp_size as u64).is_none()
        {
            return Err(CrbError::InvalidControlArea);
        }
        Ok(Self {
            cmd_phys,
            cmd_size,
            rsp_phys: rsp_addr,
            rsp_size,
        })
    }

    /// Returns `true` when command and response buffers share the same base.
    #[inline]
    pub const fn is_shared_buffer(&self) -> bool {
        self.cmd_phys == self.rsp_phys
    }
}

/// Decoded `CRB_LOC_STATE` register snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrbLocState {
    /// TPM established flag.
    pub established: bool,
    /// Locality assigned flag.
    pub loc_assigned: bool,
    /// Active locality index (`0..=7`).
    pub active_locality: u8,
    /// Register contents valid flag.
    pub reg_valid: bool,
}

impl CrbLocState {
    /// Decodes a raw `CRB_LOC_STATE` register value.
    #[inline]
    pub const fn decode(raw: u32) -> Self {
        Self {
            established: (raw & CRB_LOC_STATE_TPM_EST) != 0,
            loc_assigned: (raw & CRB_LOC_STATE_LOC_ASSIGNED) != 0,
            active_locality: ((raw & CRB_LOC_STATE_ACTIVE_LOC_MASK) >> 2) as u8,
            reg_valid: (raw & CRB_LOC_STATE_TPM_REG_VALID_STS) != 0,
        }
    }
}

/// TPM 2.0 10-byte big-endian command or response header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tpm2Header {
    /// Structure tag (`TPM2_ST_NO_SESSIONS` or `TPM2_ST_SESSIONS`).
    pub tag: u16,
    /// Total message length in bytes (including this 10-byte header).
    pub size: u32,
    /// Command ordinal (for commands) or response code (for responses).
    pub code: u32,
}

impl Tpm2Header {
    /// Encodes this header into 10 big-endian bytes.
    #[inline]
    pub fn encode_be(self) -> Result<[u8; TPM2_HEADER_LEN], CrbError> {
        if self.tag != TPM2_ST_NO_SESSIONS && self.tag != TPM2_ST_SESSIONS {
            return Err(CrbError::InvalidTag);
        }
        if self.size < TPM2_HEADER_LEN as u32 || self.size > TPM2_MAX_CRB_BUFFER_SIZE {
            return Err(CrbError::InvalidSize);
        }
        let t = self.tag.to_be_bytes();
        let s = self.size.to_be_bytes();
        let c = self.code.to_be_bytes();
        Ok([t[0], t[1], s[0], s[1], s[2], s[3], c[0], c[1], c[2], c[3]])
    }

    /// Decodes and validates a 10-byte big-endian header from `buf`.
    #[inline]
    pub fn decode_be(buf: &[u8], max_size: u32) -> Result<Self, CrbError> {
        if buf.len() < TPM2_HEADER_LEN {
            return Err(CrbError::Truncated);
        }
        let tag = u16::from_be_bytes([buf[0], buf[1]]);
        let size = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let code = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
        if tag != TPM2_ST_NO_SESSIONS && tag != TPM2_ST_SESSIONS {
            return Err(CrbError::InvalidTag);
        }
        if size < TPM2_HEADER_LEN as u32 || size > max_size || (size as usize) > buf.len() {
            return Err(CrbError::InvalidSize);
        }
        Ok(Self { tag, size, code })
    }
}

/// Lifecycle state of a CRB command transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrbState {
    /// TPM is idle and locality is not held.
    Idle,
    /// Locality acquired and `cmdReady` acknowledged.
    Ready,
    /// Command submitted (`CRB_CTRL_START = 1`), waiting for start clear.
    Executing,
    /// Command completed cleanly; response available in response buffer.
    Complete,
    /// Command cancel requested (`CRB_CTRL_CANCEL = 1`).
    Cancelling,
    /// Fatal hardware error (`CRB_CTRL_STS.tpmSts`).
    Faulted,
}

/// Pure-safe CRB locality and command state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FtpmCrbMachine {
    state: CrbState,
    locality: u8,
    commands_submitted: u64,
    commands_completed: u64,
    commands_cancelled: u64,
}

impl FtpmCrbMachine {
    /// Creates a new idle CRB state machine targeting `locality` (`0..=4`).
    #[inline]
    pub const fn new(locality: u8) -> Self {
        Self {
            state: CrbState::Idle,
            locality,
            commands_submitted: 0,
            commands_completed: 0,
            commands_cancelled: 0,
        }
    }

    /// Current transaction state.
    #[inline]
    pub const fn state(&self) -> CrbState {
        self.state
    }

    /// Target locality index.
    #[inline]
    pub const fn locality(&self) -> u8 {
        self.locality
    }

    /// Total submitted commands.
    #[inline]
    pub const fn commands_submitted(&self) -> u64 {
        self.commands_submitted
    }

    /// Total completed commands.
    #[inline]
    pub const fn commands_completed(&self) -> u64 {
        self.commands_completed
    }

    /// Total cancelled commands.
    #[inline]
    pub const fn commands_cancelled(&self) -> u64 {
        self.commands_cancelled
    }

    /// Transitions `Idle -> Ready` after observing valid locality assignment and
    /// `cmdReady` completion.
    pub fn mark_ready(&mut self, loc_state_raw: u32, ctrl_sts_raw: u32) -> Result<(), CrbError> {
        if self.state != CrbState::Idle && self.state != CrbState::Complete {
            return Err(CrbError::InvalidState);
        }
        if (ctrl_sts_raw & CRB_CTRL_STS_ERROR) != 0 {
            self.state = CrbState::Faulted;
            return Err(CrbError::HardwareFault);
        }
        let loc = CrbLocState::decode(loc_state_raw);
        if !loc.reg_valid || !loc.loc_assigned || loc.active_locality != self.locality {
            return Err(CrbError::LocalityDenied);
        }
        self.state = CrbState::Ready;
        Ok(())
    }

    /// Submits a validated command header (`Ready -> Executing`).
    pub fn submit_command(
        &mut self,
        header: &Tpm2Header,
        layout: &CrbBufferLayout,
    ) -> Result<(), CrbError> {
        if self.state != CrbState::Ready {
            return Err(CrbError::InvalidState);
        }
        if header.tag != TPM2_ST_NO_SESSIONS && header.tag != TPM2_ST_SESSIONS {
            return Err(CrbError::InvalidTag);
        }
        if header.size < TPM2_HEADER_LEN as u32 || header.size > layout.cmd_size {
            return Err(CrbError::InvalidSize);
        }
        self.state = CrbState::Executing;
        self.commands_submitted = self.commands_submitted.saturating_add(1);
        Ok(())
    }

    /// Polls command completion using `CRB_CTRL_START` and `CRB_CTRL_STS`.
    ///
    /// Returns `Ok(true)` when finished, `Ok(false)` while still busy.
    pub fn poll_completion(
        &mut self,
        ctrl_start_raw: u32,
        ctrl_sts_raw: u32,
    ) -> Result<bool, CrbError> {
        if self.state != CrbState::Executing && self.state != CrbState::Cancelling {
            return Err(CrbError::InvalidState);
        }
        if (ctrl_sts_raw & CRB_CTRL_STS_ERROR) != 0 {
            self.state = CrbState::Faulted;
            return Err(CrbError::HardwareFault);
        }
        if (ctrl_start_raw & CRB_CTRL_START_BIT) != 0 {
            return Ok(false);
        }
        if self.state == CrbState::Cancelling {
            self.commands_cancelled = self.commands_cancelled.saturating_add(1);
            self.state = CrbState::Ready;
        } else {
            self.commands_completed = self.commands_completed.saturating_add(1);
            self.state = CrbState::Complete;
        }
        Ok(true)
    }

    /// Requests cancellation of an in-flight command (`Executing -> Cancelling`).
    pub fn request_cancel(&mut self) -> Result<(), CrbError> {
        if self.state != CrbState::Executing {
            return Err(CrbError::InvalidState);
        }
        self.state = CrbState::Cancelling;
        Ok(())
    }

    /// Relinquishes locality and returns to `Idle` (clears `Faulted` on reset).
    pub fn go_idle(&mut self) {
        self.state = CrbState::Idle;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tpm2_header_and_layout_validation() {
        let layout = CrbBufferLayout::new(0xFED4_0080, 0, 3968, 0xFED4_0080, 3968).unwrap();
        assert!(layout.is_shared_buffer());
        assert_eq!(
            CrbBufferLayout::new(0, 0, 1024, 0x1000, 1024),
            Err(CrbError::InvalidControlArea)
        );
        assert_eq!(
            CrbBufferLayout::new(0xFFFF_F800, 0xFFFF_FFFF, 4096, 0x1000, 1024),
            Err(CrbError::InvalidControlArea)
        );

        let hdr = Tpm2Header {
            tag: TPM2_ST_NO_SESSIONS,
            size: 12,
            code: TPM2_CC_GET_RANDOM,
        };
        let enc = hdr.encode_be().unwrap();
        let mut full = [0u8; 12];
        full[..10].copy_from_slice(&enc);
        assert_eq!(Tpm2Header::decode_be(&full, 3968), Ok(hdr));
        assert_eq!(
            Tpm2Header::decode_be(&enc, 3968),
            Err(CrbError::InvalidSize)
        );
    }

    #[test]
    fn crb_state_machine_full_lifecycle_and_cancel() {
        let layout = CrbBufferLayout::new(0xFED4_0080, 0, 1024, 0xFED4_0080, 1024).unwrap();
        let mut crb = FtpmCrbMachine::new(0);
        let loc_ok = CRB_LOC_STATE_TPM_REG_VALID_STS | CRB_LOC_STATE_LOC_ASSIGNED;
        assert_eq!(crb.mark_ready(0, 0), Err(CrbError::LocalityDenied));
        assert_eq!(crb.mark_ready(loc_ok, 0), Ok(()));

        let hdr = Tpm2Header {
            tag: TPM2_ST_NO_SESSIONS,
            size: 10,
            code: TPM2_CC_SELF_TEST,
        };
        assert_eq!(crb.submit_command(&hdr, &layout), Ok(()));
        assert_eq!(crb.poll_completion(CRB_CTRL_START_BIT, 0), Ok(false));
        assert_eq!(crb.poll_completion(0, 0), Ok(true));
        assert_eq!(crb.state(), CrbState::Complete);
        assert_eq!(crb.commands_completed(), 1);

        // Cancel flow
        assert_eq!(crb.mark_ready(loc_ok, 0), Ok(()));
        assert_eq!(crb.submit_command(&hdr, &layout), Ok(()));
        assert_eq!(crb.request_cancel(), Ok(()));
        assert_eq!(crb.poll_completion(0, 0), Ok(true));
        assert_eq!(crb.state(), CrbState::Ready);
        assert_eq!(crb.commands_cancelled(), 1);

        // Hardware fault transitions to Faulted and clears on go_idle.
        assert_eq!(crb.submit_command(&hdr, &layout), Ok(()));
        assert_eq!(
            crb.poll_completion(0, CRB_CTRL_STS_ERROR),
            Err(CrbError::HardwareFault)
        );
        assert_eq!(crb.state(), CrbState::Faulted);
        crb.go_idle();
        assert_eq!(crb.state(), CrbState::Idle);
    }
}
