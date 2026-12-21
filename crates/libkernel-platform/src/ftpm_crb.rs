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
/// `TPM2_Unseal` ordinal (TPM 2.0 Part 3 §12.7).
pub const TPM2_CC_UNSEAL: u32 = 0x0000_015E;

/// Password authorization session handle (`TPM2_RS_PW`).
pub const TPM2_RS_PW: u32 = 0x4000_0009;

/// TPM 2.0 success return code.
pub const TPM2_RC_SUCCESS: u32 = 0x0000_0000;
/// TPM 2.0 handle-not-found / invalid handle error code (`TPM2_RC_HANDLE`).
pub const TPM2_RC_HANDLE: u32 = 0x0000_008B;

/// Exact byte length of an empty-password `TPM2_Unseal` command frame:
/// 10B header + 4B itemHandle + 4B authorizationSize (9) + 4B sessionHandle (`TPM2_RS_PW`)
/// + 2B nonce (0) + 1B sessionAttributes (0) + 2B hmac (0) = 27 bytes.
pub const TPM2_UNSEAL_CMD_LEN: usize = 27;
/// Minimum byte length of a successful `TPM2_Unseal` response frame:
/// 10B header + 4B parameterSize + 2B `TPM2B_SENSITIVE_DATA.size` = 16 bytes.
pub const TPM2_UNSEAL_RSP_MIN_LEN: usize = 16;
/// Maximum `TPM2_Unseal` secret payload bytes accepted by `decode_tpm2_unseal_rsp`.
pub const TPM2_UNSEAL_MAX_SECRET_LEN: usize = 256;

/// Error returned by CRB or TPM 2.0 header helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrbError {
    /// Input slice is shorter than required.
    Truncated,
    /// Caller-provided output buffer is too small.
    OutputTooSmall,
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
    /// TPM returned a non-zero `TPM2_RC_*` response code.
    TpmError(u32),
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

/// Best-effort volatile-equivalent zeroization for transient secret slices.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = core::hint::black_box(0u8);
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Encodes an empty-password `TPM2_Unseal` command (`TPM2_ST_SESSIONS`) for a
/// persistent or transient object handle into `out`.
///
/// Returns `Ok(TPM2_UNSEAL_CMD_LEN)` (`27`) on success.
pub fn encode_tpm2_unseal_cmd(handle: u32, out: &mut [u8]) -> Result<usize, CrbError> {
    if out.len() < TPM2_UNSEAL_CMD_LEN {
        return Err(CrbError::OutputTooSmall);
    }
    let hdr = Tpm2Header {
        tag: TPM2_ST_SESSIONS,
        size: TPM2_UNSEAL_CMD_LEN as u32,
        code: TPM2_CC_UNSEAL,
    }
    .encode_be()?;
    out[0..10].copy_from_slice(&hdr);
    out[10..14].copy_from_slice(&handle.to_be_bytes());
    // authorizationSize = 9 (sessionHandle 4B + nonce 2B + sessionAttributes 1B + hmac 2B)
    out[14..18].copy_from_slice(&9u32.to_be_bytes());
    out[18..22].copy_from_slice(&TPM2_RS_PW.to_be_bytes());
    out[22..24].copy_from_slice(&0u16.to_be_bytes());
    out[24] = 0;
    out[25..27].copy_from_slice(&0u16.to_be_bytes());
    Ok(TPM2_UNSEAL_CMD_LEN)
}

/// Decodes and validates a `TPM2_Unseal` response frame, copying the unsealed
/// `TPM2B_SENSITIVE_DATA` bytes into `out`.
///
/// On any failure after partial parsing, `out` is untouched; if `out` is too
/// small for the returned secret, returns [`CrbError::OutputTooSmall`].
pub fn decode_tpm2_unseal_rsp(rsp: &[u8], out: &mut [u8]) -> Result<usize, CrbError> {
    let hdr = Tpm2Header::decode_be(rsp, TPM2_MAX_CRB_BUFFER_SIZE)?;
    if hdr.code != TPM2_RC_SUCCESS {
        return Err(CrbError::TpmError(hdr.code));
    }
    if hdr.tag != TPM2_ST_SESSIONS {
        return Err(CrbError::InvalidTag);
    }
    let total = hdr.size as usize;
    if total < TPM2_UNSEAL_RSP_MIN_LEN || total > rsp.len() {
        return Err(CrbError::InvalidSize);
    }
    let param_size = u32::from_be_bytes([rsp[10], rsp[11], rsp[12], rsp[13]]) as usize;
    let params_end = 14usize
        .checked_add(param_size)
        .ok_or(CrbError::InvalidSize)?;
    if param_size < 2 || params_end > total {
        return Err(CrbError::InvalidSize);
    }
    let secret_len = u16::from_be_bytes([rsp[14], rsp[15]]) as usize;
    if secret_len > TPM2_UNSEAL_MAX_SECRET_LEN {
        return Err(CrbError::InvalidSize);
    }
    if secret_len + 2 != param_size {
        return Err(CrbError::InvalidSize);
    }
    let secret_end = 16usize
        .checked_add(secret_len)
        .ok_or(CrbError::InvalidSize)?;
    if secret_end > params_end {
        return Err(CrbError::InvalidSize);
    }
    if out.len() < secret_len {
        return Err(CrbError::OutputTooSmall);
    }
    out[..secret_len].copy_from_slice(&rsp[16..secret_end]);
    Ok(secret_len)
}

/// Abstract MMIO transport for a `MSFT0101` fTPM 2.0 CRB device.
///
/// Implemented in `src/drivers/platform.rs` on top of `MmioRegion`, and mocked
/// in host unit tests with zero `unsafe`.
pub trait CrbMmio {
    /// Reads a 32-bit register at `offset` within the CRB control area.
    fn read_reg32(&self, offset: usize) -> Result<u32, CrbError>;
    /// Writes a 32-bit register at `offset` within the CRB control area.
    fn write_reg32(&mut self, offset: usize, val: u32) -> Result<(), CrbError>;
    /// Reads a 64-bit register at `offset` within the CRB control area.
    fn read_reg64(&self, offset: usize) -> Result<u64, CrbError>;
    /// Writes `bytes` into the CRB command buffer at offset `0`.
    fn write_cmd(&mut self, layout: &CrbBufferLayout, bytes: &[u8]) -> Result<(), CrbError>;
    /// Reads `dst.len()` bytes from the CRB response buffer starting at offset `0`.
    fn read_rsp(&mut self, layout: &CrbBufferLayout, dst: &mut [u8]) -> Result<(), CrbError>;
    /// Zeroizes transient command/response data inside the CRB buffers if supported.
    fn scrub_buffers(&mut self, _layout: &CrbBufferLayout) {}
    /// Optional spin-pause hook invoked between polls.
    fn pause(&mut self) {}
}

/// Executes a bounded `TPM2_Unseal` transaction against a `MSFT0101` CRB device.
///
/// Always scrubs local command/response buffers and returns the CRB locality to
/// idle before returning (whether the unseal succeeded or failed).
pub fn crb_unseal_persistent_handle<M: CrbMmio>(
    mmio: &mut M,
    locality: u8,
    handle: u32,
    poll_budget: u32,
    out: &mut [u8],
) -> Result<usize, CrbError> {
    if locality > 4 || poll_budget == 0 {
        return Err(CrbError::InvalidControlArea);
    }

    let mut crb = FtpmCrbMachine::new(locality);
    let mut cmd_buf = [0u8; TPM2_UNSEAL_CMD_LEN];
    let mut rsp_buf = [0u8; TPM2_UNSEAL_RSP_MIN_LEN + TPM2_UNSEAL_MAX_SECRET_LEN + 64];
    let mut layout_opt: Option<CrbBufferLayout> = None;

    let res = (|| -> Result<usize, CrbError> {
        let cmd_size = mmio.read_reg32(CRB_CTRL_CMD_SIZE)?;
        let cmd_laddr = mmio.read_reg32(CRB_CTRL_CMD_LADDR)?;
        let cmd_haddr = mmio.read_reg32(CRB_CTRL_CMD_HADDR)?;
        let rsp_size = mmio.read_reg32(CRB_CTRL_RSP_SIZE)?;
        let rsp_addr = mmio.read_reg64(CRB_CTRL_RSP_ADDR)?;
        let layout = CrbBufferLayout::new(cmd_laddr, cmd_haddr, cmd_size, rsp_addr, rsp_size)?;
        layout_opt = Some(layout);

        // Request locality access and wait for grant + valid register status.
        mmio.write_reg32(CRB_LOC_CTRL, CRB_LOC_CTRL_REQUEST_ACCESS)?;
        let mut ready = false;
        for _ in 0..poll_budget {
            let loc_state = mmio.read_reg32(CRB_LOC_STATE)?;
            let loc_sts = mmio.read_reg32(CRB_LOC_STS)?;
            let ctrl_sts = mmio.read_reg32(CRB_CTRL_STS)?;
            if (loc_sts & CRB_LOC_STS_BEEN_SEIZED) != 0 {
                return Err(CrbError::LocalityDenied);
            }
            if (loc_sts & CRB_LOC_STS_GRANTED) != 0 {
                mmio.write_reg32(CRB_CTRL_REQ, CRB_CTRL_REQ_CMD_READY)?;
                let req = mmio.read_reg32(CRB_CTRL_REQ)?;
                if (req & CRB_CTRL_REQ_CMD_READY) == 0 {
                    crb.mark_ready(loc_state, ctrl_sts)?;
                    ready = true;
                    break;
                }
            }
            mmio.pause();
        }
        if !ready {
            return Err(CrbError::Timeout);
        }

        let cmd_len = encode_tpm2_unseal_cmd(handle, &mut cmd_buf)?;
        let hdr = Tpm2Header::decode_be(&cmd_buf[..cmd_len], layout.cmd_size)?;
        crb.submit_command(&hdr, &layout)?;
        mmio.write_cmd(&layout, &cmd_buf[..cmd_len])?;
        mmio.write_reg32(CRB_CTRL_CANCEL, 0)?;
        mmio.write_reg32(CRB_CTRL_START, CRB_CTRL_START_BIT)?;

        let mut done = false;
        for _ in 0..poll_budget {
            let start = mmio.read_reg32(CRB_CTRL_START)?;
            let sts = mmio.read_reg32(CRB_CTRL_STS)?;
            if crb.poll_completion(start, sts)? {
                done = true;
                break;
            }
            mmio.pause();
        }
        if !done {
            let _ = crb.request_cancel();
            let _ = mmio.write_reg32(CRB_CTRL_CANCEL, CRB_CTRL_CANCEL_BIT);
            return Err(CrbError::Timeout);
        }

        let read_len = rsp_buf.len().min(layout.rsp_size as usize);
        mmio.read_rsp(&layout, &mut rsp_buf[..read_len])?;
        decode_tpm2_unseal_rsp(&rsp_buf[..read_len], out)
    })();

    // Always scrub transient secret bytes and relinquish locality.
    zeroize_bytes(&mut cmd_buf);
    zeroize_bytes(&mut rsp_buf);
    if let Some(ref layout) = layout_opt {
        mmio.scrub_buffers(layout);
    }
    let _ = mmio.write_reg32(CRB_CTRL_REQ, CRB_CTRL_REQ_GO_IDLE);
    let _ = mmio.write_reg32(CRB_LOC_CTRL, CRB_LOC_CTRL_RELINQUISH);
    crb.go_idle();
    res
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

    struct MockCrbMmio {
        cmd_size: u32,
        cmd_phys: u64,
        rsp_size: u32,
        rsp_phys: u64,
        loc_state: u32,
        loc_sts: u32,
        ctrl_sts: u32,
        ctrl_req: u32,
        ctrl_start: u32,
        busy_polls: u32,
        last_cmd: [u8; TPM2_UNSEAL_CMD_LEN],
        rsp: [u8; 64],
        scrubbed: bool,
        relinquished: bool,
    }

    impl CrbMmio for MockCrbMmio {
        fn read_reg32(&self, offset: usize) -> Result<u32, CrbError> {
            Ok(match offset {
                CRB_LOC_STATE => self.loc_state,
                CRB_LOC_STS => self.loc_sts,
                CRB_CTRL_REQ => self.ctrl_req,
                CRB_CTRL_STS => self.ctrl_sts,
                CRB_CTRL_START => self.ctrl_start,
                CRB_CTRL_CMD_SIZE => self.cmd_size,
                CRB_CTRL_CMD_LADDR => self.cmd_phys as u32,
                CRB_CTRL_CMD_HADDR => (self.cmd_phys >> 32) as u32,
                CRB_CTRL_RSP_SIZE => self.rsp_size,
                _ => 0,
            })
        }

        fn write_reg32(&mut self, offset: usize, val: u32) -> Result<(), CrbError> {
            match offset {
                CRB_LOC_CTRL if (val & CRB_LOC_CTRL_REQUEST_ACCESS) != 0 => {
                    self.loc_sts |= CRB_LOC_STS_GRANTED;
                    self.loc_state |= CRB_LOC_STATE_TPM_REG_VALID_STS | CRB_LOC_STATE_LOC_ASSIGNED;
                }
                CRB_LOC_CTRL if (val & CRB_LOC_CTRL_RELINQUISH) != 0 => {
                    self.relinquished = true;
                    self.loc_sts = 0;
                }
                CRB_CTRL_REQ if (val & CRB_CTRL_REQ_CMD_READY) != 0 => {
                    self.ctrl_req = 0;
                }
                CRB_CTRL_START if (val & CRB_CTRL_START_BIT) != 0 => {
                    self.ctrl_start = CRB_CTRL_START_BIT;
                }
                _ => {}
            }
            Ok(())
        }

        fn read_reg64(&self, offset: usize) -> Result<u64, CrbError> {
            Ok(match offset {
                CRB_CTRL_RSP_ADDR => self.rsp_phys,
                _ => 0,
            })
        }

        fn write_cmd(&mut self, _layout: &CrbBufferLayout, bytes: &[u8]) -> Result<(), CrbError> {
            self.last_cmd.copy_from_slice(&bytes[..TPM2_UNSEAL_CMD_LEN]);
            Ok(())
        }

        fn read_rsp(&mut self, _layout: &CrbBufferLayout, dst: &mut [u8]) -> Result<(), CrbError> {
            let n = dst.len().min(self.rsp.len());
            dst[..n].copy_from_slice(&self.rsp[..n]);
            Ok(())
        }

        fn scrub_buffers(&mut self, _layout: &CrbBufferLayout) {
            self.scrubbed = true;
            self.last_cmd.fill(0);
            self.rsp.fill(0);
        }

        fn pause(&mut self) {
            if self.busy_polls > 0 {
                self.busy_polls -= 1;
            }
            if self.busy_polls == 0 {
                self.ctrl_start = 0;
            }
        }
    }

    fn build_unseal_ok_rsp(secret: &[u8]) -> [u8; 64] {
        let param_size = (2 + secret.len()) as u32;
        let total = 14 + param_size;
        let mut rsp = [0u8; 64];
        rsp[0..2].copy_from_slice(&TPM2_ST_SESSIONS.to_be_bytes());
        rsp[2..6].copy_from_slice(&total.to_be_bytes());
        rsp[6..10].copy_from_slice(&TPM2_RC_SUCCESS.to_be_bytes());
        rsp[10..14].copy_from_slice(&param_size.to_be_bytes());
        rsp[14..16].copy_from_slice(&(secret.len() as u16).to_be_bytes());
        rsp[16..16 + secret.len()].copy_from_slice(secret);
        rsp
    }

    #[test]
    fn tpm2_unseal_codec_and_crb_transaction() {
        let mut cmd = [0u8; TPM2_UNSEAL_CMD_LEN];
        assert_eq!(encode_tpm2_unseal_cmd(0x8100_0001, &mut cmd), Ok(27));
        assert_eq!(u16::from_be_bytes([cmd[0], cmd[1]]), TPM2_ST_SESSIONS);
        assert_eq!(u32::from_be_bytes([cmd[2], cmd[3], cmd[4], cmd[5]]), 27);
        assert_eq!(
            u32::from_be_bytes([cmd[6], cmd[7], cmd[8], cmd[9]]),
            TPM2_CC_UNSEAL
        );
        assert_eq!(
            u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]),
            0x8100_0001
        );
        assert_eq!(
            u32::from_be_bytes([cmd[18], cmd[19], cmd[20], cmd[21]]),
            TPM2_RS_PW
        );

        let secret = [0xA5u8; 32];
        let mut mock = MockCrbMmio {
            cmd_size: 3968,
            cmd_phys: 0xFED4_0080,
            rsp_size: 3968,
            rsp_phys: 0xFED4_0080,
            loc_state: 0,
            loc_sts: 0,
            ctrl_sts: 0,
            ctrl_req: CRB_CTRL_REQ_CMD_READY,
            ctrl_start: 0,
            busy_polls: 2,
            last_cmd: [0u8; TPM2_UNSEAL_CMD_LEN],
            rsp: build_unseal_ok_rsp(&secret),
            scrubbed: false,
            relinquished: false,
        };
        let mut out = [0u8; 32];
        assert_eq!(
            crb_unseal_persistent_handle(&mut mock, 0, 0x8100_0001, 8, &mut out),
            Ok(32)
        );
        assert_eq!(out, secret);
        assert!(mock.scrubbed);
        assert!(mock.relinquished);

        // Missing handle returns TpmError(TPM2_RC_HANDLE) and still scrubs/relinquishes.
        let mut err_rsp = [0u8; 64];
        err_rsp[0..2].copy_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
        err_rsp[2..6].copy_from_slice(&10u32.to_be_bytes());
        err_rsp[6..10].copy_from_slice(&TPM2_RC_HANDLE.to_be_bytes());
        mock.rsp = err_rsp;
        mock.scrubbed = false;
        mock.relinquished = false;
        mock.busy_polls = 1;
        out.fill(0);
        assert_eq!(
            crb_unseal_persistent_handle(&mut mock, 0, 0x8100_0001, 8, &mut out),
            Err(CrbError::TpmError(TPM2_RC_HANDLE))
        );
        assert_eq!(out, [0u8; 32]);
        assert!(mock.scrubbed);
        assert!(mock.relinquished);

        // Output buffer too small fails closed without copying.
        let mut small = [0u8; 16];
        assert_eq!(
            decode_tpm2_unseal_rsp(&build_unseal_ok_rsp(&secret), &mut small),
            Err(CrbError::OutputTooSmall)
        );
        assert_eq!(small, [0u8; 16]);
    }
}
