//! Pure-safe EDID 1.3/1.4 base-block parser and atomic KMS/CRTC/connector
//! modeset validator for `nvidia-modeset` and `nvidia-drm`.
//!
//! Zero `unsafe`, zero heap allocation (`no_std`), and zero `kani::assume`
//! formal verification harnesses.

/// Standard EDID 1.x base block length in bytes.
pub const EDID_BLOCK_SIZE: usize = 128;
/// Required 8-byte EDID 1.x header magic.
pub const EDID_HEADER: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
/// Maximum connectors tracked by [`ModesetState`].
pub const MAX_CONNECTORS: usize = 4;
/// Maximum CRTCs tracked by [`ModesetState`].
pub const MAX_CRTCS: usize = 4;
/// Required scanout framebuffer pitch alignment in bytes.
pub const FB_PITCH_ALIGN: u32 = 64;
/// Page size for framebuffer size alignment.
pub const FB_PAGE_SIZE: u64 = 4096;

/// Errors returned while parsing an EDID base block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdidError {
    /// Input buffer is shorter than [`EDID_BLOCK_SIZE`].
    Truncated,
    /// First 8 bytes do not match [`EDID_HEADER`].
    BadHeader,
    /// Modulo-256 sum of the 128-byte block is non-zero.
    BadChecksum,
    /// Unsupported EDID major version (only version 1 is accepted).
    UnsupportedVersion,
    /// Manufacturer PNP ID contains a non-letter 5-bit code.
    InvalidManufacturer,
    /// Preferred Detailed Timing Descriptor is absent or malformed.
    InvalidTiming,
}

/// Display timing mode (matching DRM/KMS `drm_mode_modeinfo` semantics).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayMode {
    /// Pixel clock in kHz (`> 0`).
    pub clock_khz: u32,
    /// Active horizontal pixels (`> 0`).
    pub h_active: u16,
    /// Horizontal sync start (`>= h_active`).
    pub h_sync_start: u16,
    /// Horizontal sync end (`> h_sync_start`).
    pub h_sync_end: u16,
    /// Total horizontal pixels (`> h_sync_end`).
    pub h_total: u16,
    /// Active vertical lines (`> 0`).
    pub v_active: u16,
    /// Vertical sync start (`>= v_active`).
    pub v_sync_start: u16,
    /// Vertical sync end (`> v_sync_start`).
    pub v_sync_end: u16,
    /// Total vertical lines (`> v_sync_end`).
    pub v_total: u16,
}

impl DisplayMode {
    /// Validates strict timing ordering and non-zero pixel clock.
    pub const fn validate(&self) -> Result<(), KmsError> {
        if self.clock_khz == 0
            || self.h_active == 0
            || self.v_active == 0
            || self.h_sync_start < self.h_active
            || self.h_sync_end <= self.h_sync_start
            || self.h_total <= self.h_sync_end
            || self.v_sync_start < self.v_active
            || self.v_sync_end <= self.v_sync_start
            || self.v_total <= self.v_sync_end
        {
            return Err(KmsError::InvalidMode);
        }
        Ok(())
    }

    /// Computes vertical refresh rate in integer Hz (rounded down), or `None`
    /// if the mode is invalid or division would overflow/zero.
    pub const fn refresh_hz(&self) -> Option<u32> {
        if self.validate().is_err() {
            return None;
        }
        let Some(px_per_sec) = (self.clock_khz as u64).checked_mul(1000) else {
            return None;
        };
        let Some(px_per_frame) = (self.h_total as u64).checked_mul(self.v_total as u64) else {
            return None;
        };
        if px_per_frame == 0 {
            return None;
        }
        let hz = px_per_sec / px_per_frame;
        if hz == 0 || hz > u32::MAX as u64 {
            None
        } else {
            Some(hz as u32)
        }
    }
}

/// Parsed EDID 1.3/1.4 base block metadata and preferred timing mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdidInfo {
    /// Three uppercase ASCII PNP manufacturer letters (e.g. `b"DEL"`).
    pub manufacturer: [u8; 3],
    /// Manufacturer product code (little-endian).
    pub product_code: u16,
    /// EDID major version (always `1`).
    pub version: u8,
    /// EDID minor revision (e.g. `3` or `4`).
    pub revision: u8,
    /// Manufacture year (1990 + byte), or `0` if unspecified.
    pub year: u16,
    /// Number of trailing 128-byte extension blocks declared.
    pub extension_blocks: u8,
    /// Preferred mode from Detailed Timing Descriptor 0.
    pub preferred_mode: DisplayMode,
}

fn decode_pnp_char(bits: u8) -> Result<u8, EdidError> {
    if (1..=26).contains(&bits) {
        Ok(b'A' + (bits - 1))
    } else {
        Err(EdidError::InvalidManufacturer)
    }
}

fn parse_dtd(dtd: &[u8]) -> Result<DisplayMode, EdidError> {
    let clock_10khz = u16::from_le_bytes([dtd[0], dtd[1]]);
    if clock_10khz == 0 {
        return Err(EdidError::InvalidTiming);
    }
    let h_active = u16::from(dtd[2]) | (u16::from(dtd[4] >> 4) << 8);
    let h_blank = u16::from(dtd[3]) | (u16::from(dtd[4] & 0x0f) << 8);
    let v_active = u16::from(dtd[5]) | (u16::from(dtd[7] >> 4) << 8);
    let v_blank = u16::from(dtd[6]) | (u16::from(dtd[7] & 0x0f) << 8);

    let h_sync_off = u16::from(dtd[8]) | (u16::from((dtd[11] >> 6) & 0x03) << 8);
    let h_sync_width = u16::from(dtd[9]) | (u16::from((dtd[11] >> 4) & 0x03) << 8);
    let v_sync_off = u16::from(dtd[10] >> 4) | (u16::from((dtd[11] >> 2) & 0x03) << 4);
    let v_sync_width = u16::from(dtd[10] & 0x0f) | (u16::from(dtd[11] & 0x03) << 4);

    let h_sync_start = h_active
        .checked_add(h_sync_off)
        .ok_or(EdidError::InvalidTiming)?;
    let h_sync_end = h_sync_start
        .checked_add(h_sync_width)
        .ok_or(EdidError::InvalidTiming)?;
    let h_total = h_active
        .checked_add(h_blank)
        .ok_or(EdidError::InvalidTiming)?;

    let v_sync_start = v_active
        .checked_add(v_sync_off)
        .ok_or(EdidError::InvalidTiming)?;
    let v_sync_end = v_sync_start
        .checked_add(v_sync_width)
        .ok_or(EdidError::InvalidTiming)?;
    let v_total = v_active
        .checked_add(v_blank)
        .ok_or(EdidError::InvalidTiming)?;

    let mode = DisplayMode {
        clock_khz: u32::from(clock_10khz) * 10,
        h_active,
        h_sync_start,
        h_sync_end,
        h_total,
        v_active,
        v_sync_start,
        v_sync_end,
        v_total,
    };
    mode.validate().map_err(|_| EdidError::InvalidTiming)?;
    Ok(mode)
}

/// Parses and validates an EDID 1.x 128-byte base block.
pub fn parse_edid(block: &[u8]) -> Result<EdidInfo, EdidError> {
    if block.len() < EDID_BLOCK_SIZE {
        return Err(EdidError::Truncated);
    }
    let block = &block[..EDID_BLOCK_SIZE];
    if block[..8] != EDID_HEADER {
        return Err(EdidError::BadHeader);
    }
    let mut sum = 0u8;
    let mut i = 0;
    while i < EDID_BLOCK_SIZE {
        sum = sum.wrapping_add(block[i]);
        i += 1;
    }
    if sum != 0 {
        return Err(EdidError::BadChecksum);
    }
    let version = block[18];
    let revision = block[19];
    if version != 1 {
        return Err(EdidError::UnsupportedVersion);
    }
    let mfg_be = u16::from_be_bytes([block[8], block[9]]);
    let manufacturer = [
        decode_pnp_char(((mfg_be >> 10) & 0x1f) as u8)?,
        decode_pnp_char(((mfg_be >> 5) & 0x1f) as u8)?,
        decode_pnp_char((mfg_be & 0x1f) as u8)?,
    ];
    let product_code = u16::from_le_bytes([block[10], block[11]]);
    let year = if block[17] == 0 {
        0
    } else {
        1990u16 + u16::from(block[17])
    };
    let preferred_mode = parse_dtd(&block[54..72])?;
    Ok(EdidInfo {
        manufacturer,
        product_code,
        version,
        revision,
        year,
        extension_blocks: block[126],
        preferred_mode,
    })
}

/// Scanout framebuffer geometry bound during atomic modeset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanoutFb {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Row stride in bytes (must be 64-byte aligned).
    pub pitch: u32,
    /// Total allocated framebuffer size in bytes (page aligned).
    pub size_bytes: u64,
    /// DRM fourcc format code (e.g. `XR24`).
    pub fourcc: u32,
}

impl ScanoutFb {
    /// Validates alignment and containment for scanning out `mode`.
    pub const fn validate_for_mode(&self, mode: &DisplayMode) -> Result<(), KmsError> {
        if self.size_bytes == 0
            || (self.size_bytes & (FB_PAGE_SIZE - 1)) != 0
            || self.pitch == 0
            || (self.pitch & (FB_PITCH_ALIGN - 1)) != 0
            || self.width < mode.h_active as u32
            || self.height < mode.v_active as u32
        {
            return Err(KmsError::InvalidFramebuffer);
        }
        let Some(needed) = (self.pitch as u64).checked_mul(self.height as u64) else {
            return Err(KmsError::InvalidFramebuffer);
        };
        if needed > self.size_bytes {
            return Err(KmsError::InvalidFramebuffer);
        }
        Ok(())
    }
}

/// Errors returned by KMS/CRTC validation and atomic modeset commits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KmsError {
    /// Timing mode failed ordering or non-zero checks.
    InvalidMode,
    /// Framebuffer geometry, alignment, or backing size is invalid for the mode.
    InvalidFramebuffer,
    /// Connector index out of range.
    BadConnector,
    /// CRTC index out of range.
    BadCrtc,
    /// Connector is not currently connected.
    Disconnected,
    /// Connector is already driven by a different active CRTC.
    ConnectorBusy,
}

/// State of one display output connector (DP / HDMI).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectorState {
    /// Whether a display sink is detected.
    pub connected: bool,
    /// Parsed EDID metadata when present.
    pub edid: Option<EdidInfo>,
    /// Index of the CRTC currently scanning out to this connector.
    pub active_crtc: Option<usize>,
}

impl ConnectorState {
    /// Creates a disconnected connector.
    pub const fn disconnected() -> Self {
        Self {
            connected: false,
            edid: None,
            active_crtc: None,
        }
    }
}

/// State of one display scanout CRTC pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrtcState {
    /// Whether the CRTC is actively scanning out.
    pub enabled: bool,
    /// Bound connector index when enabled.
    pub connector_idx: Option<usize>,
    /// Active timing mode when enabled.
    pub mode: Option<DisplayMode>,
    /// Bound scanout framebuffer when enabled.
    pub fb: Option<ScanoutFb>,
}

impl CrtcState {
    /// Creates a disabled CRTC.
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            connector_idx: None,
            mode: None,
            fb: None,
        }
    }
}

/// Pure-safe atomic KMS modeset state for up to 4 CRTCs and 4 connectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModesetState {
    /// Display output connectors.
    pub connectors: [ConnectorState; MAX_CONNECTORS],
    /// Display CRTC pipelines.
    pub crtcs: [CrtcState; MAX_CRTCS],
    /// Monotonic atomic commit counter.
    pub commits: u64,
}

impl Default for ModesetState {
    fn default() -> Self {
        Self::new()
    }
}

impl ModesetState {
    /// Creates a dormant modeset state with all connectors disconnected and
    /// all CRTCs disabled.
    pub const fn new() -> Self {
        Self {
            connectors: [ConnectorState::disconnected(); MAX_CONNECTORS],
            crtcs: [CrtcState::disabled(); MAX_CRTCS],
            commits: 0,
        }
    }

    /// Count of currently connected connectors.
    pub const fn connected_count(&self) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < MAX_CONNECTORS {
            if self.connectors[i].connected {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Count of currently enabled CRTCs.
    pub const fn active_crtc_count(&self) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < MAX_CRTCS {
            if self.crtcs[i].enabled {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Marks `connector_idx` connected with optional validated EDID metadata.
    pub const fn set_connected(
        &mut self,
        connector_idx: usize,
        edid: Option<EdidInfo>,
    ) -> Result<(), KmsError> {
        if connector_idx >= MAX_CONNECTORS {
            return Err(KmsError::BadConnector);
        }
        self.connectors[connector_idx].connected = true;
        self.connectors[connector_idx].edid = edid;
        Ok(())
    }

    /// Disconnects `connector_idx`, disabling any CRTC driving it.
    pub const fn disconnect(&mut self, connector_idx: usize) -> Result<(), KmsError> {
        if connector_idx >= MAX_CONNECTORS {
            return Err(KmsError::BadConnector);
        }
        if let Some(crtc_idx) = self.connectors[connector_idx].active_crtc
            && crtc_idx < MAX_CRTCS
        {
            self.crtcs[crtc_idx] = CrtcState::disabled();
        }
        self.connectors[connector_idx] = ConnectorState::disconnected();
        Ok(())
    }

    /// Atomically validates and commits `(crtc_idx, connector_idx, mode, fb)`.
    /// On any error, no CRTC or connector state is mutated.
    pub const fn commit_modeset(
        &mut self,
        crtc_idx: usize,
        connector_idx: usize,
        mode: DisplayMode,
        fb: ScanoutFb,
    ) -> Result<(), KmsError> {
        if crtc_idx >= MAX_CRTCS {
            return Err(KmsError::BadCrtc);
        }
        if connector_idx >= MAX_CONNECTORS {
            return Err(KmsError::BadConnector);
        }
        if let Err(e) = mode.validate() {
            return Err(e);
        }
        if let Err(e) = fb.validate_for_mode(&mode) {
            return Err(e);
        }
        if !self.connectors[connector_idx].connected {
            return Err(KmsError::Disconnected);
        }
        if let Some(owner) = self.connectors[connector_idx].active_crtc
            && owner != crtc_idx
        {
            return Err(KmsError::ConnectorBusy);
        }
        // Release any previous connector bound to this CRTC.
        if let Some(prev_conn) = self.crtcs[crtc_idx].connector_idx
            && prev_conn < MAX_CONNECTORS
            && prev_conn != connector_idx
        {
            self.connectors[prev_conn].active_crtc = None;
        }
        self.connectors[connector_idx].active_crtc = Some(crtc_idx);
        self.crtcs[crtc_idx] = CrtcState {
            enabled: true,
            connector_idx: Some(connector_idx),
            mode: Some(mode),
            fb: Some(fb),
        };
        self.commits = self.commits.saturating_add(1);
        Ok(())
    }

    /// Disables `crtc_idx` and clears its connector binding.
    pub const fn disable_crtc(&mut self, crtc_idx: usize) -> Result<(), KmsError> {
        if crtc_idx >= MAX_CRTCS {
            return Err(KmsError::BadCrtc);
        }
        if let Some(conn_idx) = self.crtcs[crtc_idx].connector_idx
            && conn_idx < MAX_CONNECTORS
        {
            self.connectors[conn_idx].active_crtc = None;
        }
        self.crtcs[crtc_idx] = CrtcState::disabled();
        self.commits = self.commits.saturating_add(1);
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn edid_dtd_and_pnp_decode_sound() {
        let pnp_bits: u8 = kani::any();
        if let Ok(ch) = decode_pnp_char(pnp_bits) {
            assert!((b'A'..=b'Z').contains(&ch));
        }
        let dtd: [u8; 18] = kani::any();
        if let Ok(mode) = parse_dtd(&dtd) {
            assert!(mode.validate().is_ok());
            assert!(mode.clock_khz >= 10);
            assert!(mode.h_total > mode.h_active);
            assert!(mode.v_total > mode.v_active);
        }
    }

    #[kani::proof]
    fn kms_validate_mode_orders_timings_strictly() {
        let mode = DisplayMode {
            clock_khz: kani::any(),
            h_active: kani::any(),
            h_sync_start: kani::any(),
            h_sync_end: kani::any(),
            h_total: kani::any(),
            v_active: kani::any(),
            v_sync_start: kani::any(),
            v_sync_end: kani::any(),
            v_total: kani::any(),
        };
        if mode.validate().is_ok() {
            assert!(mode.clock_khz > 0);
            assert!(mode.h_active > 0 && mode.h_active <= mode.h_sync_start);
            assert!(mode.h_sync_start < mode.h_sync_end && mode.h_sync_end < mode.h_total);
            assert!(mode.v_active > 0 && mode.v_active <= mode.v_sync_start);
            assert!(mode.v_sync_start < mode.v_sync_end && mode.v_sync_end < mode.v_total);
        }
    }

    #[kani::proof]
    fn kms_atomic_commit_checks_fb_bounds() {
        let mut kms = ModesetState::new();
        let mode = DisplayMode {
            clock_khz: kani::any(),
            h_active: kani::any(),
            h_sync_start: kani::any(),
            h_sync_end: kani::any(),
            h_total: kani::any(),
            v_active: kani::any(),
            v_sync_start: kani::any(),
            v_sync_end: kani::any(),
            v_total: kani::any(),
        };
        let fb = ScanoutFb {
            width: kani::any(),
            height: kani::any(),
            pitch: kani::any(),
            size_bytes: kani::any(),
            fourcc: kani::any(),
        };
        let connect: bool = kani::any();
        if connect {
            let _ = kms.set_connected(0, None);
        }
        if kms.commit_modeset(0, 0, mode, fb).is_ok() {
            assert!(connect);
            assert!(kms.crtcs[0].enabled);
            assert!(fb.validate_for_mode(&mode).is_ok());
            assert!(mode.validate().is_ok());
        } else {
            assert!(!kms.crtcs[0].enabled);
            assert_eq!(kms.commits, 0);
        }
    }
}
