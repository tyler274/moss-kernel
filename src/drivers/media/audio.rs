//! Audio driver wiring for PCIe Intel HDA and USB Audio Class devices.
//!
//! Built entirely without `unsafe` on top of [`libkernel_media::hda`],
//! [`libkernel_media::uac`], [`libkernel_media::iso_ring`], and
//! [`libkernel_media::uapi`]. Exposes `/dev/snd/controlC{n}` and
//! `/dev/snd/pcmC{n}D0{p,c}` character devices on demand when matching
//! controllers or USB audio descriptors are attached.

use alloc::{
    boxed::Box, collections::btree_map::BTreeMap, format, string::String, sync::Arc, vec, vec::Vec,
};
use async_trait::async_trait;
use core::sync::atomic::{AtomicU64, Ordering};

use libkernel::{
    driver::CharDevDescriptor,
    error::{KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
};
use libkernel_media::{
    AlsaPcmCaps, AlsaPcmHwParams, AlsaPcmInfo, AlsaPcmState, AlsaPcmStateMachine, AlsaPcmStatus,
    AlsaPcmSwParams, CorbRing, HdaPciId, HdaQuirks, IsoPcmRing, IsoRingStats, IsoSyncType,
    MediaUapiError, PcmSampleFormat, RirbRing, SND_PCM_HW_PARAMS_SIZE, SND_PCM_SW_PARAMS_SIZE,
    SNDRV_PCM_FORMAT_S16_LE, SNDRV_PCM_FORMAT_S24_LE, SNDRV_PCM_FORMAT_S32_LE,
    SNDRV_PCM_IOCTL_DELAY, SNDRV_PCM_IOCTL_DRAIN, SNDRV_PCM_IOCTL_DROP, SNDRV_PCM_IOCTL_HW_FREE,
    SNDRV_PCM_IOCTL_HW_PARAMS, SNDRV_PCM_IOCTL_HW_REFINE, SNDRV_PCM_IOCTL_HWSYNC,
    SNDRV_PCM_IOCTL_INFO, SNDRV_PCM_IOCTL_PAUSE, SNDRV_PCM_IOCTL_PREPARE, SNDRV_PCM_IOCTL_PVERSION,
    SNDRV_PCM_IOCTL_RESET, SNDRV_PCM_IOCTL_START, SNDRV_PCM_IOCTL_STATUS,
    SNDRV_PCM_IOCTL_SW_PARAMS, SNDRV_PCM_STREAM_CAPTURE, SNDRV_PCM_STREAM_PLAYBACK,
    SNDRV_PCM_VERSION, StreamFormat, UacDescriptor, UacDescriptorIter, UacQuirks, UacVersion,
    UsbAudioProfile, UsbId, lookup_cyrene_usb_audio, nominal_feedback_q16_16,
    profile_supports_rate,
};
use log::info;

use crate::{
    drivers::{CharDriver, DriverManager, OpenableDevice, fs::dev::devfs},
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice, validate_user_buf},
    sync::SpinLock,
};

/// Frames buffered in each lock-free SPSC isochronous PCM ring (power of two).
pub const PCM_RING_FRAMES: usize = 4096;

/// PCI class/subclass for Intel High Definition Audio controllers.
#[cfg(target_arch = "x86_64")]
const PCI_CLASS_MULTIMEDIA: u8 = 0x04;
#[cfg(target_arch = "x86_64")]
const PCI_SUBCLASS_HDA: u8 = 0x03;

/// Minor stride per sound card: `+0` control, `+1` playback, `+2` capture.
const SND_MINOR_STRIDE: u64 = 8;
const SND_MINOR_CTRL_OFF: u64 = 0;
const SND_MINOR_PLAY_OFF: u64 = 1;
const SND_MINOR_CAP_OFF: u64 = 2;

/// Default PCM sample rate for initial HDA/UAC stream configuration.
const DEFAULT_SAMPLE_RATE_HZ: u32 = 48_000;
/// USB High-Speed microframes per second for UAC2 Q16.16 nominal feedback math.
const USB_HS_PACKETS_PER_SEC: u32 = 8_000;

/// HDA global register window used for capability and status inspection.
#[cfg(target_arch = "x86_64")]
const HDA_CAP_WINDOW_BYTES: usize = 0x40;

#[cfg(target_arch = "x86_64")]
mod hda_regs {
    use libkernel_media::hda::{
        HDA_REG_GCAP, HDA_REG_GCTL, HDA_REG_STATESTS, HDA_REG_VMAJ, HDA_REG_VMIN, HDA_REG_WALLCLK,
    };
    use moss_ostd::typed_io::{Reg, Ro, Rw};

    pub const GCAP: Reg<u16, HDA_REG_GCAP, Ro> = Reg::new();
    pub const VMIN: Reg<u8, HDA_REG_VMIN, Ro> = Reg::new();
    pub const VMAJ: Reg<u8, HDA_REG_VMAJ, Ro> = Reg::new();
    pub const GCTL: Reg<u32, HDA_REG_GCTL, Rw> = Reg::new();
    pub const STATESTS: Reg<u16, HDA_REG_STATESTS, Ro> = Reg::new();
    pub const WALLCLK: Reg<u32, HDA_REG_WALLCLK, Ro> = Reg::new();
}

/// Direction of a PCM stream device node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcmDirection {
    /// Host-to-device playback (`pcmC{n}D0p`).
    Playback,
    /// Device-to-host capture (`pcmC{n}D0c`).
    Capture,
}

/// Backing bus type for a registered sound card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioBusInfo {
    /// PCIe Intel HDA controller.
    PciHda {
        id: HdaPciId,
        version_major: u8,
        version_minor: u8,
        gcap: u16,
        statests: u16,
        wallclk: u32,
        corb_depth: u16,
        rirb_depth: u16,
        expects_eld: bool,
        quirks: HdaQuirks,
        bar0_mapped: bool,
    },
    /// USB Audio Class 1.0/2.0 device.
    UsbAudio {
        id: UsbId,
        version: UacVersion,
        sync_type: IsoSyncType,
        sample_format: PcmSampleFormat,
        capture_channels: u8,
        playback_channels: u8,
        nominal_feedback_q16_16: Option<u32>,
        descriptor_count: usize,
        quirks: UacQuirks,
    },
}

/// Read-only snapshot describing one registered sound card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioDeviceSummary {
    /// ALSA card index (`C{card}`).
    pub card: usize,
    /// Human-readable device name.
    pub name: String,
    /// Active sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Registered control node name under `/dev/snd`.
    pub control_node: String,
    /// Registered playback node name under `/dev/snd`, if present.
    pub playback_node: Option<String>,
    /// Registered capture node name under `/dev/snd`, if present.
    pub capture_node: Option<String>,
    /// Bus-specific metadata and quirks.
    pub bus: AudioBusInfo,
}

/// Result returned by [`attach_usb_audio`] when a device is accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbAudioAttachment {
    /// Card summary registered under `/dev/snd`.
    pub summary: AudioDeviceSummary,
    /// Matched Cyrene profile name, if known.
    pub cyrene_profile: Option<&'static str>,
}

/// Multi-fd-safe wrapper around the lock-free SPSC [`IsoPcmRing`].
///
/// Separate `producer_lock` and `consumer_lock` serialize concurrent writers
/// and concurrent readers respectively without blocking a single producer
/// against a single consumer.
struct SerializedPcmRing {
    ring: IsoPcmRing<PCM_RING_FRAMES>,
    producer_lock: SpinLock<()>,
    consumer_lock: SpinLock<()>,
    fsm: SpinLock<AlsaPcmStateMachine>,
    appl_ptr: AtomicU64,
    hw_ptr: AtomicU64,
    avail_max: AtomicU64,
}

impl SerializedPcmRing {
    const fn new() -> Self {
        Self {
            ring: IsoPcmRing::new(),
            producer_lock: SpinLock::new(()),
            consumer_lock: SpinLock::new(()),
            fsm: SpinLock::new(AlsaPcmStateMachine::new()),
            appl_ptr: AtomicU64::new(0),
            hw_ptr: AtomicU64::new(0),
            avail_max: AtomicU64::new(0),
        }
    }

    fn write_frames(&self, frames: &[u32], sof: u16) -> (usize, usize) {
        let _guard = self.producer_lock.lock_save_irq();
        let (accepted, dropped) = self.ring.write_frames(frames, sof);
        if accepted > 0 {
            self.appl_ptr.fetch_add(accepted as u64, Ordering::Relaxed);
            let avail = self.ring.len() as u64;
            let _ = self.avail_max.fetch_max(avail, Ordering::Relaxed);
        }
        (accepted, dropped)
    }

    fn read_frames(&self, dst: &mut [u32]) -> (usize, usize) {
        let _guard = self.consumer_lock.lock_save_irq();
        let (taken, silence) = self.ring.read_frames(dst);
        if taken > 0 {
            self.hw_ptr.fetch_add(taken as u64, Ordering::Relaxed);
        }
        (taken, silence)
    }

    fn len(&self) -> usize {
        self.ring.len()
    }

    fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    fn stats(&self) -> IsoRingStats {
        self.ring.stats()
    }

    fn drain_and_reset(&self) {
        // Consistent lock ordering (`producer_lock` before `consumer_lock`)
        // prevents concurrent writers from refilling the ring while draining.
        let _prod = self.producer_lock.lock_save_irq();
        let _cons = self.consumer_lock.lock_save_irq();
        let mut scratch = [0u32; 256];
        let mut drained = 0usize;
        while drained < PCM_RING_FRAMES && !self.ring.is_empty() {
            let (taken, _silence) = self.ring.read_frames(&mut scratch);
            if taken == 0 {
                break;
            }
            drained = drained.saturating_add(taken);
        }
        self.appl_ptr.store(0, Ordering::Release);
        self.hw_ptr.store(0, Ordering::Release);
        self.avail_max.store(0, Ordering::Release);
    }

    fn status(&self, direction: PcmDirection) -> AlsaPcmStatus {
        let state = self.fsm.lock_save_irq().state();
        let queued = self.ring.len() as u64;
        let avail = match direction {
            PcmDirection::Playback => (PCM_RING_FRAMES as u64).saturating_sub(queued),
            PcmDirection::Capture => queued,
        };
        let stats = self.ring.stats();
        AlsaPcmStatus {
            state,
            appl_ptr: self.appl_ptr.load(Ordering::Acquire),
            hw_ptr: self.hw_ptr.load(Ordering::Acquire),
            avail,
            avail_max: self.avail_max.load(Ordering::Acquire),
            overrange: match direction {
                PcmDirection::Playback => stats.overrun_drops,
                PcmDirection::Capture => stats.underrun_frames,
            },
        }
    }
}

struct AudioCard {
    summary: AudioDeviceSummary,
    playback_ring: Option<Arc<SerializedPcmRing>>,
    capture_ring: Option<Arc<SerializedPcmRing>>,
    _corb: Option<CorbRing>,
    _rirb: Option<RirbRing>,
    _default_format: Option<StreamFormat>,
    sof_seq: AtomicU64,
}

impl AudioCard {
    fn pcm_caps(&self, direction: PcmDirection) -> AlsaPcmCaps {
        let (max_channels, pcm_format, sample_bits) = match self.summary.bus {
            AudioBusInfo::PciHda { .. } => (2, SNDRV_PCM_FORMAT_S16_LE, 16),
            AudioBusInfo::UsbAudio {
                sample_format,
                capture_channels,
                playback_channels,
                ..
            } => {
                let ch = match direction {
                    PcmDirection::Playback => playback_channels,
                    PcmDirection::Capture => capture_channels,
                };
                let (fmt, bits) = match sample_format {
                    PcmSampleFormat::S16Le => (SNDRV_PCM_FORMAT_S16_LE, 16),
                    PcmSampleFormat::S24Le | PcmSampleFormat::S24_3Le => {
                        (SNDRV_PCM_FORMAT_S24_LE, 24)
                    }
                    PcmSampleFormat::S32Le => (SNDRV_PCM_FORMAT_S32_LE, 32),
                };
                (u32::from(ch.max(1)), fmt, bits)
            }
        };
        AlsaPcmCaps {
            sample_rate_hz: self.summary.sample_rate_hz,
            max_channels,
            pcm_format,
            sample_bits,
            ring_capacity_frames: PCM_RING_FRAMES as u32,
        }
    }

    fn pcm_info(&self, direction: PcmDirection) -> AlsaPcmInfo {
        let stream = match direction {
            PcmDirection::Playback => SNDRV_PCM_STREAM_PLAYBACK,
            PcmDirection::Capture => SNDRV_PCM_STREAM_CAPTURE,
        };
        AlsaPcmInfo::new(
            self.summary.card as u32,
            0,
            stream,
            self.summary.control_node.as_bytes(),
            self.summary.name.as_bytes(),
            b"subdevice #0",
        )
    }
}

struct SndState {
    major: Option<u64>,
    next_card_index: usize,
    cards: BTreeMap<usize, Arc<AudioCard>>,
    devices: BTreeMap<u64, Arc<dyn OpenableDevice>>,
    node_names: Vec<String>,
}

impl SndState {
    const fn new() -> Self {
        Self {
            major: None,
            next_card_index: 0,
            cards: BTreeMap::new(),
            devices: BTreeMap::new(),
            node_names: Vec::new(),
        }
    }

    fn reserve_card_index(&mut self) -> Result<(usize, u64)> {
        let idx = self.next_card_index;
        let base_minor = u64::try_from(idx)
            .ok()
            .and_then(|v| v.checked_mul(SND_MINOR_STRIDE))
            .ok_or(KernelError::Overflow)?;
        self.next_card_index = idx.checked_add(1).ok_or(KernelError::Overflow)?;
        Ok((idx, base_minor))
    }

    fn find_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        self.devices.get(&minor).cloned()
    }
}

static SND_STATE: SpinLock<SndState> = SpinLock::new(SndState::new());

struct SndCharDriver;

impl CharDriver for SndCharDriver {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        SND_STATE.lock_save_irq().find_device(minor)
    }
}

struct SndControlOpenable(Arc<AudioCard>);

impl OpenableDevice for SndControlOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(SndControlFileOps {
                card: Arc::clone(&self.0),
            }),
            flags,
        )))
    }
}

struct SndPcmOpenable {
    card: Arc<AudioCard>,
    direction: PcmDirection,
    ring: Arc<SerializedPcmRing>,
}

impl OpenableDevice for SndPcmOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(SndPcmFileOps {
                card: Arc::clone(&self.card),
                direction: self.direction,
                ring: Arc::clone(&self.ring),
            }),
            flags,
        )))
    }
}

fn map_uapi_err(err: MediaUapiError) -> KernelError {
    match err {
        MediaUapiError::Truncated | MediaUapiError::InvalidArgument => KernelError::InvalidValue,
        MediaUapiError::BadState => KernelError::OpNotSupported,
        MediaUapiError::Busy => KernelError::InUse,
    }
}

fn format_ring_stats(prefix: &str, stats: &IsoRingStats) -> String {
    format!(
        "{prefix}: written={} read={} overrun={} underrun={} reclaimed={} sof_gaps={}\n",
        stats.written_frames,
        stats.read_frames,
        stats.overrun_drops,
        stats.underrun_events,
        stats.reclaimed_frames,
        stats.sof_discontinuities
    )
}

fn render_card_info(card: &AudioCard) -> String {
    let mut out = format!(
        "card={} name=\"{}\" rate_hz={}\n",
        card.summary.card, card.summary.name, card.summary.sample_rate_hz
    );
    match card.summary.bus {
        AudioBusInfo::PciHda {
            id,
            version_major,
            version_minor,
            gcap,
            statests,
            expects_eld,
            quirks,
            bar0_mapped,
            ..
        } => {
            out.push_str(&format!(
                "bus=pci_hda id={:04x}:{:04x} ver={}.{} gcap={:#06x} statests={:#06x} eld={} quirks={:#x} bar0_mapped={}\n",
                id.vendor_id,
                id.device_id,
                version_major,
                version_minor,
                gcap,
                statests,
                expects_eld,
                quirks.bits(),
                bar0_mapped
            ));
        }
        AudioBusInfo::UsbAudio {
            id,
            version,
            sync_type,
            capture_channels,
            playback_channels,
            nominal_feedback_q16_16,
            descriptor_count,
            quirks,
            ..
        } => {
            out.push_str(&format!(
                "bus=usb_audio id={:04x}:{:04x} ver={version:?} sync={sync_type:?} ch_in={capture_channels} ch_out={playback_channels} fb_q16_16={nominal_feedback_q16_16:?} descs={descriptor_count} quirks={:#x}\n",
                id.vendor_id,
                id.product_id,
                quirks.bits()
            ));
        }
    }
    if let Some(ref ring) = card.playback_ring {
        out.push_str(&format_ring_stats("playback", &ring.stats()));
    }
    if let Some(ref ring) = card.capture_ring {
        out.push_str(&format_ring_stats("capture", &ring.stats()));
    }
    out
}

struct SndControlFileOps {
    card: Arc<AudioCard>,
}

#[async_trait]
impl FileOps for SndControlFileOps {
    async fn readat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        let info = render_card_info(&self.card);
        let bytes = info.as_bytes();
        let off = usize::try_from(offset).unwrap_or(bytes.len());
        if off >= bytes.len() || count == 0 {
            return Ok(0);
        }
        let n = (bytes.len() - off).min(count);
        validate_user_buf(buf, n).map_err(|_| KernelError::Fault)?;
        copy_to_user_slice(&bytes[off..off + n], buf).await?;
        Ok(n)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::OpNotSupported)
    }
}

struct SndPcmFileOps {
    card: Arc<AudioCard>,
    direction: PcmDirection,
    ring: Arc<SerializedPcmRing>,
}

#[async_trait]
impl FileOps for SndPcmFileOps {
    async fn read(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        let frames_req = count / size_of::<u32>();
        if frames_req == 0 {
            return Err(KernelError::InvalidValue);
        }
        if ctx.flags.contains(OpenFlags::O_NONBLOCK) && self.ring.is_empty() {
            return Err(KernelError::TryAgain);
        }
        let clamped = frames_req.min(PCM_RING_FRAMES);
        let mut frames = vec![0u32; clamped];
        let (taken, _silence) = self.ring.read_frames(&mut frames);
        let out_frames = match self.direction {
            PcmDirection::Capture => frames.len(),
            PcmDirection::Playback => taken,
        };
        if out_frames == 0 {
            return Ok(0);
        }
        let mut raw = Vec::with_capacity(out_frames * size_of::<u32>());
        for frame in &frames[..out_frames] {
            raw.extend_from_slice(&frame.to_le_bytes());
        }
        validate_user_buf(buf, raw.len()).map_err(|_| KernelError::Fault)?;
        copy_to_user_slice(&raw, buf).await?;
        Ok(raw.len())
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::SeekPipe)
    }

    async fn write(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        let frames_req = count / size_of::<u32>();
        if frames_req == 0 {
            return Err(KernelError::InvalidValue);
        }
        let clamped = frames_req.min(PCM_RING_FRAMES);
        let byte_len = clamped * size_of::<u32>();
        validate_user_buf(buf, byte_len).map_err(|_| KernelError::Fault)?;
        let mut raw = vec![0u8; byte_len];
        copy_from_user_slice(buf, &mut raw).await?;

        let mut frames = Vec::with_capacity(clamped);
        for &chunk in raw.as_chunks::<{ size_of::<u32>() }>().0 {
            frames.push(u32::from_le_bytes(chunk));
        }

        let sof = (self.card.sof_seq.fetch_add(1, Ordering::Relaxed) & 0x07FF) as u16;
        let (accepted, _dropped) = self.ring.write_frames(&frames, sof);
        if accepted == 0 && ctx.flags.contains(OpenFlags::O_NONBLOCK) {
            return Err(KernelError::TryAgain);
        }
        Ok(accepted * size_of::<u32>())
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::SeekPipe)
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        let cmd = u32::try_from(request).map_err(|_| KernelError::NotATty)?;
        let dst = UA::from_value(argp);
        match cmd {
            SNDRV_PCM_IOCTL_PVERSION => {
                let ver = SNDRV_PCM_VERSION.to_le_bytes();
                validate_user_buf(dst, ver.len()).map_err(|_| KernelError::Fault)?;
                copy_to_user_slice(&ver, dst).await?;
                Ok(0)
            }
            SNDRV_PCM_IOCTL_INFO => {
                let info = self.card.pcm_info(self.direction).encode();
                validate_user_buf(dst, info.len()).map_err(|_| KernelError::Fault)?;
                copy_to_user_slice(&info, dst).await?;
                Ok(0)
            }
            SNDRV_PCM_IOCTL_HW_REFINE | SNDRV_PCM_IOCTL_HW_PARAMS => {
                validate_user_buf(dst, SND_PCM_HW_PARAMS_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = vec![0u8; SND_PCM_HW_PARAMS_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let caps = self.card.pcm_caps(self.direction);
                let (params, updated) =
                    AlsaPcmHwParams::refine(&raw, caps).map_err(map_uapi_err)?;
                if cmd == SNDRV_PCM_IOCTL_HW_PARAMS {
                    self.ring
                        .fsm
                        .lock_save_irq()
                        .set_hw_params(params)
                        .map_err(map_uapi_err)?;
                }
                copy_to_user_slice(&updated, dst).await?;
                Ok(0)
            }
            SNDRV_PCM_IOCTL_HW_FREE => {
                self.ring
                    .fsm
                    .lock_save_irq()
                    .hw_free()
                    .map_err(map_uapi_err)?;
                self.ring.drain_and_reset();
                Ok(0)
            }
            SNDRV_PCM_IOCTL_SW_PARAMS => {
                validate_user_buf(dst, SND_PCM_SW_PARAMS_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; SND_PCM_SW_PARAMS_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let sw = AlsaPcmSwParams::decode(&raw).map_err(map_uapi_err)?;
                self.ring
                    .fsm
                    .lock_save_irq()
                    .set_sw_params(sw)
                    .map_err(map_uapi_err)?;
                let encoded = sw.encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            SNDRV_PCM_IOCTL_STATUS => {
                let status = self.ring.status(self.direction).encode();
                validate_user_buf(dst, status.len()).map_err(|_| KernelError::Fault)?;
                copy_to_user_slice(&status, dst).await?;
                Ok(0)
            }
            SNDRV_PCM_IOCTL_DELAY => {
                let delay = (self.ring.len() as i64).to_le_bytes();
                validate_user_buf(dst, delay.len()).map_err(|_| KernelError::Fault)?;
                copy_to_user_slice(&delay, dst).await?;
                Ok(0)
            }
            SNDRV_PCM_IOCTL_HWSYNC => {
                if self.ring.fsm.lock_save_irq().state() == AlsaPcmState::Open {
                    return Err(KernelError::OpNotSupported);
                }
                Ok(0)
            }
            SNDRV_PCM_IOCTL_PREPARE => {
                self.ring
                    .fsm
                    .lock_save_irq()
                    .prepare()
                    .map_err(map_uapi_err)?;
                self.ring.drain_and_reset();
                Ok(0)
            }
            SNDRV_PCM_IOCTL_RESET => {
                self.ring
                    .fsm
                    .lock_save_irq()
                    .reset()
                    .map_err(map_uapi_err)?;
                self.ring.drain_and_reset();
                Ok(0)
            }
            SNDRV_PCM_IOCTL_START => {
                self.ring
                    .fsm
                    .lock_save_irq()
                    .start()
                    .map_err(map_uapi_err)?;
                Ok(0)
            }
            SNDRV_PCM_IOCTL_DROP => {
                self.ring
                    .fsm
                    .lock_save_irq()
                    .drop_stream()
                    .map_err(map_uapi_err)?;
                self.ring.drain_and_reset();
                Ok(0)
            }
            SNDRV_PCM_IOCTL_DRAIN => {
                self.ring
                    .fsm
                    .lock_save_irq()
                    .drain()
                    .map_err(map_uapi_err)?;
                Ok(0)
            }
            SNDRV_PCM_IOCTL_PAUSE => {
                let mut raw = [0u8; 4];
                validate_user_buf(dst, raw.len()).map_err(|_| KernelError::Fault)?;
                copy_from_user_slice(dst, &mut raw).await?;
                let enable = u32::from_le_bytes(raw) != 0;
                self.ring
                    .fsm
                    .lock_save_irq()
                    .pause(enable)
                    .map_err(map_uapi_err)?;
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
    }

    async fn release(&mut self, _ctx: &FileCtx) -> Result<()> {
        let _ = self.direction;
        Ok(())
    }
}

/// Allocates the `/dev/snd` major and registers [`SndCharDriver`].
///
/// Creates zero device nodes until audio hardware is probed or attached.
pub(super) fn init_snd_chardev(dm: &mut DriverManager) -> Result<()> {
    let mut state = SND_STATE.lock_save_irq();
    if state.major.is_some() {
        return Ok(());
    }
    let major = dm._allocate_major();
    dm.register_char_driver(major, Arc::new(SndCharDriver))?;
    state.major = Some(major);
    Ok(())
}

fn ensure_snd_major_and_reserve() -> Result<(u64, usize, u64)> {
    let mut state = SND_STATE.lock_save_irq();
    let major = state.major.ok_or(KernelError::OpNotSupported)?;
    let (card_idx, base_minor) = state.reserve_card_index()?;
    Ok((major, card_idx, base_minor))
}

struct HdaCardResources {
    corb: CorbRing,
    rirb: RirbRing,
    default_format: StreamFormat,
}

fn register_card_nodes(
    name: String,
    sample_rate_hz: u32,
    bus: AudioBusInfo,
    has_playback: bool,
    has_capture: bool,
    hda: Option<HdaCardResources>,
) -> Result<AudioDeviceSummary> {
    // Atomically reserve `(card_idx, base_minor)` under SND_STATE before
    // dropping the lock for devfs operations, eliminating concurrent TOCTOU.
    let (major, card_idx, base_minor) = ensure_snd_major_and_reserve()?;
    let perms = FilePermissions::from_bits_retain(0o660);

    let control_node = format!("controlC{card_idx}");
    let playback_node = has_playback.then(|| format!("pcmC{card_idx}D0p"));
    let capture_node = has_capture.then(|| format!("pcmC{card_idx}D0c"));

    let summary = AudioDeviceSummary {
        card: card_idx,
        name,
        sample_rate_hz,
        control_node: control_node.clone(),
        playback_node: playback_node.clone(),
        capture_node: capture_node.clone(),
        bus,
    };

    let playback_ring = has_playback.then(|| Arc::new(SerializedPcmRing::new()));
    let capture_ring = has_capture.then(|| Arc::new(SerializedPcmRing::new()));

    let (corb, rirb, default_format) = match hda {
        Some(res) => (Some(res.corb), Some(res.rirb), Some(res.default_format)),
        None => (None, None, None),
    };
    let card = Arc::new(AudioCard {
        summary: summary.clone(),
        playback_ring: playback_ring.clone(),
        capture_ring: capture_ring.clone(),
        _corb: corb,
        _rirb: rirb,
        _default_format: default_format,
        sof_seq: AtomicU64::new(0),
    });

    let ctrl_minor = base_minor + SND_MINOR_CTRL_OFF;
    devfs().mknod_in_dir(
        "snd",
        &control_node,
        CharDevDescriptor {
            major,
            minor: ctrl_minor,
        },
        perms,
    )?;

    let mut new_devs: Vec<(u64, Arc<dyn OpenableDevice>)> =
        vec![(ctrl_minor, Arc::new(SndControlOpenable(Arc::clone(&card))))];
    let mut new_names = vec![control_node];

    if let (Some(node), Some(ring)) = (playback_node, playback_ring) {
        let minor = base_minor + SND_MINOR_PLAY_OFF;
        if devfs()
            .mknod_in_dir("snd", &node, CharDevDescriptor { major, minor }, perms)
            .is_ok()
        {
            new_devs.push((
                minor,
                Arc::new(SndPcmOpenable {
                    card: Arc::clone(&card),
                    direction: PcmDirection::Playback,
                    ring,
                }),
            ));
            new_names.push(node);
        }
    }

    if let (Some(node), Some(ring)) = (capture_node, capture_ring) {
        let minor = base_minor + SND_MINOR_CAP_OFF;
        if devfs()
            .mknod_in_dir("snd", &node, CharDevDescriptor { major, minor }, perms)
            .is_ok()
        {
            new_devs.push((
                minor,
                Arc::new(SndPcmOpenable {
                    card: Arc::clone(&card),
                    direction: PcmDirection::Capture,
                    ring,
                }),
            ));
            new_names.push(node);
        }
    }

    let mut state = SND_STATE.lock_save_irq();
    state.cards.insert(card_idx, card);
    for (minor, dev) in new_devs {
        state.devices.insert(minor, dev);
    }
    state.node_names.extend(new_names);

    Ok(summary)
}

/// Probes all PCIe Intel HDA controllers (`0x04/0x03`) discovered by
/// `drivers::pci::probe_all`.
///
/// Returns the number of newly registered HDA controllers. Gracefully returns
/// `0` when no HDA controller is present.
#[cfg(target_arch = "x86_64")]
pub fn probe_pci_hda() -> usize {
    use crate::drivers::{mmio::MmioRegion, pci};
    use libkernel_media::{HdaControllerProfile, RingSizeCode, lookup_cyrene_hda};
    use moss_ostd::typed_io::MmioBank;

    let mut attached = 0usize;
    for dev in pci::devices() {
        if dev.class_code != PCI_CLASS_MULTIMEDIA || dev.subclass != PCI_SUBCLASS_HDA {
            continue;
        }
        let profile: Option<&'static HdaControllerProfile> =
            lookup_cyrene_hda(dev.vendor_id, dev.device_id);
        let name = profile.map_or_else(
            || {
                format!(
                    "Generic Intel HDA ({:04x}:{:04x})",
                    dev.vendor_id, dev.device_id
                )
            },
            |p| String::from(p.name),
        );
        let expects_eld = profile.is_some_and(|p| p.expects_eld);
        let quirks = profile.map_or(HdaQuirks::NONE, |p| p.quirks);

        let mut version_major = 0u8;
        let mut version_minor = 0u8;
        let mut gcap = 0u16;
        let mut statests = 0u16;
        let mut wallclk = 0u32;
        let mut bar0_mapped = false;

        if pci::memory_space_enabled(dev.bdf)
            && let Some(bar0_desc) = dev.bars[0]
            && let Ok(bar0) = pci::map_bar_region(bar0_desc)
            && let Ok(sub) = bar0.subregion(0, HDA_CAP_WINDOW_BYTES)
            && let Ok(bank) = MmioBank::<MmioRegion, HDA_CAP_WINDOW_BYTES>::new(sub)
        {
            gcap = bank.read(hda_regs::GCAP).unwrap_or(0);
            version_minor = bank.read(hda_regs::VMIN).unwrap_or(0);
            version_major = bank.read(hda_regs::VMAJ).unwrap_or(0);
            let _gctl = bank.read(hda_regs::GCTL).unwrap_or(0);
            statests = bank.read(hda_regs::STATESTS).unwrap_or(0);
            wallclk = bank.read(hda_regs::WALLCLK).unwrap_or(0);
            bar0_mapped = true;
        }

        let corb = CorbRing::new(RingSizeCode::Entries256);
        let rirb = RirbRing::new(RingSizeCode::Entries256);
        let default_format = StreamFormat {
            sample_rate_hz: DEFAULT_SAMPLE_RATE_HZ,
            bits: 16,
            channels: 2,
        };
        let has_capture = !quirks.contains(HdaQuirks::HDMI_ONLY);

        let bus = AudioBusInfo::PciHda {
            id: HdaPciId {
                vendor_id: dev.vendor_id,
                device_id: dev.device_id,
            },
            version_major,
            version_minor,
            gcap,
            statests,
            wallclk,
            corb_depth: corb.depth(),
            rirb_depth: rirb.depth(),
            expects_eld,
            quirks,
            bar0_mapped,
        };

        if let Ok(summary) = register_card_nodes(
            name,
            DEFAULT_SAMPLE_RATE_HZ,
            bus,
            true,
            has_capture,
            Some(HdaCardResources {
                corb,
                rirb,
                default_format,
            }),
        ) {
            info!(
                "media/hda: registered /dev/snd/{} ({}, bar0_mapped={})",
                summary.control_node, summary.name, bar0_mapped
            );
            attached += 1;
        }
    }
    attached
}

/// PCIe HDA probe stub on non-x86_64 targets (gracefully dormant).
#[cfg(not(target_arch = "x86_64"))]
pub fn probe_pci_hda() -> usize {
    0
}

/// Attaches a USB Audio Class 1.0/2.0 device using its raw configuration
/// descriptors and Cyrene profile lookup (`1235:821a` Scarlett 4i4 Gen 4,
/// `26ce:0a0b` ALC408x, `328f:00e2` EMEET C960 mic).
///
/// Returns `Ok(None)` when neither a known Cyrene profile nor valid UAC
/// descriptors are present.
pub fn attach_usb_audio(
    vendor_id: u16,
    product_id: u16,
    config_desc: &[u8],
) -> Result<Option<UsbAudioAttachment>> {
    let profile: Option<&'static UsbAudioProfile> = lookup_cyrene_usb_audio(vendor_id, product_id);
    let mut descriptor_count = 0usize;
    let mut inferred_version = UacVersion::V2;
    let mut inferred_capture = 0u8;
    let mut inferred_playback = 0u8;

    for item in UacDescriptorIter::new(config_desc) {
        let Ok(desc) = item else {
            continue;
        };
        descriptor_count += 1;
        match desc {
            UacDescriptor::AcHeaderV1 { .. } => inferred_version = UacVersion::V1,
            UacDescriptor::AcHeaderV2 { .. } => inferred_version = UacVersion::V2,
            UacDescriptor::AsGeneralV2 { num_channels, .. } => {
                if inferred_playback == 0 {
                    inferred_playback = num_channels;
                } else if inferred_capture == 0 {
                    inferred_capture = num_channels;
                }
            }
            _ => {}
        }
    }

    if profile.is_none() && descriptor_count == 0 {
        return Ok(None);
    }

    let (name, version, sync_type, sample_format, capture_channels, playback_channels, quirks) =
        if let Some(p) = profile {
            (
                String::from(p.name),
                p.version,
                p.sync_type,
                p.sample_format,
                p.capture_channels,
                p.playback_channels,
                p.quirks,
            )
        } else {
            (
                format!("Generic USB Audio ({vendor_id:04x}:{product_id:04x})"),
                inferred_version,
                IsoSyncType::Async,
                PcmSampleFormat::S16Le,
                inferred_capture,
                inferred_playback.max(2),
                UacQuirks::NONE,
            )
        };

    let sample_rate_hz = match profile {
        Some(p) if profile_supports_rate(p, DEFAULT_SAMPLE_RATE_HZ) => DEFAULT_SAMPLE_RATE_HZ,
        Some(p) => p
            .supported_rates
            .first()
            .copied()
            .unwrap_or(DEFAULT_SAMPLE_RATE_HZ),
        None => DEFAULT_SAMPLE_RATE_HZ,
    };

    let nominal_feedback_q16_16 = (version == UacVersion::V2 && sync_type == IsoSyncType::Async)
        .then(|| nominal_feedback_q16_16(sample_rate_hz, USB_HS_PACKETS_PER_SEC).ok())
        .flatten();

    let bus = AudioBusInfo::UsbAudio {
        id: UsbId {
            vendor_id,
            product_id,
        },
        version,
        sync_type,
        sample_format,
        capture_channels,
        playback_channels,
        nominal_feedback_q16_16,
        descriptor_count,
        quirks,
    };

    let summary = register_card_nodes(
        name,
        sample_rate_hz,
        bus,
        playback_channels > 0,
        capture_channels > 0,
        None,
    )?;

    info!(
        "media/uac: registered /dev/snd/{} ({}, rate={} Hz)",
        summary.control_node, summary.name, summary.sample_rate_hz
    );

    Ok(Some(UsbAudioAttachment {
        summary,
        cyrene_profile: profile.map(|p| p.name),
    }))
}

/// Returns snapshots of all registered sound cards.
pub fn attached_audio_devices() -> Vec<AudioDeviceSummary> {
    SND_STATE
        .lock_save_irq()
        .cards
        .values()
        .map(|c| c.summary.clone())
        .collect()
}

/// Returns the number of registered PCIe HDA controllers.
pub fn hda_controller_count() -> usize {
    SND_STATE
        .lock_save_irq()
        .cards
        .values()
        .filter(|c| matches!(c.summary.bus, AudioBusInfo::PciHda { .. }))
        .count()
}

/// Returns the number of registered USB Audio Class devices.
pub fn usb_audio_count() -> usize {
    SND_STATE
        .lock_save_irq()
        .cards
        .values()
        .filter(|c| matches!(c.summary.bus, AudioBusInfo::UsbAudio { .. }))
        .count()
}

/// Returns the registered node names under `/dev/snd`.
pub fn snd_node_names() -> Vec<String> {
    SND_STATE.lock_save_irq().node_names.clone()
}
