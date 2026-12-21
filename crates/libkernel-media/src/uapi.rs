//! Pure-safe Linux ALSA PCM (`<sound/asound.h>`) and V4L2
//! (`<linux/videodev2.h>`) binary ioctl wire codecs and state machines.
//!
//! All struct sizes, field offsets, and ioctl request numbers match Linux
//! 64-bit (`x86_64` / `aarch64`) uAPI layouts (`linux-headers 7.3`).
//! Encoding and decoding operate purely on byte slices with checked bounds so
//! kernel drivers stay free of `unsafe` pointer casts or `UserCopyable` impls.

use crate::loopback::{V4l2FormatConfig, V4l2PixelFormat};

/// ALSA PCM protocol version (`SNDRV_PCM_VERSION = 2.0.18`).
pub const SNDRV_PCM_VERSION: u32 = 0x0002_0012;

/// Exact byte size of `struct snd_pcm_info` on 64-bit Linux.
pub const SND_PCM_INFO_SIZE: usize = 288;
/// Exact byte size of `struct snd_pcm_hw_params` on 64-bit Linux.
pub const SND_PCM_HW_PARAMS_SIZE: usize = 608;
/// Exact byte size of `struct snd_pcm_sw_params` on 64-bit Linux.
pub const SND_PCM_SW_PARAMS_SIZE: usize = 136;
/// Exact byte size of `struct snd_pcm_status` on 64-bit Linux.
pub const SND_PCM_STATUS_SIZE: usize = 152;

/// `SNDRV_PCM_IOCTL_PVERSION` (`_IOR('A', 0x00, int)`).
pub const SNDRV_PCM_IOCTL_PVERSION: u32 = 0x8004_4100;
/// `SNDRV_PCM_IOCTL_INFO` (`_IOR('A', 0x01, struct snd_pcm_info)`).
pub const SNDRV_PCM_IOCTL_INFO: u32 = 0x8120_4101;
/// `SNDRV_PCM_IOCTL_HW_REFINE` (`_IOWR('A', 0x10, struct snd_pcm_hw_params)`).
pub const SNDRV_PCM_IOCTL_HW_REFINE: u32 = 0xc260_4110;
/// `SNDRV_PCM_IOCTL_HW_PARAMS` (`_IOWR('A', 0x11, struct snd_pcm_hw_params)`).
pub const SNDRV_PCM_IOCTL_HW_PARAMS: u32 = 0xc260_4111;
/// `SNDRV_PCM_IOCTL_HW_FREE` (`_IO('A', 0x12)`).
pub const SNDRV_PCM_IOCTL_HW_FREE: u32 = 0x0000_4112;
/// `SNDRV_PCM_IOCTL_SW_PARAMS` (`_IOWR('A', 0x13, struct snd_pcm_sw_params)`).
pub const SNDRV_PCM_IOCTL_SW_PARAMS: u32 = 0xc088_4113;
/// `SNDRV_PCM_IOCTL_STATUS` (`_IOR('A', 0x20, struct snd_pcm_status)`).
pub const SNDRV_PCM_IOCTL_STATUS: u32 = 0x8098_4120;
/// `SNDRV_PCM_IOCTL_DELAY` (`_IOR('A', 0x21, snd_pcm_sframes_t)`).
pub const SNDRV_PCM_IOCTL_DELAY: u32 = 0x8008_4121;
/// `SNDRV_PCM_IOCTL_HWSYNC` (`_IO('A', 0x22)`).
pub const SNDRV_PCM_IOCTL_HWSYNC: u32 = 0x0000_4122;
/// `SNDRV_PCM_IOCTL_PREPARE` (`_IO('A', 0x40)`).
pub const SNDRV_PCM_IOCTL_PREPARE: u32 = 0x0000_4140;
/// `SNDRV_PCM_IOCTL_RESET` (`_IO('A', 0x41)`).
pub const SNDRV_PCM_IOCTL_RESET: u32 = 0x0000_4141;
/// `SNDRV_PCM_IOCTL_START` (`_IO('A', 0x42)`).
pub const SNDRV_PCM_IOCTL_START: u32 = 0x0000_4142;
/// `SNDRV_PCM_IOCTL_DROP` (`_IO('A', 0x43)`).
pub const SNDRV_PCM_IOCTL_DROP: u32 = 0x0000_4143;
/// `SNDRV_PCM_IOCTL_DRAIN` (`_IO('A', 0x44)`).
pub const SNDRV_PCM_IOCTL_DRAIN: u32 = 0x0000_4144;
/// `SNDRV_PCM_IOCTL_PAUSE` (`_IOW('A', 0x45, int)`).
pub const SNDRV_PCM_IOCTL_PAUSE: u32 = 0x4004_4145;

/// `SNDRV_PCM_STREAM_PLAYBACK`.
pub const SNDRV_PCM_STREAM_PLAYBACK: u32 = 0;
/// `SNDRV_PCM_STREAM_CAPTURE`.
pub const SNDRV_PCM_STREAM_CAPTURE: u32 = 1;

/// `SNDRV_PCM_FORMAT_S16_LE`.
pub const SNDRV_PCM_FORMAT_S16_LE: u32 = 2;
/// `SNDRV_PCM_FORMAT_S24_LE`.
pub const SNDRV_PCM_FORMAT_S24_LE: u32 = 6;
/// `SNDRV_PCM_FORMAT_S32_LE`.
pub const SNDRV_PCM_FORMAT_S32_LE: u32 = 10;

/// Exact byte size of `struct v4l2_capability` on 64-bit Linux.
pub const V4L2_CAPABILITY_SIZE: usize = 104;
/// Exact byte size of `struct v4l2_format` on 64-bit Linux.
pub const V4L2_FORMAT_SIZE: usize = 208;
/// Exact byte size of `struct v4l2_fmtdesc` on 64-bit Linux.
pub const V4L2_FMTDESC_SIZE: usize = 64;
/// Exact byte size of `struct v4l2_requestbuffers` on 64-bit Linux.
pub const V4L2_REQUESTBUFFERS_SIZE: usize = 20;
/// Exact byte size of `struct v4l2_buffer` on 64-bit Linux.
pub const V4L2_BUFFER_SIZE: usize = 88;

/// `V4L2_FMT_FLAG_COMPRESSED`.
pub const V4L2_FMT_FLAG_COMPRESSED: u32 = 0x0000_0001;

/// `VIDIOC_QUERYCAP` (`_IOR('V', 0, struct v4l2_capability)`).
pub const VIDIOC_QUERYCAP: u32 = 0x8068_5600;
/// `VIDIOC_ENUM_FMT` (`_IOWR('V', 2, struct v4l2_fmtdesc)`).
pub const VIDIOC_ENUM_FMT: u32 = 0xc040_5602;
/// `VIDIOC_G_FMT` (`_IOWR('V', 4, struct v4l2_format)`).
pub const VIDIOC_G_FMT: u32 = 0xc0d0_5604;
/// `VIDIOC_S_FMT` (`_IOWR('V', 5, struct v4l2_format)`).
pub const VIDIOC_S_FMT: u32 = 0xc0d0_5605;
/// `VIDIOC_REQBUFS` (`_IOWR('V', 8, struct v4l2_requestbuffers)`).
pub const VIDIOC_REQBUFS: u32 = 0xc014_5608;
/// `VIDIOC_QBUF` (`_IOWR('V', 15, struct v4l2_buffer)`).
pub const VIDIOC_QBUF: u32 = 0xc058_560f;
/// `VIDIOC_DQBUF` (`_IOWR('V', 17, struct v4l2_buffer)`).
pub const VIDIOC_DQBUF: u32 = 0xc058_5611;
/// `VIDIOC_STREAMON` (`_IOW('V', 18, int)`).
pub const VIDIOC_STREAMON: u32 = 0x4004_5612;
/// `VIDIOC_STREAMOFF` (`_IOW('V', 19, int)`).
pub const VIDIOC_STREAMOFF: u32 = 0x4004_5613;
/// `VIDIOC_TRY_FMT` (`_IOWR('V', 64, struct v4l2_format)`).
pub const VIDIOC_TRY_FMT: u32 = 0xc0d0_5640;

/// `V4L2_MEMORY_MMAP`.
pub const V4L2_MEMORY_MMAP: u32 = 1;
/// `V4L2_MEMORY_USERPTR`.
pub const V4L2_MEMORY_USERPTR: u32 = 2;

/// `V4L2_BUF_FLAG_MAPPED`.
pub const V4L2_BUF_FLAG_MAPPED: u32 = 0x0000_0001;
/// `V4L2_BUF_FLAG_QUEUED`.
pub const V4L2_BUF_FLAG_QUEUED: u32 = 0x0000_0002;
/// `V4L2_BUF_FLAG_DONE`.
pub const V4L2_BUF_FLAG_DONE: u32 = 0x0000_0004;
/// `V4L2_BUF_FLAG_KEYFRAME`.
pub const V4L2_BUF_FLAG_KEYFRAME: u32 = 0x0000_0008;

/// `V4L2_BUF_TYPE_VIDEO_CAPTURE`.
pub const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
/// `V4L2_BUF_TYPE_VIDEO_OUTPUT`.
pub const V4L2_BUF_TYPE_VIDEO_OUTPUT: u32 = 2;

/// `V4L2_CAP_VIDEO_CAPTURE`.
pub const V4L2_CAP_VIDEO_CAPTURE: u32 = 0x0000_0001;
/// `V4L2_CAP_VIDEO_OUTPUT`.
pub const V4L2_CAP_VIDEO_OUTPUT: u32 = 0x0000_0002;
/// `V4L2_CAP_READWRITE`.
pub const V4L2_CAP_READWRITE: u32 = 0x0100_0000;
/// `V4L2_CAP_STREAMING`.
pub const V4L2_CAP_STREAMING: u32 = 0x0400_0000;
/// `V4L2_CAP_DEVICE_CAPS`.
pub const V4L2_CAP_DEVICE_CAPS: u32 = 0x8000_0000;

/// `V4L2_FIELD_NONE` (progressive frames).
pub const V4L2_FIELD_NONE: u32 = 1;

// `struct snd_pcm_hw_params` byte offsets on 64-bit Linux.
const HW_OFF_MASKS: usize = 4;
const HW_MASK_STRIDE: usize = 32;
const HW_MASK_FORMAT_IDX: usize = 1;
const HW_OFF_INTERVALS: usize = 260;
const HW_INTERVAL_STRIDE: usize = 12;
const HW_FIRST_INTERVAL: usize = 8;
const HW_IDX_CHANNELS: usize = 10 - HW_FIRST_INTERVAL;
const HW_IDX_RATE: usize = 11 - HW_FIRST_INTERVAL;
const HW_IDX_PERIOD_SIZE: usize = 13 - HW_FIRST_INTERVAL;
const HW_IDX_PERIODS: usize = 15 - HW_FIRST_INTERVAL;
const HW_IDX_BUFFER_SIZE: usize = 17 - HW_FIRST_INTERVAL;
const HW_IDX_BUFFER_BYTES: usize = 18 - HW_FIRST_INTERVAL;
const HW_OFF_RMASK: usize = 512;
const HW_OFF_CMASK: usize = 516;
const HW_OFF_INFO: usize = 520;
const HW_OFF_MSBITS: usize = 524;
const HW_OFF_RATE_NUM: usize = 528;
const HW_OFF_RATE_DEN: usize = 532;
const HW_OFF_FIFO_SIZE: usize = 536;

// `struct snd_pcm_sw_params` byte offsets on 64-bit Linux.
const SW_OFF_TSTAMP_MODE: usize = 0;
const SW_OFF_PERIOD_STEP: usize = 4;
const SW_OFF_AVAIL_MIN: usize = 16;
const SW_OFF_START_THRESHOLD: usize = 32;
const SW_OFF_STOP_THRESHOLD: usize = 40;
const SW_OFF_SILENCE_THRESHOLD: usize = 48;
const SW_OFF_SILENCE_SIZE: usize = 56;
const SW_OFF_BOUNDARY: usize = 64;

// `struct snd_pcm_status` byte offsets on 64-bit Linux.
const ST_OFF_STATE: usize = 0;
const ST_OFF_APPL_PTR: usize = 40;
const ST_OFF_HW_PTR: usize = 48;
const ST_OFF_AVAIL: usize = 64;
const ST_OFF_AVAIL_MAX: usize = 72;
const ST_OFF_OVERRANGE: usize = 80;

// `struct v4l2_format` byte offsets on 64-bit Linux.
const V4L2_FMT_OFF_TYPE: usize = 0;
const V4L2_FMT_OFF_PIX: usize = 8;

/// Error returned by ALSA/V4L2 binary uAPI codecs and state machines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaUapiError {
    /// Input or output buffer is shorter than the wire struct size.
    Truncated,
    /// Caller supplied an invalid parameter value, format, or buffer type.
    InvalidArgument,
    /// Requested ioctl is invalid for the current stream state (`EBADFD`).
    BadState,
    /// Operation cannot proceed while the device is already streaming (`EBUSY`).
    Busy,
}

#[inline]
const fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
const fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

/// Copies `src` into fixed-width NUL-terminated buffer `dst`, truncating cleanly
/// while always leaving at least one trailing NUL byte when `dst` is non-empty.
pub fn copy_cstr_padded(dst: &mut [u8], src: &[u8]) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let max_len = dst.len() - 1;
    let n = src.len().min(max_len);
    let mut i = 0;
    while i < n {
        if src[i] == 0 {
            break;
        }
        dst[i] = src[i];
        i += 1;
    }
}

/// ALSA PCM substream states matching `SNDRV_PCM_STATE_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AlsaPcmState {
    /// Device opened, hardware params not yet configured.
    Open = 0,
    /// Hardware params configured, not yet prepared.
    Setup = 1,
    /// Ready to start streaming.
    Prepared = 2,
    /// Actively streaming frames.
    Running = 3,
    /// Overrun/underrun occurred.
    Xrun = 4,
    /// Draining buffered frames before stop.
    Draining = 5,
    /// Stream paused.
    Paused = 6,
    /// System suspended.
    Suspended = 7,
}

impl AlsaPcmState {
    /// Decodes a raw `SNDRV_PCM_STATE_*` integer.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Open),
            1 => Some(Self::Setup),
            2 => Some(Self::Prepared),
            3 => Some(Self::Running),
            4 => Some(Self::Xrun),
            5 => Some(Self::Draining),
            6 => Some(Self::Paused),
            7 => Some(Self::Suspended),
            _ => None,
        }
    }
}

/// Decoded subset of Linux `struct snd_pcm_info` (288 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlsaPcmInfo {
    /// PCM device index.
    pub device: u32,
    /// Subdevice index.
    pub subdevice: u32,
    /// Stream direction (`SNDRV_PCM_STREAM_PLAYBACK` or `CAPTURE`).
    pub stream: u32,
    /// Card index.
    pub card: u32,
    /// Short ASCII identifier (64 bytes, NUL-terminated).
    pub id: [u8; 64],
    /// Human-readable device name (80 bytes, NUL-terminated).
    pub name: [u8; 80],
    /// Subdevice name (32 bytes, NUL-terminated).
    pub subname: [u8; 32],
    /// Total subdevice count.
    pub subdevices_count: u32,
    /// Available subdevice count.
    pub subdevices_avail: u32,
}

impl AlsaPcmInfo {
    /// Constructs a new `AlsaPcmInfo` with NUL-terminated string fields.
    pub fn new(
        card: u32,
        device: u32,
        stream: u32,
        id_bytes: &[u8],
        name_bytes: &[u8],
        subname_bytes: &[u8],
    ) -> Self {
        let mut id = [0u8; 64];
        let mut name = [0u8; 80];
        let mut subname = [0u8; 32];
        copy_cstr_padded(&mut id, id_bytes);
        copy_cstr_padded(&mut name, name_bytes);
        copy_cstr_padded(&mut subname, subname_bytes);
        Self {
            device,
            subdevice: 0,
            stream,
            card,
            id,
            name,
            subname,
            subdevices_count: 1,
            subdevices_avail: 1,
        }
    }

    /// Encodes into the 288-byte Linux `struct snd_pcm_info` wire layout.
    pub fn encode(&self) -> [u8; SND_PCM_INFO_SIZE] {
        let mut out = [0u8; SND_PCM_INFO_SIZE];
        write_u32_le(&mut out, 0, self.device);
        write_u32_le(&mut out, 4, self.subdevice);
        write_u32_le(&mut out, 8, self.stream);
        write_u32_le(&mut out, 12, self.card);
        out[16..80].copy_from_slice(&self.id);
        out[80..160].copy_from_slice(&self.name);
        out[160..192].copy_from_slice(&self.subname);
        write_u32_le(&mut out, 200, self.subdevices_count);
        write_u32_le(&mut out, 204, self.subdevices_avail);
        out
    }

    /// Decodes from a Linux `struct snd_pcm_info` byte buffer.
    pub fn decode(buf: &[u8]) -> Result<Self, MediaUapiError> {
        if buf.len() < SND_PCM_INFO_SIZE {
            return Err(MediaUapiError::Truncated);
        }
        let mut id = [0u8; 64];
        let mut name = [0u8; 80];
        let mut subname = [0u8; 32];
        id.copy_from_slice(&buf[16..80]);
        name.copy_from_slice(&buf[80..160]);
        subname.copy_from_slice(&buf[160..192]);
        Ok(Self {
            device: read_u32_le(buf, 0),
            subdevice: read_u32_le(buf, 4),
            stream: read_u32_le(buf, 8),
            card: read_u32_le(buf, 12),
            id,
            name,
            subname,
            subdevices_count: read_u32_le(buf, 200),
            subdevices_avail: read_u32_le(buf, 204),
        })
    }
}

/// Hardware constraints describing one PCM stream device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlsaPcmCaps {
    /// Supported sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Maximum channels supported (`>= 1`).
    pub max_channels: u32,
    /// ALSA format code (`SNDRV_PCM_FORMAT_*`).
    pub pcm_format: u32,
    /// Significant bits per sample (`16`, `24`, or `32`).
    pub sample_bits: u32,
    /// Backing ring capacity in frames.
    pub ring_capacity_frames: u32,
}

/// Refined/negotiated subset of Linux `struct snd_pcm_hw_params` (608 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlsaPcmHwParams {
    /// Negotiated sample format (`SNDRV_PCM_FORMAT_*`).
    pub pcm_format: u32,
    /// Negotiated channel count.
    pub channels: u32,
    /// Negotiated sample rate in Hz.
    pub rate_hz: u32,
    /// Negotiated period size in frames.
    pub period_size: u32,
    /// Negotiated number of periods per buffer.
    pub periods: u32,
    /// Total buffer size in frames.
    pub buffer_size: u32,
    /// Total buffer size in bytes.
    pub buffer_bytes: u32,
    /// Significant bits per sample.
    pub msbits: u32,
}

#[inline]
const fn interval_offset(idx: usize) -> usize {
    HW_OFF_INTERVALS + idx * HW_INTERVAL_STRIDE
}

fn read_interval_pair(buf: &[u8], idx: usize) -> (u32, u32) {
    let off = interval_offset(idx);
    (read_u32_le(buf, off), read_u32_le(buf, off + 4))
}

fn write_exact_interval(buf: &mut [u8], idx: usize, val: u32) {
    let off = interval_offset(idx);
    write_u32_le(buf, off, val);
    write_u32_le(buf, off + 4, val);
    // flags: SNDRV_PCM_HW_PARAMS_INTEGER = 1 << 2 (single integer point).
    write_u32_le(buf, off + 8, 1 << 2);
}

impl AlsaPcmHwParams {
    /// Validates and refines a raw 608-byte `snd_pcm_hw_params` request against
    /// `caps`, returning both the parsed parameters and the updated wire image.
    pub fn refine(
        raw: &[u8],
        caps: AlsaPcmCaps,
    ) -> Result<(Self, [u8; SND_PCM_HW_PARAMS_SIZE]), MediaUapiError> {
        if raw.len() < SND_PCM_HW_PARAMS_SIZE {
            return Err(MediaUapiError::Truncated);
        }
        if caps.sample_rate_hz == 0 || caps.max_channels == 0 || caps.ring_capacity_frames < 2 {
            return Err(MediaUapiError::InvalidArgument);
        }

        let (ch_min, ch_max) = read_interval_pair(raw, HW_IDX_CHANNELS);
        let (rate_min, rate_max) = read_interval_pair(raw, HW_IDX_RATE);
        let (per_min, per_max) = read_interval_pair(raw, HW_IDX_PERIOD_SIZE);

        let channels = if ch_min == 0 && ch_max == 0 {
            caps.max_channels.clamp(1, 2)
        } else {
            if ch_min > ch_max {
                return Err(MediaUapiError::InvalidArgument);
            }
            let hi = ch_max.min(caps.max_channels);
            if ch_min > hi || hi == 0 {
                return Err(MediaUapiError::InvalidArgument);
            }
            hi
        };

        let rate_hz = if rate_min == 0 && rate_max == 0 {
            caps.sample_rate_hz
        } else {
            if rate_min > rate_max {
                return Err(MediaUapiError::InvalidArgument);
            }
            if caps.sample_rate_hz < rate_min || caps.sample_rate_hz > rate_max {
                return Err(MediaUapiError::InvalidArgument);
            }
            caps.sample_rate_hz
        };

        let max_period = (caps.ring_capacity_frames / 2).max(1);
        let period_size = if per_min == 0 && per_max == 0 {
            max_period.clamp(1, 256)
        } else {
            if per_min > per_max {
                return Err(MediaUapiError::InvalidArgument);
            }
            let hi = per_max.min(max_period);
            if per_min > hi || hi == 0 {
                return Err(MediaUapiError::InvalidArgument);
            }
            hi
        };

        let periods = (caps.ring_capacity_frames / period_size).max(2);
        let buffer_size = caps.ring_capacity_frames;
        let bytes_per_frame = channels
            .checked_mul(4)
            .ok_or(MediaUapiError::InvalidArgument)?;
        let buffer_bytes = buffer_size
            .checked_mul(bytes_per_frame)
            .ok_or(MediaUapiError::InvalidArgument)?;

        let params = Self {
            pcm_format: caps.pcm_format,
            channels,
            rate_hz,
            period_size,
            periods,
            buffer_size,
            buffer_bytes,
            msbits: caps.sample_bits,
        };

        let mut out = [0u8; SND_PCM_HW_PARAMS_SIZE];
        out.copy_from_slice(&raw[..SND_PCM_HW_PARAMS_SIZE]);
        let fmt_mask_off = HW_OFF_MASKS + HW_MASK_FORMAT_IDX * HW_MASK_STRIDE;
        out[fmt_mask_off..fmt_mask_off + HW_MASK_STRIDE].fill(0);
        if caps.pcm_format < 256 {
            let word = (caps.pcm_format / 32) as usize;
            let bit = caps.pcm_format % 32;
            write_u32_le(&mut out, fmt_mask_off + word * 4, 1u32 << bit);
        }
        write_exact_interval(&mut out, HW_IDX_CHANNELS, channels);
        write_exact_interval(&mut out, HW_IDX_RATE, rate_hz);
        write_exact_interval(&mut out, HW_IDX_PERIOD_SIZE, period_size);
        write_exact_interval(&mut out, HW_IDX_PERIODS, periods);
        write_exact_interval(&mut out, HW_IDX_BUFFER_SIZE, buffer_size);
        write_exact_interval(&mut out, HW_IDX_BUFFER_BYTES, buffer_bytes);
        write_u32_le(&mut out, HW_OFF_RMASK, 0);
        write_u32_le(&mut out, HW_OFF_CMASK, 0);
        write_u32_le(&mut out, HW_OFF_INFO, 0);
        write_u32_le(&mut out, HW_OFF_MSBITS, caps.sample_bits);
        write_u32_le(&mut out, HW_OFF_RATE_NUM, rate_hz);
        write_u32_le(&mut out, HW_OFF_RATE_DEN, 1);
        write_u32_le(&mut out, HW_OFF_FIFO_SIZE, 0);
        Ok((params, out))
    }

    /// Decodes the negotiated interval fields from a 608-byte wire image.
    pub fn decode(buf: &[u8]) -> Result<Self, MediaUapiError> {
        if buf.len() < SND_PCM_HW_PARAMS_SIZE {
            return Err(MediaUapiError::Truncated);
        }
        let fmt_mask_off = HW_OFF_MASKS + HW_MASK_FORMAT_IDX * HW_MASK_STRIDE;
        let fmt_word = read_u32_le(buf, fmt_mask_off);
        let pcm_format = if fmt_word != 0 {
            fmt_word.trailing_zeros()
        } else {
            0
        };
        Ok(Self {
            pcm_format,
            channels: read_interval_pair(buf, HW_IDX_CHANNELS).0,
            rate_hz: read_interval_pair(buf, HW_IDX_RATE).0,
            period_size: read_interval_pair(buf, HW_IDX_PERIOD_SIZE).0,
            periods: read_interval_pair(buf, HW_IDX_PERIODS).0,
            buffer_size: read_interval_pair(buf, HW_IDX_BUFFER_SIZE).0,
            buffer_bytes: read_interval_pair(buf, HW_IDX_BUFFER_BYTES).0,
            msbits: read_u32_le(buf, HW_OFF_MSBITS),
        })
    }
}

/// Subset of Linux `struct snd_pcm_sw_params` (136 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlsaPcmSwParams {
    /// Timestamp mode (`0` = none, `1` = enable).
    pub tstamp_mode: u32,
    /// Period step.
    pub period_step: u32,
    /// Minimum available frames to wake caller.
    pub avail_min: u64,
    /// Start threshold in frames.
    pub start_threshold: u64,
    /// Stop threshold in frames.
    pub stop_threshold: u64,
    /// Silence threshold in frames.
    pub silence_threshold: u64,
    /// Silence size in frames.
    pub silence_size: u64,
    /// Pointer wrap boundary in frames.
    pub boundary: u64,
}

impl AlsaPcmSwParams {
    /// Decodes from a 136-byte Linux `struct snd_pcm_sw_params` image.
    pub fn decode(buf: &[u8]) -> Result<Self, MediaUapiError> {
        if buf.len() < SND_PCM_SW_PARAMS_SIZE {
            return Err(MediaUapiError::Truncated);
        }
        Ok(Self {
            tstamp_mode: read_u32_le(buf, SW_OFF_TSTAMP_MODE),
            period_step: read_u32_le(buf, SW_OFF_PERIOD_STEP),
            avail_min: read_u64_le(buf, SW_OFF_AVAIL_MIN),
            start_threshold: read_u64_le(buf, SW_OFF_START_THRESHOLD),
            stop_threshold: read_u64_le(buf, SW_OFF_STOP_THRESHOLD),
            silence_threshold: read_u64_le(buf, SW_OFF_SILENCE_THRESHOLD),
            silence_size: read_u64_le(buf, SW_OFF_SILENCE_SIZE),
            boundary: read_u64_le(buf, SW_OFF_BOUNDARY),
        })
    }

    /// Encodes into a 136-byte Linux `struct snd_pcm_sw_params` image.
    pub fn encode(&self) -> [u8; SND_PCM_SW_PARAMS_SIZE] {
        let mut out = [0u8; SND_PCM_SW_PARAMS_SIZE];
        write_u32_le(&mut out, SW_OFF_TSTAMP_MODE, self.tstamp_mode);
        write_u32_le(&mut out, SW_OFF_PERIOD_STEP, self.period_step);
        write_u64_le(&mut out, SW_OFF_AVAIL_MIN, self.avail_min);
        write_u64_le(&mut out, SW_OFF_START_THRESHOLD, self.start_threshold);
        write_u64_le(&mut out, SW_OFF_STOP_THRESHOLD, self.stop_threshold);
        write_u64_le(&mut out, SW_OFF_SILENCE_THRESHOLD, self.silence_threshold);
        write_u64_le(&mut out, SW_OFF_SILENCE_SIZE, self.silence_size);
        write_u64_le(&mut out, SW_OFF_BOUNDARY, self.boundary);
        out
    }
}

/// Subset of Linux `struct snd_pcm_status` (152 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlsaPcmStatus {
    /// Current stream state (`AlsaPcmState`).
    pub state: AlsaPcmState,
    /// Application pointer in frames.
    pub appl_ptr: u64,
    /// Hardware pointer in frames.
    pub hw_ptr: u64,
    /// Available frames to read (capture) or write (playback).
    pub avail: u64,
    /// Peak available frames observed.
    pub avail_max: u64,
    /// Overrun/underrun frame count.
    pub overrange: u64,
}

impl AlsaPcmStatus {
    /// Encodes into a 152-byte Linux `struct snd_pcm_status` image.
    pub fn encode(&self) -> [u8; SND_PCM_STATUS_SIZE] {
        let mut out = [0u8; SND_PCM_STATUS_SIZE];
        write_u32_le(&mut out, ST_OFF_STATE, self.state as u32);
        write_u64_le(&mut out, ST_OFF_APPL_PTR, self.appl_ptr);
        write_u64_le(&mut out, ST_OFF_HW_PTR, self.hw_ptr);
        write_u64_le(&mut out, ST_OFF_AVAIL, self.avail);
        write_u64_le(&mut out, ST_OFF_AVAIL_MAX, self.avail_max);
        write_u64_le(&mut out, ST_OFF_OVERRANGE, self.overrange);
        out
    }

    /// Decodes from a 152-byte Linux `struct snd_pcm_status` image.
    pub fn decode(buf: &[u8]) -> Result<Self, MediaUapiError> {
        if buf.len() < SND_PCM_STATUS_SIZE {
            return Err(MediaUapiError::Truncated);
        }
        let state = AlsaPcmState::from_raw(read_u32_le(buf, ST_OFF_STATE))
            .ok_or(MediaUapiError::InvalidArgument)?;
        Ok(Self {
            state,
            appl_ptr: read_u64_le(buf, ST_OFF_APPL_PTR),
            hw_ptr: read_u64_le(buf, ST_OFF_HW_PTR),
            avail: read_u64_le(buf, ST_OFF_AVAIL),
            avail_max: read_u64_le(buf, ST_OFF_AVAIL_MAX),
            overrange: read_u64_le(buf, ST_OFF_OVERRANGE),
        })
    }
}

/// Pure ALSA PCM substream lifecycle state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlsaPcmStateMachine {
    state: AlsaPcmState,
    hw_params: Option<AlsaPcmHwParams>,
    sw_params: Option<AlsaPcmSwParams>,
}

impl AlsaPcmStateMachine {
    /// Starts in [`AlsaPcmState::Open`].
    pub const fn new() -> Self {
        Self {
            state: AlsaPcmState::Open,
            hw_params: None,
            sw_params: None,
        }
    }

    /// Current PCM state.
    pub const fn state(&self) -> AlsaPcmState {
        self.state
    }

    /// Active hardware parameters, if configured.
    pub const fn hw_params(&self) -> Option<AlsaPcmHwParams> {
        self.hw_params
    }

    /// Active software parameters, if configured.
    pub const fn sw_params(&self) -> Option<AlsaPcmSwParams> {
        self.sw_params
    }

    /// Applies `SNDRV_PCM_IOCTL_HW_PARAMS`.
    pub fn set_hw_params(&mut self, params: AlsaPcmHwParams) -> Result<(), MediaUapiError> {
        match self.state {
            AlsaPcmState::Open | AlsaPcmState::Setup | AlsaPcmState::Prepared => {
                self.hw_params = Some(params);
                self.state = AlsaPcmState::Setup;
                Ok(())
            }
            _ => Err(MediaUapiError::BadState),
        }
    }

    /// Applies `SNDRV_PCM_IOCTL_HW_FREE`.
    pub fn hw_free(&mut self) -> Result<(), MediaUapiError> {
        match self.state {
            AlsaPcmState::Open | AlsaPcmState::Setup | AlsaPcmState::Prepared => {
                self.hw_params = None;
                self.sw_params = None;
                self.state = AlsaPcmState::Open;
                Ok(())
            }
            _ => Err(MediaUapiError::BadState),
        }
    }

    /// Applies `SNDRV_PCM_IOCTL_SW_PARAMS`.
    pub fn set_sw_params(&mut self, params: AlsaPcmSwParams) -> Result<(), MediaUapiError> {
        if self.state == AlsaPcmState::Open {
            return Err(MediaUapiError::BadState);
        }
        self.sw_params = Some(params);
        Ok(())
    }

    /// Applies `SNDRV_PCM_IOCTL_PREPARE`.
    pub fn prepare(&mut self) -> Result<(), MediaUapiError> {
        match self.state {
            AlsaPcmState::Open | AlsaPcmState::Suspended => Err(MediaUapiError::BadState),
            AlsaPcmState::Setup
            | AlsaPcmState::Prepared
            | AlsaPcmState::Running
            | AlsaPcmState::Xrun
            | AlsaPcmState::Draining
            | AlsaPcmState::Paused => {
                self.state = AlsaPcmState::Prepared;
                Ok(())
            }
        }
    }

    /// Applies `SNDRV_PCM_IOCTL_START`.
    pub fn start(&mut self) -> Result<(), MediaUapiError> {
        match self.state {
            AlsaPcmState::Prepared => {
                self.state = AlsaPcmState::Running;
                Ok(())
            }
            _ => Err(MediaUapiError::BadState),
        }
    }

    /// Applies `SNDRV_PCM_IOCTL_PAUSE`.
    pub fn pause(&mut self, enable: bool) -> Result<(), MediaUapiError> {
        match (self.state, enable) {
            (AlsaPcmState::Running, true) => {
                self.state = AlsaPcmState::Paused;
                Ok(())
            }
            (AlsaPcmState::Paused, false) => {
                self.state = AlsaPcmState::Running;
                Ok(())
            }
            _ => Err(MediaUapiError::BadState),
        }
    }

    /// Applies `SNDRV_PCM_IOCTL_DROP` (stops immediately and returns to `Setup` if configured).
    pub fn drop_stream(&mut self) -> Result<(), MediaUapiError> {
        match self.state {
            AlsaPcmState::Open => Err(MediaUapiError::BadState),
            _ => {
                self.state = AlsaPcmState::Setup;
                Ok(())
            }
        }
    }

    /// Applies `SNDRV_PCM_IOCTL_DRAIN`.
    pub fn drain(&mut self) -> Result<(), MediaUapiError> {
        match self.state {
            AlsaPcmState::Open => Err(MediaUapiError::BadState),
            AlsaPcmState::Running => {
                self.state = AlsaPcmState::Setup;
                Ok(())
            }
            _ => {
                self.state = AlsaPcmState::Setup;
                Ok(())
            }
        }
    }

    /// Applies `SNDRV_PCM_IOCTL_RESET`.
    pub fn reset(&mut self) -> Result<(), MediaUapiError> {
        match self.state {
            AlsaPcmState::Open => Err(MediaUapiError::BadState),
            _ => Ok(()),
        }
    }
}

impl Default for AlsaPcmStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

/// Decoded Linux `struct v4l2_capability` (104 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2Capability {
    /// Driver name (16 bytes, NUL-terminated).
    pub driver: [u8; 16],
    /// Card description (32 bytes, NUL-terminated).
    pub card: [u8; 32],
    /// Bus info string (32 bytes, NUL-terminated).
    pub bus_info: [u8; 32],
    /// Kernel driver version (`KERNEL_VERSION(major, minor, patch)`).
    pub version: u32,
    /// Full capabilities bitmask.
    pub capabilities: u32,
    /// Per-device capabilities bitmask.
    pub device_caps: u32,
}

impl V4l2Capability {
    /// Constructs a capability descriptor with NUL-terminated ASCII fields.
    pub fn new(
        driver_bytes: &[u8],
        card_bytes: &[u8],
        bus_bytes: &[u8],
        version: u32,
        device_caps: u32,
    ) -> Self {
        let mut driver = [0u8; 16];
        let mut card = [0u8; 32];
        let mut bus_info = [0u8; 32];
        copy_cstr_padded(&mut driver, driver_bytes);
        copy_cstr_padded(&mut card, card_bytes);
        copy_cstr_padded(&mut bus_info, bus_bytes);
        Self {
            driver,
            card,
            bus_info,
            version,
            capabilities: device_caps | V4L2_CAP_DEVICE_CAPS,
            device_caps,
        }
    }

    /// Encodes into the 104-byte Linux `struct v4l2_capability` wire layout.
    pub fn encode(&self) -> [u8; V4L2_CAPABILITY_SIZE] {
        let mut out = [0u8; V4L2_CAPABILITY_SIZE];
        out[0..16].copy_from_slice(&self.driver);
        out[16..48].copy_from_slice(&self.card);
        out[48..80].copy_from_slice(&self.bus_info);
        write_u32_le(&mut out, 80, self.version);
        write_u32_le(&mut out, 84, self.capabilities);
        write_u32_le(&mut out, 88, self.device_caps);
        out
    }

    /// Decodes from a 104-byte Linux `struct v4l2_capability` wire image.
    pub fn decode(buf: &[u8]) -> Result<Self, MediaUapiError> {
        if buf.len() < V4L2_CAPABILITY_SIZE {
            return Err(MediaUapiError::Truncated);
        }
        let mut driver = [0u8; 16];
        let mut card = [0u8; 32];
        let mut bus_info = [0u8; 32];
        driver.copy_from_slice(&buf[0..16]);
        card.copy_from_slice(&buf[16..48]);
        bus_info.copy_from_slice(&buf[48..80]);
        Ok(Self {
            driver,
            card,
            bus_info,
            version: read_u32_le(buf, 80),
            capabilities: read_u32_le(buf, 84),
            device_caps: read_u32_le(buf, 88),
        })
    }
}

/// Maps a Linux V4L2 FourCC `u32` (little-endian bytes) to [`V4l2PixelFormat`].
pub const fn pixel_format_from_fourcc_le(fourcc: u32) -> Option<V4l2PixelFormat> {
    match &fourcc.to_le_bytes() {
        b"YUYV" => Some(V4l2PixelFormat::Yuyv),
        b"NV12" => Some(V4l2PixelFormat::Nv12),
        b"MJPG" => Some(V4l2PixelFormat::Mjpeg),
        b"RGB3" => Some(V4l2PixelFormat::Rgb24),
        b"AB24" => Some(V4l2PixelFormat::Rgba32),
        _ => None,
    }
}

/// Maps a [`V4l2PixelFormat`] to its little-endian Linux V4L2 FourCC `u32`.
pub const fn pixel_format_to_fourcc_le(fmt: V4l2PixelFormat) -> u32 {
    u32::from_le_bytes(fmt.fourcc())
}

/// Decoded single-planar `struct v4l2_format` (208 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2Format {
    /// Buffer type (`V4L2_BUF_TYPE_VIDEO_CAPTURE` or `V4L2_BUF_TYPE_VIDEO_OUTPUT`).
    pub buf_type: u32,
    /// Validated format configuration.
    pub config: V4l2FormatConfig,
    /// Scan order (`V4L2_FIELD_NONE`).
    pub field: u32,
}

impl V4l2Format {
    /// Encodes into the 208-byte Linux `struct v4l2_format` wire layout.
    pub fn encode(&self) -> [u8; V4L2_FORMAT_SIZE] {
        let mut out = [0u8; V4L2_FORMAT_SIZE];
        write_u32_le(&mut out, V4L2_FMT_OFF_TYPE, self.buf_type);
        write_u32_le(&mut out, V4L2_FMT_OFF_PIX, self.config.width);
        write_u32_le(&mut out, V4L2_FMT_OFF_PIX + 4, self.config.height);
        write_u32_le(
            &mut out,
            V4L2_FMT_OFF_PIX + 8,
            pixel_format_to_fourcc_le(self.config.pixel_format),
        );
        write_u32_le(&mut out, V4L2_FMT_OFF_PIX + 12, self.field);
        write_u32_le(&mut out, V4L2_FMT_OFF_PIX + 16, self.config.bytes_per_line);
        write_u32_le(&mut out, V4L2_FMT_OFF_PIX + 20, self.config.size_image);
        out
    }

    /// Decodes and validates a 208-byte Linux `struct v4l2_format` image.
    ///
    /// Recomputes `bytes_per_line` and `size_image` through
    /// [`V4l2FormatConfig::new`] so callers cannot forge overflowing layouts.
    pub fn decode(buf: &[u8]) -> Result<Self, MediaUapiError> {
        if buf.len() < V4L2_FORMAT_SIZE {
            return Err(MediaUapiError::Truncated);
        }
        let buf_type = read_u32_le(buf, V4L2_FMT_OFF_TYPE);
        if buf_type != V4L2_BUF_TYPE_VIDEO_CAPTURE && buf_type != V4L2_BUF_TYPE_VIDEO_OUTPUT {
            return Err(MediaUapiError::InvalidArgument);
        }
        let width = read_u32_le(buf, V4L2_FMT_OFF_PIX);
        let height = read_u32_le(buf, V4L2_FMT_OFF_PIX + 4);
        let fourcc = read_u32_le(buf, V4L2_FMT_OFF_PIX + 8);
        let pix = pixel_format_from_fourcc_le(fourcc).ok_or(MediaUapiError::InvalidArgument)?;
        let config =
            V4l2FormatConfig::new(pix, width, height).ok_or(MediaUapiError::InvalidArgument)?;
        Ok(Self {
            buf_type,
            config,
            field: V4L2_FIELD_NONE,
        })
    }

    /// Validates only the `type` field for `VIDIOC_G_FMT`.
    pub fn decode_buf_type(buf: &[u8]) -> Result<u32, MediaUapiError> {
        if buf.len() < V4L2_FORMAT_SIZE {
            return Err(MediaUapiError::Truncated);
        }
        let buf_type = read_u32_le(buf, V4L2_FMT_OFF_TYPE);
        if buf_type != V4L2_BUF_TYPE_VIDEO_CAPTURE && buf_type != V4L2_BUF_TYPE_VIDEO_OUTPUT {
            return Err(MediaUapiError::InvalidArgument);
        }
        Ok(buf_type)
    }
}

/// Validates a `V4L2_BUF_TYPE_*` argument for `VIDIOC_STREAMON`/`STREAMOFF`.
pub const fn validate_v4l2_stream_type(
    buf_type: u32,
    allow_capture: bool,
    allow_output: bool,
) -> Result<(), MediaUapiError> {
    match buf_type {
        V4L2_BUF_TYPE_VIDEO_CAPTURE if allow_capture => Ok(()),
        V4L2_BUF_TYPE_VIDEO_OUTPUT if allow_output => Ok(()),
        _ => Err(MediaUapiError::InvalidArgument),
    }
}

/// Checks that a caller-supplied [`V4l2FormatConfig`] matches canonical layout
/// math (rejects zero dimensions, odd YUYV/NV12 sizes, and forged stride/size).
pub const fn validate_v4l2_format_config(cfg: V4l2FormatConfig) -> bool {
    let Some(canonical) = V4l2FormatConfig::new(cfg.pixel_format, cfg.width, cfg.height) else {
        return false;
    };
    canonical.bytes_per_line == cfg.bytes_per_line && canonical.size_image == cfg.size_image
}

/// Decoded Linux `struct v4l2_requestbuffers` (20 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2RequestBuffers {
    /// Number of requested/allocated buffers (`0` frees buffers).
    pub count: u32,
    /// Buffer type (`V4L2_BUF_TYPE_VIDEO_CAPTURE` or `VIDEO_OUTPUT`).
    pub buf_type: u32,
    /// Memory model (`V4L2_MEMORY_MMAP` or `V4L2_MEMORY_USERPTR`).
    pub memory: u32,
    /// Capability bitmask reported back to userspace.
    pub capabilities: u32,
    /// Flags bitmask.
    pub flags: u8,
}

impl V4l2RequestBuffers {
    /// Encodes into the 20-byte Linux `struct v4l2_requestbuffers` wire layout.
    pub fn encode(&self) -> [u8; V4L2_REQUESTBUFFERS_SIZE] {
        let mut out = [0u8; V4L2_REQUESTBUFFERS_SIZE];
        write_u32_le(&mut out, 0, self.count);
        write_u32_le(&mut out, 4, self.buf_type);
        write_u32_le(&mut out, 8, self.memory);
        write_u32_le(&mut out, 12, self.capabilities);
        out[16] = self.flags;
        out
    }

    /// Decodes from a 20-byte Linux `struct v4l2_requestbuffers` image.
    pub fn decode(buf: &[u8]) -> Result<Self, MediaUapiError> {
        if buf.len() < V4L2_REQUESTBUFFERS_SIZE {
            return Err(MediaUapiError::Truncated);
        }
        let memory = read_u32_le(buf, 8);
        if memory != V4L2_MEMORY_MMAP && memory != V4L2_MEMORY_USERPTR {
            return Err(MediaUapiError::InvalidArgument);
        }
        Ok(Self {
            count: read_u32_le(buf, 0),
            buf_type: read_u32_le(buf, 4),
            memory,
            capabilities: read_u32_le(buf, 12),
            flags: buf[16],
        })
    }
}

/// Decoded subset of Linux `struct v4l2_buffer` (88 bytes on 64-bit Linux).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2Buffer {
    /// Buffer slot index (`0..requested_count`).
    pub index: u32,
    /// Buffer type (`V4L2_BUF_TYPE_VIDEO_CAPTURE` or `VIDEO_OUTPUT`).
    pub buf_type: u32,
    /// Valid bytes in the buffer (`<= length`).
    pub bytes_used: u32,
    /// `V4L2_BUF_FLAG_*` bitmask.
    pub flags: u32,
    /// Scan order (`V4L2_FIELD_NONE`).
    pub field: u32,
    /// Timestamp seconds (`timeval.tv_sec`).
    pub timestamp_sec: i64,
    /// Timestamp microseconds (`timeval.tv_usec`, `0..1_000_000`).
    pub timestamp_usec: i64,
    /// Monotonic frame sequence number.
    pub sequence: u32,
    /// Memory model (`V4L2_MEMORY_MMAP` or `V4L2_MEMORY_USERPTR`).
    pub memory: u32,
    /// `m.offset` (for MMAP) or `m.userptr` (for USERPTR).
    pub offset_or_userptr: u64,
    /// Total buffer byte length.
    pub length: u32,
}

impl V4l2Buffer {
    /// Encodes into the 88-byte Linux `struct v4l2_buffer` wire layout.
    pub fn encode(&self) -> [u8; V4L2_BUFFER_SIZE] {
        let mut out = [0u8; V4L2_BUFFER_SIZE];
        write_u32_le(&mut out, 0, self.index);
        write_u32_le(&mut out, 4, self.buf_type);
        write_u32_le(&mut out, 8, self.bytes_used);
        write_u32_le(&mut out, 12, self.flags);
        write_u32_le(&mut out, 16, self.field);
        write_u64_le(&mut out, 24, self.timestamp_sec as u64);
        write_u64_le(&mut out, 32, self.timestamp_usec as u64);
        write_u32_le(&mut out, 56, self.sequence);
        write_u32_le(&mut out, 60, self.memory);
        write_u64_le(&mut out, 64, self.offset_or_userptr);
        write_u32_le(&mut out, 72, self.length);
        out
    }

    /// Decodes from an 88-byte Linux `struct v4l2_buffer` wire image.
    pub fn decode(buf: &[u8]) -> Result<Self, MediaUapiError> {
        if buf.len() < V4L2_BUFFER_SIZE {
            return Err(MediaUapiError::Truncated);
        }
        let memory = read_u32_le(buf, 60);
        if memory != V4L2_MEMORY_MMAP && memory != V4L2_MEMORY_USERPTR {
            return Err(MediaUapiError::InvalidArgument);
        }
        Ok(Self {
            index: read_u32_le(buf, 0),
            buf_type: read_u32_le(buf, 4),
            bytes_used: read_u32_le(buf, 8),
            flags: read_u32_le(buf, 12),
            field: read_u32_le(buf, 16),
            timestamp_sec: read_u64_le(buf, 24) as i64,
            timestamp_usec: read_u64_le(buf, 32) as i64,
            sequence: read_u32_le(buf, 56),
            memory,
            offset_or_userptr: read_u64_le(buf, 64),
            length: read_u32_le(buf, 72),
        })
    }
}

/// Slot metadata retained inside [`V4l2BufferRing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RingSlotMeta {
    queued: bool,
    bytes_used: u32,
    timestamp_sec: i64,
    timestamp_usec: i64,
    sequence: u32,
    keyframe: bool,
}

impl RingSlotMeta {
    const EMPTY: Self = Self {
        queued: false,
        bytes_used: 0,
        timestamp_sec: 0,
        timestamp_usec: 0,
        sequence: 0,
        keyframe: false,
    };
}

/// Pure-safe `VIDIOC_{REQBUFS,QBUF,DQBUF}` buffer-queue state machine.
///
/// Tracks `requested_count <= SLOTS` buffers, strict FIFO ordering, double-queue
/// rejection, payload length bounds (`<= max_buffer_bytes`), and zero-leak
/// reclamation on `stream_off()` or `REQBUFS(count = 0)`.
#[derive(Clone, Debug)]
pub struct V4l2BufferRing<const SLOTS: usize> {
    requested_count: usize,
    memory: u32,
    max_buffer_bytes: u32,
    slots: [RingSlotMeta; SLOTS],
    fifo: [usize; SLOTS],
    head: usize,
    tail: usize,
    queued_count: usize,
    next_sequence: u32,
}

impl<const SLOTS: usize> V4l2BufferRing<SLOTS> {
    /// Creates an unallocated `V4l2BufferRing` with `SLOTS >= 1`.
    pub const fn new(max_buffer_bytes: u32) -> Self {
        const {
            assert!(SLOTS >= 1, "V4l2BufferRing requires at least 1 slot");
        }
        Self {
            requested_count: 0,
            memory: V4L2_MEMORY_MMAP,
            max_buffer_bytes,
            slots: [RingSlotMeta::EMPTY; SLOTS],
            fifo: [0; SLOTS],
            head: 0,
            tail: 0,
            queued_count: 0,
            next_sequence: 0,
        }
    }

    /// Number of buffers allocated via the most recent `REQBUFS`.
    pub const fn requested_count(&self) -> usize {
        self.requested_count
    }

    /// Number of buffers currently queued in the FIFO.
    pub const fn queued_count(&self) -> usize {
        self.queued_count
    }

    /// Configured maximum buffer byte length (`sizeimage`).
    pub const fn max_buffer_bytes(&self) -> u32 {
        self.max_buffer_bytes
    }

    /// Updates `max_buffer_bytes` (only when no buffers are queued).
    pub fn set_max_buffer_bytes(&mut self, bytes: u32) -> Result<(), MediaUapiError> {
        if self.queued_count > 0 {
            return Err(MediaUapiError::Busy);
        }
        self.max_buffer_bytes = bytes;
        Ok(())
    }

    /// Handles `VIDIOC_REQBUFS`.
    ///
    /// Rejects reallocation while buffers are queued (`Busy`), validates `memory`,
    /// clamps positive `count` into `1..=SLOTS`, and clears all state when
    /// `count == 0`.
    pub fn reqbufs(&mut self, count: u32, memory: u32) -> Result<u32, MediaUapiError> {
        if memory != V4L2_MEMORY_MMAP && memory != V4L2_MEMORY_USERPTR {
            return Err(MediaUapiError::InvalidArgument);
        }
        if self.queued_count > 0 {
            return Err(MediaUapiError::Busy);
        }
        self.slots = [RingSlotMeta::EMPTY; SLOTS];
        self.head = 0;
        self.tail = 0;
        self.queued_count = 0;
        self.next_sequence = 0;
        self.memory = memory;
        if count == 0 {
            self.requested_count = 0;
            return Ok(0);
        }
        let granted = (count as usize).min(SLOTS);
        self.requested_count = granted;
        Ok(granted as u32)
    }

    /// Handles `VIDIOC_QBUF`: validates `buf`, marks slot `index` queued, and
    /// appends it to the FIFO.
    pub fn qbuf(&mut self, buf: &V4l2Buffer) -> Result<V4l2Buffer, MediaUapiError> {
        if self.requested_count == 0 {
            return Err(MediaUapiError::BadState);
        }
        if buf.memory != self.memory {
            return Err(MediaUapiError::InvalidArgument);
        }
        let idx = buf.index as usize;
        if idx >= self.requested_count {
            return Err(MediaUapiError::InvalidArgument);
        }
        if self.slots[idx].queued {
            return Err(MediaUapiError::InvalidArgument);
        }
        if buf.bytes_used > self.max_buffer_bytes {
            return Err(MediaUapiError::InvalidArgument);
        }
        if self.queued_count >= self.requested_count {
            return Err(MediaUapiError::Busy);
        }
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        let keyframe = (buf.flags & V4L2_BUF_FLAG_KEYFRAME) != 0;
        self.slots[idx] = RingSlotMeta {
            queued: true,
            bytes_used: buf.bytes_used,
            timestamp_sec: buf.timestamp_sec,
            timestamp_usec: buf.timestamp_usec,
            sequence: seq,
            keyframe,
        };
        self.fifo[self.head] = idx;
        self.head = (self.head + 1) % SLOTS;
        self.queued_count += 1;

        Ok(V4l2Buffer {
            index: buf.index,
            buf_type: buf.buf_type,
            bytes_used: buf.bytes_used,
            flags: V4L2_BUF_FLAG_MAPPED
                | V4L2_BUF_FLAG_QUEUED
                | if keyframe { V4L2_BUF_FLAG_KEYFRAME } else { 0 },
            field: V4L2_FIELD_NONE,
            timestamp_sec: buf.timestamp_sec,
            timestamp_usec: buf.timestamp_usec,
            sequence: seq,
            memory: self.memory,
            offset_or_userptr: if self.memory == V4L2_MEMORY_MMAP {
                (idx as u64).saturating_mul(self.max_buffer_bytes as u64)
            } else {
                buf.offset_or_userptr
            },
            length: self.max_buffer_bytes,
        })
    }

    /// Handles `VIDIOC_DQBUF`: pops the oldest queued buffer or returns
    /// [`MediaUapiError::Busy`] when the queue is empty (`EAGAIN`).
    pub fn dqbuf(&mut self, buf_type: u32) -> Result<V4l2Buffer, MediaUapiError> {
        if self.requested_count == 0 {
            return Err(MediaUapiError::BadState);
        }
        if self.queued_count == 0 {
            return Err(MediaUapiError::Busy);
        }
        let idx = self.fifo[self.tail];
        self.tail = (self.tail + 1) % SLOTS;
        self.queued_count -= 1;
        let meta = self.slots[idx];
        self.slots[idx] = RingSlotMeta::EMPTY;

        Ok(V4l2Buffer {
            index: idx as u32,
            buf_type,
            bytes_used: meta.bytes_used,
            flags: V4L2_BUF_FLAG_MAPPED
                | V4L2_BUF_FLAG_DONE
                | if meta.keyframe {
                    V4L2_BUF_FLAG_KEYFRAME
                } else {
                    0
                },
            field: V4L2_FIELD_NONE,
            timestamp_sec: meta.timestamp_sec,
            timestamp_usec: meta.timestamp_usec,
            sequence: meta.sequence,
            memory: self.memory,
            offset_or_userptr: if self.memory == V4L2_MEMORY_MMAP {
                (idx as u64).saturating_mul(self.max_buffer_bytes as u64)
            } else {
                0
            },
            length: self.max_buffer_bytes,
        })
    }

    /// Reclaims all queued buffers (`VIDIOC_STREAMOFF`). Returns count reclaimed.
    pub fn stream_off(&mut self) -> usize {
        let reclaimed = self.queued_count;
        let mut i = 0;
        while i < SLOTS {
            self.slots[i] = RingSlotMeta::EMPTY;
            i += 1;
        }
        self.head = 0;
        self.tail = 0;
        self.queued_count = 0;
        reclaimed
    }
}

/// Wire codec for Linux `struct v4l2_fmtdesc` (64 bytes on 64-bit Linux).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2FmtDesc {
    /// Enumeration index (`0, 1, ...`).
    pub index: u32,
    /// Buffer type (`V4L2_BUF_TYPE_VIDEO_{CAPTURE,OUTPUT}`).
    pub buf_type: u32,
    /// Format flags (`V4L2_FMT_FLAG_COMPRESSED`, ...).
    pub flags: u32,
    /// NUL-padded human-readable description.
    pub description: [u8; 32],
    /// FourCC pixel format code.
    pub pixelformat: u32,
}

impl V4l2FmtDesc {
    /// Build a `v4l2_fmtdesc` entry for a supported [`V4l2PixelFormat`].
    pub fn for_pixel_format(index: u32, buf_type: u32, fmt: V4l2PixelFormat) -> Self {
        let (name, flags) = match fmt {
            V4l2PixelFormat::Mjpeg => (b"Motion-JPEG".as_slice(), V4L2_FMT_FLAG_COMPRESSED),
            V4l2PixelFormat::Yuyv => (b"YUYV 4:2:2".as_slice(), 0),
            V4l2PixelFormat::Nv12 => (b"Y/UV 4:2:0".as_slice(), 0),
            V4l2PixelFormat::Rgb24 => (b"24-bit RGB 8-8-8".as_slice(), 0),
            V4l2PixelFormat::Rgba32 => (b"32-bit RGBA 8-8-8-8".as_slice(), 0),
        };
        let mut description = [0u8; 32];
        copy_cstr_padded(&mut description, name);
        Self {
            index,
            buf_type,
            flags,
            description,
            pixelformat: pixel_format_to_fourcc_le(fmt),
        }
    }

    /// Encode into the 64-byte Linux `v4l2_fmtdesc` layout.
    pub fn encode(&self) -> [u8; V4L2_FMTDESC_SIZE] {
        let mut out = [0u8; V4L2_FMTDESC_SIZE];
        out[0..4].copy_from_slice(&self.index.to_le_bytes());
        out[4..8].copy_from_slice(&self.buf_type.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..44].copy_from_slice(&self.description);
        out[44..48].copy_from_slice(&self.pixelformat.to_le_bytes());
        out
    }

    /// Decode `(index, buf_type, flags, description, pixelformat)` from a 64-byte buffer.
    pub fn decode(bytes: &[u8]) -> Result<Self, MediaUapiError> {
        if bytes.len() < V4L2_FMTDESC_SIZE {
            return Err(MediaUapiError::Truncated);
        }
        let mut description = [0u8; 32];
        description.copy_from_slice(&bytes[12..44]);
        Ok(Self {
            index: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            buf_type: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            flags: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            description,
            pixelformat: u32::from_le_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alsa_info_sw_params_and_status_round_trip() {
        let info = AlsaPcmInfo::new(
            1,
            0,
            SNDRV_PCM_STREAM_PLAYBACK,
            b"scarlett4i4",
            b"Focusrite Scarlett 4i4 Gen 4",
            b"subdevice #0",
        );
        let wire = info.encode();
        assert_eq!(wire.len(), SND_PCM_INFO_SIZE);
        let decoded = AlsaPcmInfo::decode(&wire).unwrap();
        assert_eq!(decoded, info);
        assert_eq!(decoded.id[63], 0);
        assert_eq!(
            AlsaPcmInfo::decode(&wire[..16]),
            Err(MediaUapiError::Truncated)
        );

        let sw = AlsaPcmSwParams {
            tstamp_mode: 1,
            period_step: 1,
            avail_min: 256,
            start_threshold: 512,
            stop_threshold: 4096,
            silence_threshold: 0,
            silence_size: 0,
            boundary: 0x4000_0000,
        };
        assert_eq!(AlsaPcmSwParams::decode(&sw.encode()), Ok(sw));
        assert_eq!(
            AlsaPcmSwParams::decode(&[0u8; 32]),
            Err(MediaUapiError::Truncated)
        );

        let st = AlsaPcmStatus {
            state: AlsaPcmState::Running,
            appl_ptr: 1024,
            hw_ptr: 768,
            avail: 3840,
            avail_max: 4096,
            overrange: 2,
        };
        let st_wire = st.encode();
        assert_eq!(AlsaPcmStatus::decode(&st_wire), Ok(st));
        let mut bad_state = st_wire;
        write_u32_le(&mut bad_state, ST_OFF_STATE, 99);
        assert_eq!(
            AlsaPcmStatus::decode(&bad_state),
            Err(MediaUapiError::InvalidArgument)
        );
    }

    #[test]
    fn alsa_hw_params_refine_and_state_machine_lifecycle() {
        let caps = AlsaPcmCaps {
            sample_rate_hz: 48_000,
            max_channels: 4,
            pcm_format: SNDRV_PCM_FORMAT_S32_LE,
            sample_bits: 32,
            ring_capacity_frames: 4096,
        };
        let req = [0u8; SND_PCM_HW_PARAMS_SIZE];
        let (refined, wire) = AlsaPcmHwParams::refine(&req, caps).unwrap();
        assert_eq!(refined.rate_hz, 48_000);
        assert_eq!(refined.channels, 2);
        assert_eq!(refined.buffer_size, 4096);
        assert_eq!(refined.pcm_format, SNDRV_PCM_FORMAT_S32_LE);
        assert_eq!(AlsaPcmHwParams::decode(&wire), Ok(refined));

        // Reject out-of-range sample rate interval.
        let mut bad_rate = [0u8; SND_PCM_HW_PARAMS_SIZE];
        write_exact_interval(&mut bad_rate, HW_IDX_RATE, 96_000);
        assert_eq!(
            AlsaPcmHwParams::refine(&bad_rate, caps),
            Err(MediaUapiError::InvalidArgument)
        );

        let mut sm = AlsaPcmStateMachine::new();
        assert_eq!(sm.start(), Err(MediaUapiError::BadState));
        assert_eq!(sm.prepare(), Err(MediaUapiError::BadState));
        sm.set_hw_params(refined).unwrap();
        assert_eq!(sm.state(), AlsaPcmState::Setup);
        sm.prepare().unwrap();
        assert_eq!(sm.state(), AlsaPcmState::Prepared);
        sm.start().unwrap();
        assert_eq!(sm.state(), AlsaPcmState::Running);
        assert_eq!(sm.hw_free(), Err(MediaUapiError::BadState));
        sm.pause(true).unwrap();
        assert_eq!(sm.state(), AlsaPcmState::Paused);
        sm.pause(false).unwrap();
        assert_eq!(sm.state(), AlsaPcmState::Running);
        sm.drop_stream().unwrap();
        assert_eq!(sm.state(), AlsaPcmState::Setup);
        sm.hw_free().unwrap();
        assert_eq!(sm.state(), AlsaPcmState::Open);
    }

    #[test]
    fn v4l2_cap_format_and_validation() {
        let cap = V4l2Capability::new(
            b"moss-uvc",
            b"EMEET SmartCam C960",
            b"usb-0000:00:14.0-1",
            0x0006_0000,
            V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING | V4L2_CAP_READWRITE,
        );
        let cap_wire = cap.encode();
        assert_eq!(cap_wire.len(), V4L2_CAPABILITY_SIZE);
        assert_eq!(V4l2Capability::decode(&cap_wire), Ok(cap));
        assert_eq!(
            cap.capabilities & V4L2_CAP_DEVICE_CAPS,
            V4L2_CAP_DEVICE_CAPS
        );

        let cfg = V4l2FormatConfig::new(V4l2PixelFormat::Mjpeg, 1920, 1080).unwrap();
        assert!(validate_v4l2_format_config(cfg));
        let mut forged = cfg;
        forged.size_image = forged.size_image.saturating_add(1);
        assert!(!validate_v4l2_format_config(forged));

        let fmt = V4l2Format {
            buf_type: V4L2_BUF_TYPE_VIDEO_CAPTURE,
            config: cfg,
            field: V4L2_FIELD_NONE,
        };
        let fmt_wire = fmt.encode();
        assert_eq!(fmt_wire.len(), V4L2_FORMAT_SIZE);
        assert_eq!(V4l2Format::decode(&fmt_wire), Ok(fmt));

        // Reject invalid buffer type and unknown FourCC.
        let mut bad_type = fmt_wire;
        write_u32_le(&mut bad_type, V4L2_FMT_OFF_TYPE, 99);
        assert_eq!(
            V4l2Format::decode(&bad_type),
            Err(MediaUapiError::InvalidArgument)
        );
        let mut bad_fourcc = fmt_wire;
        write_u32_le(
            &mut bad_fourcc,
            V4L2_FMT_OFF_PIX + 8,
            u32::from_le_bytes(*b"XXXX"),
        );
        assert_eq!(
            V4l2Format::decode(&bad_fourcc),
            Err(MediaUapiError::InvalidArgument)
        );
        assert_eq!(
            validate_v4l2_stream_type(V4L2_BUF_TYPE_VIDEO_OUTPUT, true, false),
            Err(MediaUapiError::InvalidArgument)
        );
        assert_eq!(
            validate_v4l2_stream_type(V4L2_BUF_TYPE_VIDEO_CAPTURE, true, false),
            Ok(())
        );
    }

    #[test]
    fn v4l2_reqbufs_qbuf_dqbuf_codec_and_ring() {
        let rb = V4l2RequestBuffers {
            count: 3,
            buf_type: V4L2_BUF_TYPE_VIDEO_CAPTURE,
            memory: V4L2_MEMORY_MMAP,
            capabilities: 0,
            flags: 0,
        };
        let rb_wire = rb.encode();
        assert_eq!(rb_wire.len(), V4L2_REQUESTBUFFERS_SIZE);
        assert_eq!(V4l2RequestBuffers::decode(&rb_wire), Ok(rb));
        assert_eq!(
            V4l2RequestBuffers::decode(&rb_wire[..8]),
            Err(MediaUapiError::Truncated)
        );
        let mut bad_mem = rb_wire;
        write_u32_le(&mut bad_mem, 8, 99);
        assert_eq!(
            V4l2RequestBuffers::decode(&bad_mem),
            Err(MediaUapiError::InvalidArgument)
        );

        let mut ring: V4l2BufferRing<4> = V4l2BufferRing::new(4096);
        assert_eq!(
            ring.dqbuf(V4L2_BUF_TYPE_VIDEO_CAPTURE),
            Err(MediaUapiError::BadState)
        );
        assert_eq!(ring.reqbufs(8, V4L2_MEMORY_MMAP), Ok(4)); // clamped to SLOTS
        assert_eq!(ring.requested_count(), 4);

        let q0 = V4l2Buffer {
            index: 0,
            buf_type: V4L2_BUF_TYPE_VIDEO_CAPTURE,
            bytes_used: 1024,
            flags: V4L2_BUF_FLAG_KEYFRAME,
            field: V4L2_FIELD_NONE,
            timestamp_sec: 12,
            timestamp_usec: 345_678,
            sequence: 0,
            memory: V4L2_MEMORY_MMAP,
            offset_or_userptr: 0,
            length: 4096,
        };
        let q0_wire = q0.encode();
        assert_eq!(q0_wire.len(), V4L2_BUFFER_SIZE);
        assert_eq!(V4l2Buffer::decode(&q0_wire), Ok(q0));

        let queued = ring.qbuf(&q0).unwrap();
        assert_eq!(queued.flags & V4L2_BUF_FLAG_QUEUED, V4L2_BUF_FLAG_QUEUED);
        assert_eq!(queued.flags & V4L2_BUF_FLAG_MAPPED, V4L2_BUF_FLAG_MAPPED);
        assert_eq!(queued.sequence, 0);
        // Double-queue same slot rejected.
        assert_eq!(ring.qbuf(&q0), Err(MediaUapiError::InvalidArgument));
        // Oversized payload rejected.
        let mut big = q0;
        big.index = 1;
        big.bytes_used = 4097;
        assert_eq!(ring.qbuf(&big), Err(MediaUapiError::InvalidArgument));
        // Realloc while queued rejected.
        assert_eq!(ring.reqbufs(0, V4L2_MEMORY_MMAP), Err(MediaUapiError::Busy));

        let dq = ring.dqbuf(V4L2_BUF_TYPE_VIDEO_CAPTURE).unwrap();
        assert_eq!(dq.index, 0);
        assert_eq!(dq.bytes_used, 1024);
        assert_eq!(dq.timestamp_sec, 12);
        assert_eq!(dq.timestamp_usec, 345_678);
        assert_eq!(dq.flags & V4L2_BUF_FLAG_DONE, V4L2_BUF_FLAG_DONE);
        assert_eq!(dq.flags & V4L2_BUF_FLAG_KEYFRAME, V4L2_BUF_FLAG_KEYFRAME);
        assert_eq!(
            ring.dqbuf(V4L2_BUF_TYPE_VIDEO_CAPTURE),
            Err(MediaUapiError::Busy)
        );

        let _ = ring.qbuf(&q0).unwrap();
        assert_eq!(ring.stream_off(), 1);
        assert_eq!(ring.queued_count(), 0);
        assert_eq!(ring.reqbufs(0, V4L2_MEMORY_MMAP), Ok(0));
    }

    #[test]
    fn v4l2_fmtdesc_roundtrip_and_enum() {
        let desc =
            V4l2FmtDesc::for_pixel_format(0, V4L2_BUF_TYPE_VIDEO_CAPTURE, V4l2PixelFormat::Mjpeg);
        let wire = desc.encode();
        assert_eq!(wire.len(), V4L2_FMTDESC_SIZE);
        assert_eq!(V4l2FmtDesc::decode(&wire), Ok(desc));
        assert_eq!(desc.flags, V4L2_FMT_FLAG_COMPRESSED);
        assert_eq!(
            desc.pixelformat,
            pixel_format_to_fourcc_le(V4l2PixelFormat::Mjpeg)
        );
    }
}
