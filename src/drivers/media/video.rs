//! Video driver wiring for UVC 1.0/1.1/1.5 cameras and virtual `v4l2loopback`
//! queues.
//!
//! Built entirely without `unsafe` on top of [`libkernel_media::uvc`],
//! [`libkernel_media::loopback`], and [`libkernel_media::uapi`]. Exposes
//! `/dev/video*` character devices on demand and stays dormant when no camera
//! or loopback queue is attached.

use alloc::{
    boxed::Box, collections::btree_map::BTreeMap, format, string::String, sync::Arc, vec, vec::Vec,
};
use async_trait::async_trait;
use core::sync::atomic::{AtomicUsize, Ordering};

use libkernel::{
    driver::CharDevDescriptor,
    error::{KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
};
use libkernel_media::{
    AssemblyEvent, LoopbackError, LoopbackStats, MediaUapiError, OverflowPolicy, UsbId,
    UvcCameraProfile, UvcFrameAssembler, UvcProbeCommit, UvcQuirks, UvcVsDescriptor,
    V4L2_BUFFER_SIZE, V4L2_CAP_READWRITE, V4L2_CAP_STREAMING, V4L2_CAP_VIDEO_CAPTURE,
    V4L2_CAP_VIDEO_OUTPUT, V4L2_FIELD_NONE, V4L2_FMTDESC_SIZE, V4L2_FORMAT_SIZE,
    V4L2_REQUESTBUFFERS_SIZE, V4l2Buffer, V4l2BufferRing, V4l2Capability, V4l2FmtDesc, V4l2Format,
    V4l2FormatConfig, V4l2FrameMeta, V4l2LoopbackQueue, V4l2PixelFormat, V4l2RequestBuffers,
    VIDIOC_DQBUF, VIDIOC_ENUM_FMT, VIDIOC_G_FMT, VIDIOC_QBUF, VIDIOC_QUERYCAP, VIDIOC_REQBUFS,
    VIDIOC_S_FMT, VIDIOC_STREAMOFF, VIDIOC_STREAMON, VIDIOC_TRY_FMT, lookup_cyrene_uvc,
    parse_payload_header, parse_vs_descriptor, validate_v4l2_format_config,
    validate_v4l2_stream_type,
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

/// Buffer slots allocated per virtual `v4l2loopback` device queue.
pub const LOOPBACK_SLOTS: usize = 4;

/// Maximum assembled frame size tracked for a UVC camera stream (4 MiB).
pub const DEFAULT_MAX_UVC_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum raw UVC packet size accepted in one `write(2)` call.
const MAX_UVC_PACKET_BYTES: usize = 65_536;

/// Synthetic Linux-style driver version reported in `VIDIOC_QUERYCAP`.
const MOSS_V4L2_VERSION: u32 = 0x0006_0800;

/// Kind of `/dev/video*` device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoDeviceKind {
    /// USB Video Class camera (e.g. EMEET SmartCam C960 `328f:00e2`).
    UvcCamera {
        id: UsbId,
        supports_mjpeg: bool,
        supports_yuy2: bool,
        max_width: u16,
        max_height: u16,
        max_fps: u8,
        vs_descriptors_parsed: usize,
        quirks: UvcQuirks,
    },
    /// Virtual `v4l2loopback` frame queue.
    Loopback {
        format: V4l2FormatConfig,
        policy: OverflowPolicy,
        slots: usize,
    },
}

/// Read-only snapshot describing one registered `/dev/video*` node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoDeviceSummary {
    /// Device index (`/dev/video{index}`).
    pub index: usize,
    /// Node name relative to `/dev`.
    pub node: String,
    /// Human-readable device name.
    pub name: String,
    /// Device kind and capabilities.
    pub kind: VideoDeviceKind,
}

/// Result returned by [`attach_uvc_camera`] when a camera is accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UvcCameraAttachment {
    /// Registered `/dev/video*` summary.
    pub summary: VideoDeviceSummary,
    /// Matched Cyrene profile name, if known.
    pub cyrene_profile: Option<&'static str>,
}

/// Result returned by [`create_loopback_device`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopbackAttachment {
    /// Registered `/dev/video*` summary.
    pub summary: VideoDeviceSummary,
}

struct UvcStreamState {
    format: V4l2FormatConfig,
    ring: V4l2BufferRing<LOOPBACK_SLOTS>,
    streaming: bool,
}

struct UvcCameraDevice {
    summary: VideoDeviceSummary,
    assembler: SpinLock<UvcFrameAssembler>,
    stream: SpinLock<UvcStreamState>,
    _probe: Option<UvcProbeCommit>,
}

struct LoopbackStreamState {
    queue: V4l2LoopbackQueue<LOOPBACK_SLOTS>,
    ring: V4l2BufferRing<LOOPBACK_SLOTS>,
    policy: OverflowPolicy,
    streaming: bool,
}

struct LoopbackDevice {
    summary: VideoDeviceSummary,
    state: SpinLock<LoopbackStreamState>,
    open_count: AtomicUsize,
}

enum VideoEntry {
    Uvc(Arc<UvcCameraDevice>),
    Loopback(Arc<LoopbackDevice>),
}

impl VideoEntry {
    fn summary(&self) -> VideoDeviceSummary {
        match self {
            Self::Uvc(dev) => dev.summary.clone(),
            Self::Loopback(dev) => dev.summary.clone(),
        }
    }
}

struct VideoState {
    major: Option<u64>,
    next_video_index: usize,
    entries: BTreeMap<usize, VideoEntry>,
    devices: BTreeMap<u64, Arc<dyn OpenableDevice>>,
    node_names: Vec<String>,
}

impl VideoState {
    const fn new() -> Self {
        Self {
            major: None,
            next_video_index: 0,
            entries: BTreeMap::new(),
            devices: BTreeMap::new(),
            node_names: Vec::new(),
        }
    }

    fn reserve_video_index(&mut self) -> Result<(usize, u64)> {
        let idx = self.next_video_index;
        let minor = u64::try_from(idx).map_err(|_| KernelError::Overflow)?;
        self.next_video_index = idx.checked_add(1).ok_or(KernelError::Overflow)?;
        Ok((idx, minor))
    }

    fn find_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        self.devices.get(&minor).cloned()
    }
}

static VIDEO_STATE: SpinLock<VideoState> = SpinLock::new(VideoState::new());

struct VideoCharDriver;

impl CharDriver for VideoCharDriver {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        VIDEO_STATE.lock_save_irq().find_device(minor)
    }
}

struct UvcOpenable(Arc<UvcCameraDevice>);

impl OpenableDevice for UvcOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(UvcVideoFileOps {
                dev: Arc::clone(&self.0),
            }),
            flags,
        )))
    }
}

struct LoopbackOpenable(Arc<LoopbackDevice>);

impl OpenableDevice for LoopbackOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        self.0.open_count.fetch_add(1, Ordering::AcqRel);
        Ok(Arc::new(OpenFile::new(
            Box::new(LoopbackFileOps {
                dev: Arc::clone(&self.0),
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

fn render_uvc_info(dev: &UvcCameraDevice) -> String {
    let asm = dev.assembler.lock_save_irq();
    let streaming = dev.stream.lock_save_irq().streaming;
    let mut out = format!(
        "video={} node={} name=\"{}\" kind=uvc streaming={streaming} completed_frames={} dropped_frames={}\n",
        dev.summary.index,
        dev.summary.node,
        dev.summary.name,
        asm.completed_frames(),
        asm.dropped_frames()
    );
    if let VideoDeviceKind::UvcCamera {
        id,
        supports_mjpeg,
        supports_yuy2,
        max_width,
        max_height,
        max_fps,
        vs_descriptors_parsed,
        quirks,
    } = dev.summary.kind
    {
        out.push_str(&format!(
            "id={:04x}:{:04x} mjpeg={supports_mjpeg} yuy2={supports_yuy2} max={max_width}x{max_height}@{max_fps} vs_descs={vs_descriptors_parsed} quirks={:#x}\n",
            id.vendor_id,
            id.product_id,
            quirks.bits()
        ));
    }
    out
}

fn render_loopback_info(dev: &LoopbackDevice) -> String {
    let st = dev.state.lock_save_irq().queue.stats();
    format!(
        "video={} node={} name=\"{}\" kind=loopback free={} prod={} ready={} cons={} produced={} consumed={} dropped={} reclaimed={}\n",
        dev.summary.index,
        dev.summary.node,
        dev.summary.name,
        st.free_count,
        st.producer_count,
        st.ready_count,
        st.consumer_count,
        st.frames_produced,
        st.frames_consumed,
        st.frames_dropped,
        st.reclaimed_slots
    )
}

async fn read_u32_user(src: UA) -> Result<u32> {
    let mut raw = [0u8; 4];
    validate_user_buf(src, raw.len()).map_err(|_| KernelError::Fault)?;
    copy_from_user_slice(src, &mut raw).await?;
    Ok(u32::from_le_bytes(raw))
}

struct UvcVideoFileOps {
    dev: Arc<UvcCameraDevice>,
}

#[async_trait]
impl FileOps for UvcVideoFileOps {
    async fn readat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        let info = render_uvc_info(&self.dev);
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

    async fn write(&mut self, _ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        if count == 0 || count > MAX_UVC_PACKET_BYTES {
            return Err(KernelError::InvalidValue);
        }
        validate_user_buf(buf, count).map_err(|_| KernelError::Fault)?;
        let mut packet = vec![0u8; count];
        copy_from_user_slice(buf, &mut packet).await?;
        let (header, payload) =
            parse_payload_header(&packet).map_err(|_| KernelError::InvalidValue)?;
        let _event = self
            .dev
            .assembler
            .lock_save_irq()
            .ingest_header(&header, payload.len());
        Ok(count)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::SeekPipe)
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        let cmd = u32::try_from(request).map_err(|_| KernelError::NotATty)?;
        let dst = UA::from_value(argp);
        match cmd {
            VIDIOC_QUERYCAP => {
                let bus = format!("usb:video{}", self.dev.summary.index);
                let cap = V4l2Capability::new(
                    b"moss-uvc",
                    self.dev.summary.name.as_bytes(),
                    bus.as_bytes(),
                    MOSS_V4L2_VERSION,
                    V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING | V4L2_CAP_READWRITE,
                )
                .encode();
                validate_user_buf(dst, cap.len()).map_err(|_| KernelError::Fault)?;
                copy_to_user_slice(&cap, dst).await?;
                Ok(0)
            }
            VIDIOC_ENUM_FMT => {
                validate_user_buf(dst, V4L2_FMTDESC_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_FMTDESC_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let req = V4l2FmtDesc::decode(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(req.buf_type, true, false).map_err(map_uapi_err)?;
                let (has_mjpeg, has_yuy2) = match self.dev.summary.kind {
                    VideoDeviceKind::UvcCamera {
                        supports_mjpeg,
                        supports_yuy2,
                        ..
                    } => (supports_mjpeg, supports_yuy2),
                    VideoDeviceKind::Loopback { .. } => (false, false),
                };
                let mut fmts = [None, None];
                let mut count = 0usize;
                if has_mjpeg {
                    fmts[count] = Some(V4l2PixelFormat::Mjpeg);
                    count += 1;
                }
                if has_yuy2 {
                    fmts[count] = Some(V4l2PixelFormat::Yuyv);
                }
                let fmt = fmts
                    .get(req.index as usize)
                    .copied()
                    .flatten()
                    .ok_or(KernelError::InvalidValue)?;
                let encoded = V4l2FmtDesc::for_pixel_format(req.index, req.buf_type, fmt).encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_TRY_FMT => {
                validate_user_buf(dst, V4L2_FORMAT_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_FORMAT_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let fmt = V4l2Format::decode(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(fmt.buf_type, true, false).map_err(map_uapi_err)?;
                let encoded = fmt.encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_G_FMT => {
                validate_user_buf(dst, V4L2_FORMAT_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_FORMAT_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let buf_type = V4l2Format::decode_buf_type(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(buf_type, true, false).map_err(map_uapi_err)?;
                let cfg = self.dev.stream.lock_save_irq().format;
                let encoded = V4l2Format {
                    buf_type,
                    config: cfg,
                    field: V4L2_FIELD_NONE,
                }
                .encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_S_FMT => {
                validate_user_buf(dst, V4L2_FORMAT_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_FORMAT_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let fmt = V4l2Format::decode(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(fmt.buf_type, true, false).map_err(map_uapi_err)?;
                {
                    let mut stream = self.dev.stream.lock_save_irq();
                    if stream.streaming {
                        return Err(KernelError::InUse);
                    }
                    stream
                        .ring
                        .set_max_buffer_bytes(fmt.config.size_image)
                        .map_err(map_uapi_err)?;
                    stream.format = fmt.config;
                }
                let encoded = fmt.encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_REQBUFS => {
                validate_user_buf(dst, V4L2_REQUESTBUFFERS_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_REQUESTBUFFERS_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let mut req = V4l2RequestBuffers::decode(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(req.buf_type, true, false).map_err(map_uapi_err)?;
                {
                    let mut stream = self.dev.stream.lock_save_irq();
                    if stream.streaming {
                        return Err(KernelError::InUse);
                    }
                    req.count = stream
                        .ring
                        .reqbufs(req.count, req.memory)
                        .map_err(map_uapi_err)?;
                }
                let encoded = req.encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_QBUF => {
                validate_user_buf(dst, V4L2_BUFFER_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_BUFFER_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let buf = V4l2Buffer::decode(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(buf.buf_type, true, false).map_err(map_uapi_err)?;
                let encoded = self
                    .dev
                    .stream
                    .lock_save_irq()
                    .ring
                    .qbuf(&buf)
                    .map_err(map_uapi_err)?
                    .encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_DQBUF => {
                validate_user_buf(dst, V4L2_BUFFER_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_BUFFER_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let buf = V4l2Buffer::decode(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(buf.buf_type, true, false).map_err(map_uapi_err)?;
                let dq = match self.dev.stream.lock_save_irq().ring.dqbuf(buf.buf_type) {
                    Ok(dq) => dq,
                    Err(MediaUapiError::Busy) => return Err(KernelError::TryAgain),
                    Err(err) => return Err(map_uapi_err(err)),
                };
                let encoded = dq.encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_STREAMON => {
                let buf_type = read_u32_user(dst).await?;
                validate_v4l2_stream_type(buf_type, true, false).map_err(map_uapi_err)?;
                self.dev.stream.lock_save_irq().streaming = true;
                Ok(0)
            }
            VIDIOC_STREAMOFF => {
                let buf_type = read_u32_user(dst).await?;
                validate_v4l2_stream_type(buf_type, true, false).map_err(map_uapi_err)?;
                {
                    let mut stream = self.dev.stream.lock_save_irq();
                    stream.streaming = false;
                    let _ = stream.ring.stream_off();
                }
                self.dev.assembler.lock_save_irq().reset();
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
    }
}

struct LoopbackFileOps {
    dev: Arc<LoopbackDevice>,
}

#[async_trait]
impl FileOps for LoopbackFileOps {
    async fn readat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        let info = render_loopback_info(&self.dev);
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

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        let cmd = u32::try_from(request).map_err(|_| KernelError::NotATty)?;
        let dst = UA::from_value(argp);
        match cmd {
            VIDIOC_QUERYCAP => {
                let bus = format!("platform:v4l2loopback-{}", self.dev.summary.index);
                let cap = V4l2Capability::new(
                    b"v4l2loopback",
                    self.dev.summary.name.as_bytes(),
                    bus.as_bytes(),
                    MOSS_V4L2_VERSION,
                    V4L2_CAP_VIDEO_CAPTURE
                        | V4L2_CAP_VIDEO_OUTPUT
                        | V4L2_CAP_STREAMING
                        | V4L2_CAP_READWRITE,
                )
                .encode();
                validate_user_buf(dst, cap.len()).map_err(|_| KernelError::Fault)?;
                copy_to_user_slice(&cap, dst).await?;
                Ok(0)
            }
            VIDIOC_ENUM_FMT => {
                const LOOPBACK_FMTS: [V4l2PixelFormat; 5] = [
                    V4l2PixelFormat::Yuyv,
                    V4l2PixelFormat::Nv12,
                    V4l2PixelFormat::Mjpeg,
                    V4l2PixelFormat::Rgb24,
                    V4l2PixelFormat::Rgba32,
                ];
                validate_user_buf(dst, V4L2_FMTDESC_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_FMTDESC_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let req = V4l2FmtDesc::decode(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(req.buf_type, true, true).map_err(map_uapi_err)?;
                let fmt = LOOPBACK_FMTS
                    .get(req.index as usize)
                    .copied()
                    .ok_or(KernelError::InvalidValue)?;
                let encoded = V4l2FmtDesc::for_pixel_format(req.index, req.buf_type, fmt).encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_TRY_FMT => {
                validate_user_buf(dst, V4L2_FORMAT_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_FORMAT_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let fmt = V4l2Format::decode(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(fmt.buf_type, true, true).map_err(map_uapi_err)?;
                let encoded = fmt.encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_G_FMT => {
                validate_user_buf(dst, V4L2_FORMAT_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_FORMAT_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let buf_type = V4l2Format::decode_buf_type(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(buf_type, true, true).map_err(map_uapi_err)?;
                let cfg = self.dev.state.lock_save_irq().queue.format();
                let encoded = V4l2Format {
                    buf_type,
                    config: cfg,
                    field: V4L2_FIELD_NONE,
                }
                .encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_S_FMT => {
                validate_user_buf(dst, V4L2_FORMAT_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_FORMAT_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let fmt = V4l2Format::decode(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(fmt.buf_type, true, true).map_err(map_uapi_err)?;
                {
                    let mut st = self.dev.state.lock_save_irq();
                    if st.streaming {
                        return Err(KernelError::InUse);
                    }
                    st.ring
                        .set_max_buffer_bytes(fmt.config.size_image)
                        .map_err(map_uapi_err)?;
                    let policy = st.policy;
                    st.queue = V4l2LoopbackQueue::new(fmt.config, policy);
                }
                let encoded = fmt.encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_REQBUFS => {
                validate_user_buf(dst, V4L2_REQUESTBUFFERS_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_REQUESTBUFFERS_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let mut req = V4l2RequestBuffers::decode(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(req.buf_type, true, true).map_err(map_uapi_err)?;
                {
                    let mut st = self.dev.state.lock_save_irq();
                    if st.streaming {
                        return Err(KernelError::InUse);
                    }
                    req.count = st
                        .ring
                        .reqbufs(req.count, req.memory)
                        .map_err(map_uapi_err)?;
                }
                let encoded = req.encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_QBUF => {
                validate_user_buf(dst, V4L2_BUFFER_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_BUFFER_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let buf = V4l2Buffer::decode(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(buf.buf_type, true, true).map_err(map_uapi_err)?;
                let encoded = self
                    .dev
                    .state
                    .lock_save_irq()
                    .ring
                    .qbuf(&buf)
                    .map_err(map_uapi_err)?
                    .encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_DQBUF => {
                validate_user_buf(dst, V4L2_BUFFER_SIZE).map_err(|_| KernelError::Fault)?;
                let mut raw = [0u8; V4L2_BUFFER_SIZE];
                copy_from_user_slice(dst, &mut raw).await?;
                let buf = V4l2Buffer::decode(&raw).map_err(map_uapi_err)?;
                validate_v4l2_stream_type(buf.buf_type, true, true).map_err(map_uapi_err)?;
                let dq = match self.dev.state.lock_save_irq().ring.dqbuf(buf.buf_type) {
                    Ok(dq) => dq,
                    Err(MediaUapiError::Busy) => return Err(KernelError::TryAgain),
                    Err(err) => return Err(map_uapi_err(err)),
                };
                let encoded = dq.encode();
                copy_to_user_slice(&encoded, dst).await?;
                Ok(0)
            }
            VIDIOC_STREAMON => {
                let buf_type = read_u32_user(dst).await?;
                validate_v4l2_stream_type(buf_type, true, true).map_err(map_uapi_err)?;
                self.dev.state.lock_save_irq().streaming = true;
                Ok(0)
            }
            VIDIOC_STREAMOFF => {
                let buf_type = read_u32_user(dst).await?;
                validate_v4l2_stream_type(buf_type, true, true).map_err(map_uapi_err)?;
                let mut st = self.dev.state.lock_save_irq();
                st.streaming = false;
                let _ = st.ring.stream_off();
                let _ = st.queue.stream_off();
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
    }

    async fn release(&mut self, _ctx: &FileCtx) -> Result<()> {
        // Reclaim in-flight slots only when the last open descriptor closes so
        // an auxiliary status fd cannot interrupt an active stream.
        if self.dev.open_count.fetch_sub(1, Ordering::AcqRel) == 1 {
            let mut st = self.dev.state.lock_save_irq();
            st.streaming = false;
            let _ = st.ring.stream_off();
            let _ = st.queue.stream_off();
        }
        Ok(())
    }
}

/// Allocates the `/dev/video*` major and registers [`VideoCharDriver`].
///
/// Creates zero device nodes until a UVC camera is attached or a loopback
/// queue is explicitly requested.
pub(super) fn init_video_chardev(dm: &mut DriverManager) -> Result<()> {
    let mut state = VIDEO_STATE.lock_save_irq();
    if state.major.is_some() {
        return Ok(());
    }
    let major = dm._allocate_major();
    dm.register_char_driver(major, Arc::new(VideoCharDriver))?;
    state.major = Some(major);
    Ok(())
}

fn ensure_video_major_and_reserve() -> Result<(u64, usize, u64)> {
    let mut state = VIDEO_STATE.lock_save_irq();
    let major = state.major.ok_or(KernelError::OpNotSupported)?;
    let (index, minor) = state.reserve_video_index()?;
    Ok((major, index, minor))
}

fn parse_vs_chain(vs_desc: &[u8]) -> (usize, bool, bool, u16, u16) {
    let mut off = 0usize;
    let mut count = 0usize;
    let mut has_mjpeg = false;
    let mut has_yuy2 = false;
    let mut max_w = 0u16;
    let mut max_h = 0u16;

    while off < vs_desc.len() {
        let Ok((desc, consumed)) = parse_vs_descriptor(&vs_desc[off..]) else {
            break;
        };
        if consumed == 0 {
            break;
        }
        count += 1;
        match desc {
            UvcVsDescriptor::FormatMjpeg { .. } => has_mjpeg = true,
            UvcVsDescriptor::FormatUncompressed { .. } => has_yuy2 = true,
            UvcVsDescriptor::Frame { width, height, .. } => {
                max_w = max_w.max(width);
                max_h = max_h.max(height);
            }
            _ => {}
        }
        off += consumed;
    }

    (count, has_mjpeg, has_yuy2, max_w, max_h)
}

fn default_uvc_format(supports_mjpeg: bool, width: u16, height: u16) -> V4l2FormatConfig {
    let pix = if supports_mjpeg {
        V4l2PixelFormat::Mjpeg
    } else {
        V4l2PixelFormat::Yuyv
    };
    let w = u32::from(width.max(640) & !1);
    let h = u32::from(height.max(480) & !1);
    V4l2FormatConfig::new(pix, w, h)
        .or_else(|| V4l2FormatConfig::new(V4l2PixelFormat::Mjpeg, 640, 480))
        .expect("640x480 MJPEG is always valid")
}

/// Attaches a UVC camera from its USB VID/PID and VideoStreaming descriptor
/// bytes. Returns `Ok(None)` when neither a known Cyrene profile nor a valid
/// VideoStreaming descriptor is present.
pub fn attach_uvc_camera(
    vendor_id: u16,
    product_id: u16,
    vs_desc: &[u8],
) -> Result<Option<UvcCameraAttachment>> {
    let profile: Option<&'static UvcCameraProfile> = lookup_cyrene_uvc(vendor_id, product_id);
    let (vs_descriptors_parsed, desc_mjpeg, desc_yuy2, desc_w, desc_h) = parse_vs_chain(vs_desc);

    if profile.is_none() && vs_descriptors_parsed == 0 {
        return Ok(None);
    }

    let (name, supports_mjpeg, supports_yuy2, max_width, max_height, max_fps, quirks) =
        if let Some(p) = profile {
            (
                String::from(p.name),
                p.supports_mjpeg,
                p.supports_yuy2,
                p.max_width,
                p.max_height,
                p.max_fps,
                p.quirks,
            )
        } else {
            (
                format!("Generic UVC Camera ({vendor_id:04x}:{product_id:04x})"),
                desc_mjpeg,
                desc_yuy2,
                desc_w,
                desc_h,
                30,
                UvcQuirks::NONE,
            )
        };

    // Atomically reserve `(index, minor)` under VIDEO_STATE before devfs mknod.
    let (major, index, minor) = ensure_video_major_and_reserve()?;
    let node = format!("video{index}");
    let perms = FilePermissions::from_bits_retain(0o660);

    devfs().mknod(node.clone(), CharDevDescriptor { major, minor }, perms)?;

    let summary = VideoDeviceSummary {
        index,
        node: node.clone(),
        name,
        kind: VideoDeviceKind::UvcCamera {
            id: UsbId {
                vendor_id,
                product_id,
            },
            supports_mjpeg,
            supports_yuy2,
            max_width,
            max_height,
            max_fps,
            vs_descriptors_parsed,
            quirks,
        },
    };

    let init_fmt = default_uvc_format(supports_mjpeg, max_width, max_height);
    let dev = Arc::new(UvcCameraDevice {
        summary: summary.clone(),
        assembler: SpinLock::new(UvcFrameAssembler::new(DEFAULT_MAX_UVC_FRAME_BYTES)),
        stream: SpinLock::new(UvcStreamState {
            format: init_fmt,
            ring: V4l2BufferRing::new(init_fmt.size_image),
            streaming: false,
        }),
        _probe: None,
    });

    let mut state = VIDEO_STATE.lock_save_irq();
    state
        .entries
        .insert(index, VideoEntry::Uvc(Arc::clone(&dev)));
    state.devices.insert(minor, Arc::new(UvcOpenable(dev)));
    state.node_names.push(node);

    info!(
        "media/uvc: registered /dev/{} ({})",
        summary.node, summary.name
    );

    Ok(Some(UvcCameraAttachment {
        summary,
        cyrene_profile: profile.map(|p| p.name),
    }))
}

/// Feeds a single raw UVC payload packet into the camera's
/// [`UvcFrameAssembler`].
pub fn ingest_uvc_packet(video_index: usize, packet: &[u8]) -> Result<AssemblyEvent> {
    let dev = {
        let state = VIDEO_STATE.lock_save_irq();
        match state.entries.get(&video_index) {
            Some(VideoEntry::Uvc(dev)) => Arc::clone(dev),
            _ => return Err(KernelError::InvalidValue),
        }
    };
    let (header, payload) = parse_payload_header(packet).map_err(|_| KernelError::InvalidValue)?;
    Ok(dev
        .assembler
        .lock_save_irq()
        .ingest_header(&header, payload.len()))
}

fn map_loopback_err(err: LoopbackError) -> KernelError {
    match err {
        LoopbackError::InvalidFormat | LoopbackError::InvalidSlotState => KernelError::InvalidValue,
        LoopbackError::FrameTooLarge => KernelError::InvalidValue,
        LoopbackError::QueueFull | LoopbackError::QueueEmpty => KernelError::TryAgain,
    }
}

/// Creates a virtual `v4l2loopback` device node under `/dev/video{n}`.
///
/// Pre-validates `format` against canonical pixel layout rules before
/// reserving an index or creating any `/dev/video*` node.
pub fn create_loopback_device(
    format: V4l2FormatConfig,
    policy: OverflowPolicy,
) -> Result<LoopbackAttachment> {
    if !validate_v4l2_format_config(format) {
        return Err(KernelError::InvalidValue);
    }

    // Atomically reserve `(index, minor)` under VIDEO_STATE before devfs mknod.
    let (major, index, minor) = ensure_video_major_and_reserve()?;
    let node = format!("video{index}");
    let perms = FilePermissions::from_bits_retain(0o660);

    devfs().mknod(node.clone(), CharDevDescriptor { major, minor }, perms)?;

    let summary = VideoDeviceSummary {
        index,
        node: node.clone(),
        name: format!("v4l2loopback-{index}"),
        kind: VideoDeviceKind::Loopback {
            format,
            policy,
            slots: LOOPBACK_SLOTS,
        },
    };

    let dev = Arc::new(LoopbackDevice {
        summary: summary.clone(),
        state: SpinLock::new(LoopbackStreamState {
            queue: V4l2LoopbackQueue::new(format, policy),
            ring: V4l2BufferRing::new(format.size_image),
            policy,
            streaming: false,
        }),
        open_count: AtomicUsize::new(0),
    });

    let mut state = VIDEO_STATE.lock_save_irq();
    state
        .entries
        .insert(index, VideoEntry::Loopback(Arc::clone(&dev)));
    state.devices.insert(minor, Arc::new(LoopbackOpenable(dev)));
    state.node_names.push(node);

    info!(
        "media/loopback: registered /dev/{} ({}x{}, slots={LOOPBACK_SLOTS})",
        summary.node, format.width, format.height
    );

    Ok(LoopbackAttachment { summary })
}

fn get_loopback(video_index: usize) -> Result<Arc<LoopbackDevice>> {
    let state = VIDEO_STATE.lock_save_irq();
    match state.entries.get(&video_index) {
        Some(VideoEntry::Loopback(dev)) => Ok(Arc::clone(dev)),
        _ => Err(KernelError::InvalidValue),
    }
}

/// Acquires a producer slot on a `v4l2loopback` device.
pub fn loopback_acquire_producer(video_index: usize) -> Result<usize> {
    get_loopback(video_index)?
        .state
        .lock_save_irq()
        .queue
        .acquire_producer_slot()
        .map_err(map_loopback_err)
}

/// Commits a producer slot on a `v4l2loopback` device into the ready FIFO.
pub fn loopback_commit_producer(
    video_index: usize,
    slot: usize,
    bytes_used: u32,
    timestamp_ns: u64,
    keyframe: bool,
) -> Result<u64> {
    get_loopback(video_index)?
        .state
        .lock_save_irq()
        .queue
        .commit_producer_slot(slot, bytes_used, timestamp_ns, keyframe)
        .map_err(map_loopback_err)
}

/// Dequeues the oldest ready frame slot for a `v4l2loopback` consumer.
pub fn loopback_dequeue_consumer(video_index: usize) -> Result<(usize, V4l2FrameMeta)> {
    get_loopback(video_index)?
        .state
        .lock_save_irq()
        .queue
        .dequeue_consumer_slot()
        .map_err(map_loopback_err)
}

/// Releases a consumer-owned slot back to `Free`.
pub fn loopback_release_consumer(video_index: usize, slot: usize) -> Result<()> {
    get_loopback(video_index)?
        .state
        .lock_save_irq()
        .queue
        .release_consumer_slot(slot)
        .map_err(map_loopback_err)
}

/// Reclaims all in-flight slots on a `v4l2loopback` device (`VIDIOC_STREAMOFF`).
pub fn loopback_stream_off(video_index: usize) -> Result<usize> {
    let dev = get_loopback(video_index)?;
    let mut st = dev.state.lock_save_irq();
    st.streaming = false;
    Ok(st.queue.stream_off())
}

/// Returns current queue statistics for a `v4l2loopback` device.
pub fn loopback_stats(video_index: usize) -> Result<LoopbackStats> {
    Ok(get_loopback(video_index)?
        .state
        .lock_save_irq()
        .queue
        .stats())
}

/// Returns snapshots of all registered `/dev/video*` devices.
pub fn attached_video_devices() -> Vec<VideoDeviceSummary> {
    VIDEO_STATE
        .lock_save_irq()
        .entries
        .values()
        .map(VideoEntry::summary)
        .collect()
}

/// Returns the number of registered UVC camera devices.
pub fn uvc_camera_count() -> usize {
    VIDEO_STATE
        .lock_save_irq()
        .entries
        .values()
        .filter(|e| matches!(e, VideoEntry::Uvc(_)))
        .count()
}

/// Returns the number of registered virtual `v4l2loopback` devices.
pub fn loopback_device_count() -> usize {
    VIDEO_STATE
        .lock_save_irq()
        .entries
        .values()
        .filter(|e| matches!(e, VideoEntry::Loopback(_)))
        .count()
}

/// Returns the registered node names under `/dev`.
pub fn video_node_names() -> Vec<String> {
    VIDEO_STATE.lock_save_irq().node_names.clone()
}
