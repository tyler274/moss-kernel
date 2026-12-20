//! Video driver wiring for UVC 1.0/1.1/1.5 cameras and virtual `v4l2loopback`
//! queues.
//!
//! Built entirely without `unsafe` on top of [`libkernel_media::uvc`] and
//! [`libkernel_media::loopback`]. Exposes `/dev/video*` character devices on
//! demand and stays dormant when no camera or loopback queue is attached.

use alloc::{boxed::Box, format, string::String, sync::Arc, vec, vec::Vec};
use async_trait::async_trait;

use libkernel::{
    driver::CharDevDescriptor,
    error::{KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
};
use libkernel_media::{
    AssemblyEvent, LoopbackError, LoopbackStats, OverflowPolicy, UsbId, UvcCameraProfile,
    UvcFrameAssembler, UvcProbeCommit, UvcQuirks, UvcVsDescriptor, V4l2FormatConfig, V4l2FrameMeta,
    V4l2LoopbackQueue, lookup_cyrene_uvc, parse_payload_header, parse_vs_descriptor,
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

struct UvcCameraDevice {
    summary: VideoDeviceSummary,
    assembler: SpinLock<UvcFrameAssembler>,
    _probe: Option<UvcProbeCommit>,
}

struct LoopbackDevice {
    summary: VideoDeviceSummary,
    queue: SpinLock<V4l2LoopbackQueue<LOOPBACK_SLOTS>>,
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
    entries: Vec<VideoEntry>,
    devices: Vec<(u64, Arc<dyn OpenableDevice>)>,
    node_names: Vec<String>,
}

impl VideoState {
    const fn new() -> Self {
        Self {
            major: None,
            entries: Vec::new(),
            devices: Vec::new(),
            node_names: Vec::new(),
        }
    }

    fn find_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        self.devices
            .iter()
            .find_map(|(m, dev)| (*m == minor).then(|| dev.clone()))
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
        Ok(Arc::new(OpenFile::new(
            Box::new(LoopbackFileOps {
                dev: Arc::clone(&self.0),
            }),
            flags,
        )))
    }
}

fn render_uvc_info(dev: &UvcCameraDevice) -> String {
    let asm = dev.assembler.lock_save_irq();
    let mut out = format!(
        "video={} node={} name=\"{}\" kind=uvc completed_frames={} dropped_frames={}\n",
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
    let st = dev.queue.lock_save_irq().stats();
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

    async fn release(&mut self, _ctx: &FileCtx) -> Result<()> {
        let _ = self.dev.queue.lock_save_irq().stream_off();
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

fn ensure_video_major() -> Result<u64> {
    VIDEO_STATE
        .lock_save_irq()
        .major
        .ok_or(KernelError::OpNotSupported)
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

/// Attaches a UVC camera from its USB VID/PID and VideoStreaming descriptor
/// bytes. Returns `Ok(None)` when neither a known Cyrene profile nor a valid
/// VideoStreaming descriptor is present.
pub fn attach_uvc_camera(
    vendor_id: u16,
    product_id: u16,
    vs_desc: &[u8],
) -> Result<Option<UvcCameraAttachment>> {
    let major = ensure_video_major()?;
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

    let index = VIDEO_STATE.lock_save_irq().entries.len();
    let node = format!("video{index}");
    let minor = index as u64;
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

    let dev = Arc::new(UvcCameraDevice {
        summary: summary.clone(),
        assembler: SpinLock::new(UvcFrameAssembler::new(DEFAULT_MAX_UVC_FRAME_BYTES)),
        _probe: None,
    });

    let mut state = VIDEO_STATE.lock_save_irq();
    state.entries.push(VideoEntry::Uvc(Arc::clone(&dev)));
    state.devices.push((minor, Arc::new(UvcOpenable(dev))));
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
        match state.entries.get(video_index) {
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
pub fn create_loopback_device(
    format: V4l2FormatConfig,
    policy: OverflowPolicy,
) -> Result<LoopbackAttachment> {
    let major = ensure_video_major()?;
    let index = VIDEO_STATE.lock_save_irq().entries.len();
    let node = format!("video{index}");
    let minor = index as u64;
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
        queue: SpinLock::new(V4l2LoopbackQueue::new(format, policy)),
    });

    let mut state = VIDEO_STATE.lock_save_irq();
    state.entries.push(VideoEntry::Loopback(Arc::clone(&dev)));
    state.devices.push((minor, Arc::new(LoopbackOpenable(dev))));
    state.node_names.push(node);

    info!(
        "media/loopback: registered /dev/{} ({}x{}, slots={LOOPBACK_SLOTS})",
        summary.node, format.width, format.height
    );

    Ok(LoopbackAttachment { summary })
}

fn get_loopback(video_index: usize) -> Result<Arc<LoopbackDevice>> {
    let state = VIDEO_STATE.lock_save_irq();
    match state.entries.get(video_index) {
        Some(VideoEntry::Loopback(dev)) => Ok(Arc::clone(dev)),
        _ => Err(KernelError::InvalidValue),
    }
}

/// Acquires a producer slot on a `v4l2loopback` device.
pub fn loopback_acquire_producer(video_index: usize) -> Result<usize> {
    get_loopback(video_index)?
        .queue
        .lock_save_irq()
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
        .queue
        .lock_save_irq()
        .commit_producer_slot(slot, bytes_used, timestamp_ns, keyframe)
        .map_err(map_loopback_err)
}

/// Dequeues the oldest ready frame slot for a `v4l2loopback` consumer.
pub fn loopback_dequeue_consumer(video_index: usize) -> Result<(usize, V4l2FrameMeta)> {
    get_loopback(video_index)?
        .queue
        .lock_save_irq()
        .dequeue_consumer_slot()
        .map_err(map_loopback_err)
}

/// Releases a consumer-owned slot back to `Free`.
pub fn loopback_release_consumer(video_index: usize, slot: usize) -> Result<()> {
    get_loopback(video_index)?
        .queue
        .lock_save_irq()
        .release_consumer_slot(slot)
        .map_err(map_loopback_err)
}

/// Reclaims all in-flight slots on a `v4l2loopback` device (`VIDIOC_STREAMOFF`).
pub fn loopback_stream_off(video_index: usize) -> Result<usize> {
    Ok(get_loopback(video_index)?
        .queue
        .lock_save_irq()
        .stream_off())
}

/// Returns current queue statistics for a `v4l2loopback` device.
pub fn loopback_stats(video_index: usize) -> Result<LoopbackStats> {
    Ok(get_loopback(video_index)?.queue.lock_save_irq().stats())
}

/// Returns snapshots of all registered `/dev/video*` devices.
pub fn attached_video_devices() -> Vec<VideoDeviceSummary> {
    VIDEO_STATE
        .lock_save_irq()
        .entries
        .iter()
        .map(VideoEntry::summary)
        .collect()
}

/// Returns the number of registered UVC camera devices.
pub fn uvc_camera_count() -> usize {
    VIDEO_STATE
        .lock_save_irq()
        .entries
        .iter()
        .filter(|e| matches!(e, VideoEntry::Uvc(_)))
        .count()
}

/// Returns the number of registered virtual `v4l2loopback` devices.
pub fn loopback_device_count() -> usize {
    VIDEO_STATE
        .lock_save_irq()
        .entries
        .iter()
        .filter(|e| matches!(e, VideoEntry::Loopback(_)))
        .count()
}

/// Returns the registered node names under `/dev`.
pub fn video_node_names() -> Vec<String> {
    VIDEO_STATE.lock_save_irq().node_names.clone()
}
