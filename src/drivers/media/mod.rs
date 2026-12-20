//! Cyrene audio and video subsystem wiring (`M6.8e` / `DAB-228`).
//!
//! Connects the pure-safe `#![forbid(unsafe_code)]` [`libkernel_media`] crate
//! to Moss's `devfs` and `DriverManager` character-device layer:
//! - [`audio`]: PCIe Intel HDA (`10de:22ba`, `1002:1640`, `1022:15e3`) and USB
//!   Audio Class 1.0/2.0 (Focusrite Scarlett 4i4 Gen 4 `1235:821a`, Realtek
//!   ALC408x `26ce:0a0b`, EMEET SmartCam C960 mic `328f:00e2`) exposing
//!   `/dev/snd/controlC*` and `/dev/snd/pcmC*D0{p,c}` backed by lock-free
//!   [`libkernel_media::IsoPcmRing`] buffers.
//! - [`video`]: UVC 1.0/1.1/1.5 cameras (EMEET SmartCam C960 `328f:00e2`) and
//!   on-demand virtual `v4l2loopback` queues exposing `/dev/video*`.
//!
//! Hardware discovery stays gracefully dormant when no matching PCIe or USB
//! media device is present: `media_chardev_init` allocates the sound and video
//! majors and registers their `CharDriver` dispatchers without publishing
//! synthetic device nodes.

#![cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]

use alloc::{string::String, vec::Vec};
use libkernel::error::Result;

use crate::{
    drivers::{DriverManager, init::PlatformBus},
    kernel_driver,
};

pub mod audio;
pub mod video;

/// Snapshot of active audio and video device nodes managed by this subsystem.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MediaSummary {
    /// Number of probed PCIe Intel HDA controllers.
    pub hda_controllers: usize,
    /// Number of attached USB Audio Class devices.
    pub usb_audio_devices: usize,
    /// Number of attached UVC webcam devices.
    pub uvc_cameras: usize,
    /// Number of active virtual `v4l2loopback` devices.
    pub loopback_devices: usize,
    /// Registered `/dev/snd/*` node names (relative to `/dev/snd`).
    pub snd_nodes: Vec<String>,
    /// Registered `/dev/video*` node names (relative to `/dev`).
    pub video_nodes: Vec<String>,
}

/// Returns a snapshot of currently registered audio and video devices.
pub fn media_summary() -> MediaSummary {
    MediaSummary {
        hda_controllers: audio::hda_controller_count(),
        usb_audio_devices: audio::usb_audio_count(),
        uvc_cameras: video::uvc_camera_count(),
        loopback_devices: video::loopback_device_count(),
        snd_nodes: audio::snd_node_names(),
        video_nodes: video::video_node_names(),
    }
}

/// Probes available PCIe media controllers (HDA) and returns the combined
/// subsystem summary. Returns cleanly with zero nodes when absent.
pub fn probe_all_media() -> MediaSummary {
    let _ = audio::probe_pci_hda();
    media_summary()
}

/// Registers the `/dev/snd` and `/dev/video` character driver dispatchers.
///
/// No device nodes are created until real hardware is probed or attached, or a
/// `v4l2loopback` queue is explicitly requested.
pub fn media_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    audio::init_snd_chardev(dm)?;
    video::init_video_chardev(dm)?;
    Ok(())
}

kernel_driver!(media_chardev_init);
