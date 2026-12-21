//! Pure-safe `#![no_std]` Cyrene audio and video stack primitives for Moss.
//!
//! Covers hardware-neutral, allocation-free protocol parsers, ring state
//! machines, and Cyrene device quirk profiles:
//! - [`uac`]: USB Audio Class 1.0/2.0 descriptor parser, clock/sample-rate and
//!   mixer control codecs, feedback fixed-point math, and Cyrene USB audio
//!   profiles (Focusrite Scarlett 4i4 Gen 4 `1235:821a`, ASRock/Realtek ALC408x
//!   `26ce:0a0b`, EMEET SmartCam C960 mic `328f:00e2`).
//! - [`iso_ring`]: Lock-free SPSC isochronous PCM ring buffer (`AtomicU32` /
//!   `Acquire`-`Release`) and matching pure index state machine.
//! - [`hda`]: Intel HDA (`snd_hda_intel`) register offsets, verb/RIRB codecs,
//!   CORB/RIRB rings, BDL descriptor validation, stream format encoding,
//!   bounded widget-graph parser, and Cyrene PCI HDA profiles (NVIDIA HDMI/DP
//!   `10de:22ba`, AMD Radeon 610M HDMI `1002:1640`, AMD FCH HD Audio
//!   `1022:15e3`).
//! - [`uvc`]: UVC 1.0/1.1/1.5 VideoStreaming descriptors, Probe/Commit control
//!   codec, payload header parser, frame assembler, and EMEET SmartCam C960
//!   camera profile (`328f:00e2`).
//! - [`loopback`]: Virtual `v4l2loopback` frame-queue ring model with explicit
//!   slot conservation and zero-leak `stream_off` reclamation.
//! - [`uapi`]: Pure-safe Linux ALSA PCM and V4L2 binary ioctl wire codecs and
//!   substream lifecycle state machine.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod hda;
pub mod iso_ring;
pub mod loopback;
pub mod uac;
pub mod uapi;
pub mod uvc;

#[cfg(kani)]
mod kani_proofs;

pub use hda::{
    AMD_FCH_HDA_ID, AMD_RADEON_610M_HDA_ID, BdlEntry, CYRENE_HDA_CONTROLLERS, CorbRing,
    DecodedVerb, HDA_BDL_ALIGN, HDA_BDL_ENTRY_BYTES, HDA_BDL_MAX_ENTRIES, HdaControllerProfile,
    HdaError, HdaPciId, HdaQuirks, HdaWidgetGraph, HdaWidgetNode, MAX_WIDGET_CONNS,
    NVIDIA_HDMI_HDA_ID, PinDefaultConfig, RingSizeCode, RirbResponse, RirbRing, StreamFormat,
    WidgetType, decode_verb, encode_verb_4, encode_verb_12, lookup_cyrene_hda,
    parse_conn_list_word, parse_subordinate_node_count, stream_reg_offset, validate_bdl,
};
pub use iso_ring::{IsoPcmRing, IsoRingError, IsoRingIndex, IsoRingStats, USB_SOF_MODULUS};
pub use loopback::{
    LoopbackError, LoopbackStats, OverflowPolicy, SlotState, V4l2FormatConfig, V4l2FrameMeta,
    V4l2LoopbackQueue, V4l2PixelFormat,
};
pub use uac::{
    ALC408X_USB_AUDIO_ID, CYRENE_USB_AUDIO_PROFILES, ClockSourceKind, EMEET_C960_MIC_ID,
    IsoSyncType, PcmSampleFormat, SCARLETT_4I4_GEN4_ID, SampleRateRange, Uac2IsoScheduler,
    UacControlRequest, UacDescriptor, UacDescriptorIter, UacError, UacParseContext, UacQuirks,
    UacVersion, UsbAudioProfile, UsbId, VolumeRange, decode_feedback_10_14, decode_feedback_16_16,
    decode_uac1_cur_rate, decode_uac2_cur_rate, decode_uac2_mute, decode_uac2_volume,
    encode_feedback_10_14, encode_feedback_16_16, encode_uac1_cur_rate, encode_uac2_cur_rate,
    encode_uac2_volume, lookup_cyrene_usb_audio, nominal_feedback_q16_16, parse_next_descriptor,
    parse_uac2_sample_rate_ranges, parse_uac2_volume_ranges, profile_supports_rate,
    step_feedback_frames, validate_sample_rate,
};
pub use uapi::{
    AlsaPcmCaps, AlsaPcmHwParams, AlsaPcmInfo, AlsaPcmState, AlsaPcmStateMachine, AlsaPcmStatus,
    AlsaPcmSwParams, MediaUapiError, SND_PCM_HW_PARAMS_SIZE, SND_PCM_INFO_SIZE,
    SND_PCM_STATUS_SIZE, SND_PCM_SW_PARAMS_SIZE, SNDRV_PCM_FORMAT_S16_LE, SNDRV_PCM_FORMAT_S24_LE,
    SNDRV_PCM_FORMAT_S32_LE, SNDRV_PCM_IOCTL_DELAY, SNDRV_PCM_IOCTL_DRAIN, SNDRV_PCM_IOCTL_DROP,
    SNDRV_PCM_IOCTL_HW_FREE, SNDRV_PCM_IOCTL_HW_PARAMS, SNDRV_PCM_IOCTL_HW_REFINE,
    SNDRV_PCM_IOCTL_HWSYNC, SNDRV_PCM_IOCTL_INFO, SNDRV_PCM_IOCTL_PAUSE, SNDRV_PCM_IOCTL_PREPARE,
    SNDRV_PCM_IOCTL_PVERSION, SNDRV_PCM_IOCTL_RESET, SNDRV_PCM_IOCTL_START, SNDRV_PCM_IOCTL_STATUS,
    SNDRV_PCM_IOCTL_SW_PARAMS, SNDRV_PCM_STREAM_CAPTURE, SNDRV_PCM_STREAM_PLAYBACK,
    SNDRV_PCM_VERSION, V4L2_BUF_FLAG_DONE, V4L2_BUF_FLAG_KEYFRAME, V4L2_BUF_FLAG_MAPPED,
    V4L2_BUF_FLAG_QUEUED, V4L2_BUF_TYPE_VIDEO_CAPTURE, V4L2_BUF_TYPE_VIDEO_OUTPUT,
    V4L2_BUFFER_SIZE, V4L2_CAP_DEVICE_CAPS, V4L2_CAP_READWRITE, V4L2_CAP_STREAMING,
    V4L2_CAP_VIDEO_CAPTURE, V4L2_CAP_VIDEO_OUTPUT, V4L2_CAPABILITY_SIZE, V4L2_FIELD_NONE,
    V4L2_FMT_FLAG_COMPRESSED, V4L2_FMTDESC_SIZE, V4L2_FORMAT_SIZE, V4L2_MEMORY_MMAP,
    V4L2_MEMORY_USERPTR, V4L2_REQUESTBUFFERS_SIZE, V4l2Buffer, V4l2BufferRing, V4l2Capability,
    V4l2FmtDesc, V4l2Format, V4l2RequestBuffers, VIDIOC_DQBUF, VIDIOC_ENUM_FMT, VIDIOC_G_FMT,
    VIDIOC_QBUF, VIDIOC_QUERYCAP, VIDIOC_REQBUFS, VIDIOC_S_FMT, VIDIOC_STREAMOFF, VIDIOC_STREAMON,
    VIDIOC_TRY_FMT, copy_cstr_padded, pixel_format_from_fourcc_le, pixel_format_to_fourcc_le,
    validate_v4l2_format_config, validate_v4l2_stream_type,
};
pub use uvc::{
    AssemblyEvent, CYRENE_UVC_CAMERAS, EMEET_C960_VIDEO_ID, UvcCameraProfile, UvcError,
    UvcFrameAssembler, UvcPayloadHeader, UvcProbeCommit, UvcQuirks, UvcVersion, UvcVsDescriptor,
    lookup_cyrene_uvc, parse_payload_header, parse_vs_descriptor,
};
