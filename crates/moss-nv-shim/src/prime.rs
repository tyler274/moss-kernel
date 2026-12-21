//! Pure-safe `nvidia-drm` PRIME `dma-buf` import/export contracts and lifecycle.
//!
//! Constants mirror Linux `include/uapi/linux/dma-buf.h` and `include/uapi/drm/drm.h`.

/// Maximum length of a `dma-buf` debug name (`DMA_BUF_NAME_LEN`).
pub const DMA_BUF_NAME_LEN: usize = 32;
/// `DMA_BUF_SYNC_READ`.
pub const DMA_BUF_SYNC_READ: u64 = 1 << 0;
/// `DMA_BUF_SYNC_WRITE`.
pub const DMA_BUF_SYNC_WRITE: u64 = 1 << 1;
/// `DMA_BUF_SYNC_RW`.
pub const DMA_BUF_SYNC_RW: u64 = DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE;
/// `DMA_BUF_SYNC_END`.
pub const DMA_BUF_SYNC_END: u64 = 1 << 2;
/// Valid bitmask for `dma_buf_sync::flags`.
pub const DMA_BUF_SYNC_VALID_FLAGS_MASK: u64 = DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END;

/// `DMA_BUF_IOCTL_SYNC`: `_IOW('b', 0, struct dma_buf_sync)`.
pub const DMA_BUF_IOCTL_SYNC: u32 = 0x4008_6200;
/// `DMA_BUF_SET_NAME_A`: `_IOW('b', 1, __u32)`.
pub const DMA_BUF_SET_NAME_A: u32 = 0x4004_6201;
/// `DMA_BUF_SET_NAME_B`: `_IOW('b', 1, __u64)`.
pub const DMA_BUF_SET_NAME_B: u32 = 0x4008_6201;

/// `DRM_PRIME_CAP_IMPORT`.
pub const DRM_PRIME_CAP_IMPORT: u64 = 1;
/// `DRM_PRIME_CAP_EXPORT`.
pub const DRM_PRIME_CAP_EXPORT: u64 = 2;

/// Page size required for PRIME `dma-buf` backing objects.
pub const PRIME_PAGE_SIZE: u64 = 4096;
/// Maximum supported framebuffer dimension for `nvidia-drm` scanout metadata.
pub const PRIME_MAX_DIM: u32 = 16_384;

/// Validation errors for PRIME `dma-buf` export, import, sync, and naming.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimeError {
    /// No GPU attached at the requested index.
    NoDevice,
    /// Size is zero.
    ZeroSize,
    /// Size is not a multiple of [`PRIME_PAGE_SIZE`].
    UnalignedSize,
    /// Size exceeds driver/subsystem ceiling.
    SizeTooLarge,
    /// Only one of `width` or `height` is zero, or dimension exceeds [`PRIME_MAX_DIM`].
    InvalidGeometry,
    /// `pitch` is zero or smaller than `width` when geometry is present.
    PitchTooSmall,
    /// `pitch * height` overflowed `u64` or exceeded backing `size`.
    PitchOverflow,
    /// Non-zero `fourcc` contains invalid control/non-ASCII bytes.
    InvalidFourcc,
    /// Unknown flag bits were set.
    InvalidFlags,
    /// `dma-buf` name exceeds [`DMA_BUF_NAME_LEN`] or contains invalid bytes.
    InvalidName,
}

/// Geometry and GPU ownership metadata for an `nvidia-drm` PRIME buffer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NvidiaPrimeMeta {
    /// Index into attached NVIDIA GPUs (`0` for `/dev/nvidia0`).
    pub gpu_index: u32,
    /// Framebuffer width in pixels (`0` for untyped raw buffer).
    pub width: u32,
    /// Framebuffer height in pixels (`0` for untyped raw buffer).
    pub height: u32,
    /// Row stride in bytes.
    pub pitch: u32,
    /// DRM fourcc code (`0` allowed for untyped raw dumb buffers).
    pub fourcc: u32,
}

/// Returns `true` when `fourcc` consists of four printable ASCII bytes (`0x20..=0x7E`).
#[must_use]
pub const fn is_valid_fourcc(fourcc: u32) -> bool {
    let bytes = fourcc.to_le_bytes();
    let mut i = 0;
    while i < 4 {
        if bytes[i] < 0x20 || bytes[i] > 0x7E {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates backing size and geometry metadata common to import and export.
pub const fn validate_meta_and_size(
    size: u64,
    max_bytes: u64,
    meta: NvidiaPrimeMeta,
) -> Result<(), PrimeError> {
    if size == 0 {
        return Err(PrimeError::ZeroSize);
    }
    if (size & (PRIME_PAGE_SIZE - 1)) != 0 {
        return Err(PrimeError::UnalignedSize);
    }
    if size > max_bytes {
        return Err(PrimeError::SizeTooLarge);
    }
    if (meta.width == 0) != (meta.height == 0) {
        return Err(PrimeError::InvalidGeometry);
    }
    if meta.width > PRIME_MAX_DIM || meta.height > PRIME_MAX_DIM {
        return Err(PrimeError::InvalidGeometry);
    }
    if meta.fourcc != 0 && !is_valid_fourcc(meta.fourcc) {
        return Err(PrimeError::InvalidFourcc);
    }
    if meta.width != 0 {
        if meta.pitch == 0 || meta.pitch < meta.width {
            return Err(PrimeError::PitchTooSmall);
        }
        match (meta.pitch as u64).checked_mul(meta.height as u64) {
            Some(total) if total <= size => {}
            _ => return Err(PrimeError::PitchOverflow),
        }
    }
    Ok(())
}

/// Validates an `nvidia-drm` PRIME export request against `attached_gpu_count`.
pub const fn validate_export(
    attached_gpu_count: usize,
    size: u64,
    max_bytes: u64,
    meta: NvidiaPrimeMeta,
) -> Result<(), PrimeError> {
    if (meta.gpu_index as usize) >= attached_gpu_count {
        return Err(PrimeError::NoDevice);
    }
    validate_meta_and_size(size, max_bytes, meta)
}

/// Validates a PRIME `dma-buf` import request before inserting a GEM handle.
pub const fn validate_import(
    size: u64,
    max_bytes: u64,
    meta: Option<NvidiaPrimeMeta>,
) -> Result<(), PrimeError> {
    match meta {
        Some(m) => validate_meta_and_size(size, max_bytes, m),
        None => {
            if size == 0 {
                return Err(PrimeError::ZeroSize);
            }
            if (size & (PRIME_PAGE_SIZE - 1)) != 0 {
                return Err(PrimeError::UnalignedSize);
            }
            if size > max_bytes {
                return Err(PrimeError::SizeTooLarge);
            }
            Ok(())
        }
    }
}

/// Validates `DMA_BUF_IOCTL_SYNC` flags.
pub const fn validate_sync_flags(flags: u64) -> Result<(), PrimeError> {
    if (flags & !DMA_BUF_SYNC_VALID_FLAGS_MASK) != 0 {
        Err(PrimeError::InvalidFlags)
    } else {
        Ok(())
    }
}

/// Sanitizes a user-supplied `dma-buf` name slice (truncated at first NUL) into
/// a fixed [`DMA_BUF_NAME_LEN`] buffer. Rejects non-printable bytes before NUL.
pub fn sanitize_dmabuf_name(raw: &[u8]) -> Result<([u8; DMA_BUF_NAME_LEN], usize), PrimeError> {
    let mut out = [0u8; DMA_BUF_NAME_LEN];
    let limit = raw.len().min(DMA_BUF_NAME_LEN);
    let mut len = 0;
    while len < limit {
        let b = raw[len];
        if b == 0 {
            return Ok((out, len));
        }
        if !(0x20..=0x7E).contains(&b) {
            return Err(PrimeError::InvalidName);
        }
        out[len] = b;
        len += 1;
    }
    Ok((out, len))
}

/// Refcount ownership model proving PRIME backing pages outlive both GEM
/// handles and exported `dma-buf` fds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrimeLifecycle {
    gem_refs: u32,
    fd_refs: u32,
}

impl Default for PrimeLifecycle {
    fn default() -> Self {
        Self::new_gem()
    }
}

impl PrimeLifecycle {
    /// Creates a newly allocated GEM object with one handle reference.
    #[must_use]
    pub const fn new_gem() -> Self {
        Self {
            gem_refs: 1,
            fd_refs: 0,
        }
    }

    /// Returns `true` while backing pages must remain alive.
    #[must_use]
    pub const fn pages_alive(self) -> bool {
        self.gem_refs > 0 || self.fd_refs > 0
    }

    /// Active GEM handle reference count.
    #[must_use]
    pub const fn gem_refs(self) -> u32 {
        self.gem_refs
    }

    /// Active `dma-buf` fd reference count.
    #[must_use]
    pub const fn fd_refs(self) -> u32 {
        self.fd_refs
    }

    /// Exports a `dma-buf` fd while pages are alive.
    pub fn export_fd(&mut self) -> bool {
        if !self.pages_alive() {
            return false;
        }
        let Some(next) = self.fd_refs.checked_add(1) else {
            return false;
        };
        self.fd_refs = next;
        true
    }

    /// Imports an existing `dma-buf` fd into a new GEM handle.
    pub fn import_gem(&mut self) -> bool {
        if self.fd_refs == 0 {
            return false;
        }
        let Some(next) = self.gem_refs.checked_add(1) else {
            return false;
        };
        self.gem_refs = next;
        true
    }

    /// Closes one GEM handle reference.
    pub fn close_gem(&mut self) -> bool {
        if self.gem_refs == 0 {
            return false;
        }
        self.gem_refs -= 1;
        true
    }

    /// Closes one `dma-buf` fd reference.
    pub fn close_fd(&mut self) -> bool {
        if self.fd_refs == 0 {
            return false;
        }
        self.fd_refs -= 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XR24: u32 = u32::from_le_bytes(*b"XR24");
    const MAX_BYTES: u64 = 64 * 1024 * 1024;

    #[test]
    fn prime_export_import_validation() {
        let meta = NvidiaPrimeMeta {
            gpu_index: 0,
            width: 64,
            height: 64,
            pitch: 256,
            fourcc: XR24,
        };
        assert_eq!(
            validate_export(0, 16384, MAX_BYTES, meta),
            Err(PrimeError::NoDevice)
        );
        assert_eq!(
            validate_export(1, 0, MAX_BYTES, meta),
            Err(PrimeError::ZeroSize)
        );
        assert_eq!(
            validate_export(1, 5000, MAX_BYTES, meta),
            Err(PrimeError::UnalignedSize)
        );
        assert_eq!(validate_export(1, 16384, MAX_BYTES, meta), Ok(()));
        assert_eq!(validate_import(16384, MAX_BYTES, Some(meta)), Ok(()));

        let bad_fourcc = NvidiaPrimeMeta { fourcc: 1, ..meta };
        assert_eq!(
            validate_export(1, 16384, MAX_BYTES, bad_fourcc),
            Err(PrimeError::InvalidFourcc)
        );
        let bad_pitch = NvidiaPrimeMeta { pitch: 32, ..meta };
        assert_eq!(
            validate_export(1, 16384, MAX_BYTES, bad_pitch),
            Err(PrimeError::PitchTooSmall)
        );
        let small_buf = NvidiaPrimeMeta {
            height: 128,
            ..meta
        };
        assert_eq!(
            validate_export(1, 16384, MAX_BYTES, small_buf),
            Err(PrimeError::PitchOverflow)
        );
        assert_eq!(
            validate_sync_flags(DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END),
            Ok(())
        );
        assert_eq!(validate_sync_flags(1 << 4), Err(PrimeError::InvalidFlags));
    }

    #[test]
    fn dmabuf_name_sanitization() {
        let (buf, len) = sanitize_dmabuf_name(b"ad102-scanout\0ignored").unwrap();
        assert_eq!(&buf[..len], b"ad102-scanout");
        assert_eq!(
            sanitize_dmabuf_name(b"bad\x07name"),
            Err(PrimeError::InvalidName)
        );
        let (empty, elen) = sanitize_dmabuf_name(b"\0rest").unwrap();
        assert_eq!(elen, 0);
        assert_eq!(empty[0], 0);
    }

    #[test]
    fn prime_refcount_lifecycle() {
        let mut lc = PrimeLifecycle::new_gem();
        assert!(lc.pages_alive());
        assert!(lc.export_fd());
        assert!(lc.close_gem());
        assert!(lc.pages_alive());
        assert!(lc.import_gem());
        assert!(lc.close_fd());
        assert!(lc.pages_alive());
        assert!(lc.close_gem());
        assert!(!lc.pages_alive());
        assert!(!lc.export_fd());
    }
}
