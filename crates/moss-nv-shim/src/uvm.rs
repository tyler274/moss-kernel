//! `/dev/nvidia-uvm` UAPI structs, ioctl constants, and VA range state machine.
//!
//! On Linux, `nvidia-uvm` allocates a dynamic character-device major via
//! `alloc_chrdev_region`. Moss exposes `/dev/nvidia-uvm` on static NVIDIA major
//! `195` minor [`UVM_DEV_MINOR_DEFAULT`] (`253`), alongside `nvidia-modeset`
//! (`254`) and `nvidiactl` (`255`).

use core::mem::{align_of, size_of};

/// NVIDIA `NV_OK` status code returned in UVM/RM param structs.
pub const NV_OK: u32 = 0;

/// Character-device minor number used by Moss for `/dev/nvidia-uvm`.
pub const UVM_DEV_MINOR_DEFAULT: u64 = 253;
/// Character-device minor number used by Moss for `/dev/nvidia-uvm-tools`.
pub const UVM_TOOLS_MINOR_DEFAULT: u64 = 252;

/// `UVM_INITIALIZE` ioctl request number (`open-gpu-kernel-modules` ABI).
pub const UVM_INITIALIZE: u32 = 0x3000_0001;
/// `UVM_DEINITIALIZE` ioctl request number (`open-gpu-kernel-modules` ABI).
pub const UVM_DEINITIALIZE: u32 = 0x3000_0002;
/// `UVM_REGISTER_GPU_VASPACE` ordinal.
pub const UVM_REGISTER_GPU_VASPACE: u32 = 25;
/// `UVM_UNREGISTER_GPU_VASPACE` ordinal.
pub const UVM_UNREGISTER_GPU_VASPACE: u32 = 26;
/// `UVM_REGISTER_GPU` ordinal.
pub const UVM_REGISTER_GPU: u32 = 37;
/// `UVM_UNREGISTER_GPU` ordinal.
pub const UVM_UNREGISTER_GPU: u32 = 38;
/// `UVM_VALIDATE_VA_RANGE` ordinal.
pub const UVM_VALIDATE_VA_RANGE: u32 = 40;
/// `UVM_MIGRATE` ordinal.
pub const UVM_MIGRATE: u32 = 51;

/// `UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE` (`1 << 0`).
pub const UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE: u64 = 1 << 0;
/// `UVM_INIT_FLAGS_MASK` covering recognized initialization flags.
pub const UVM_INIT_FLAGS_VALID_MASK: u64 = UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE;

/// Minimum alignment for UVM virtual address ranges (4 KiB).
pub const UVM_VA_ALIGNMENT: u64 = 4096;

/// `#[repr(C)]` parameter block for `UVM_INITIALIZE`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UvmInitializeParams {
    /// Initialization flags (`UVM_INIT_FLAGS_*`).
    pub flags: u64,
    /// Returned NVIDIA status code (`NV_OK` on success).
    pub rm_status: u32,
    /// Trailing alignment padding.
    pub _pad: u32,
}

/// `#[repr(C)]` parameter block for `UVM_REGISTER_GPU`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UvmRegisterGpuParams {
    /// 16-byte GPU UUID (`NV_PROC_UUID_LEN`).
    pub gpu_uuid: [u8; 16],
    /// Control file descriptor referencing `/dev/nvidiactl`.
    pub rm_ctrl_fd: i32,
    /// RM client handle.
    pub h_client: u32,
    /// SMC partition reference handle (`0` when MIG is disabled).
    pub h_smc_part_ref: u32,
    /// Returned NVIDIA status code.
    pub rm_status: u32,
}

/// Descriptor for one registered UVM virtual address range.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UvmVaRangeDesc {
    /// Page-aligned virtual base address.
    pub base: u64,
    /// Page-aligned non-zero length in bytes.
    pub length: u64,
    /// Registered GPU slot index owning backing preference.
    pub gpu_slot: u32,
    /// Reserved range flags (must be `0` in this model).
    pub flags: u32,
}

const _: () = {
    assert!(size_of::<UvmInitializeParams>() == 16);
    assert!(align_of::<UvmInitializeParams>() == 8);
    assert!(size_of::<UvmRegisterGpuParams>() == 32);
    assert!(align_of::<UvmRegisterGpuParams>() == 4);
    assert!(size_of::<UvmVaRangeDesc>() == 24);
    assert!(align_of::<UvmVaRangeDesc>() == 8);
};

/// Errors produced by [`UvmSession`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UvmError {
    /// Session has not been initialized yet.
    NotInitialized,
    /// Session is already initialized.
    AlreadyInitialized,
    /// Invalid flags, zero UUID, zero length, or misaligned address.
    InvalidArgument,
    /// Address addition overflowed `u64`.
    AddressOverflow,
    /// Requested GPU UUID is already registered.
    DuplicateGpu,
    /// Requested GPU UUID is not registered.
    GpuNotFound,
    /// GPU or VA range table is full.
    TableFull,
    /// New VA range overlaps an existing active VA range.
    Overlap,
    /// Exact VA range was not found.
    RangeNotFound,
    /// GPU still owns active VA ranges and cannot be unregistered.
    GpuBusy,
}

/// Bounded pure-safe state machine for a single `/dev/nvidia-uvm` file session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UvmSession<const GPUS: usize, const RANGES: usize> {
    initialized: bool,
    init_flags: u64,
    gpus: [[u8; 16]; GPUS],
    gpu_used: [bool; GPUS],
    ranges: [UvmVaRangeDesc; RANGES],
    range_used: [bool; RANGES],
}

impl<const GPUS: usize, const RANGES: usize> Default for UvmSession<GPUS, RANGES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const GPUS: usize, const RANGES: usize> UvmSession<GPUS, RANGES> {
    /// Creates an uninitialized UVM session.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            initialized: false,
            init_flags: 0,
            gpus: [[0; 16]; GPUS],
            gpu_used: [false; GPUS],
            ranges: [UvmVaRangeDesc {
                base: 0,
                length: 0,
                gpu_slot: 0,
                flags: 0,
            }; RANGES],
            range_used: [false; RANGES],
        }
    }

    /// Returns `true` when the session has completed `UVM_INITIALIZE`.
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Returns the initialization flags stored by [`UvmSession::initialize`].
    #[must_use]
    pub const fn init_flags(&self) -> u64 {
        self.init_flags
    }

    /// Number of currently registered GPU UUIDs.
    #[must_use]
    pub fn registered_gpu_count(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < GPUS {
            if self.gpu_used[i] {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Number of currently mapped VA ranges.
    #[must_use]
    pub fn va_range_count(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < RANGES {
            if self.range_used[i] {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Handles `UVM_INITIALIZE`.
    pub fn initialize(&mut self, flags: u64) -> Result<(), UvmError> {
        if self.initialized {
            return Err(UvmError::AlreadyInitialized);
        }
        if (flags & !UVM_INIT_FLAGS_VALID_MASK) != 0 {
            return Err(UvmError::InvalidArgument);
        }
        self.initialized = true;
        self.init_flags = flags;
        Ok(())
    }

    /// Handles `UVM_DEINITIALIZE`, dropping all GPU registrations and VA ranges.
    pub fn deinitialize(&mut self) {
        self.initialized = false;
        self.init_flags = 0;
        let mut i = 0;
        while i < GPUS {
            self.gpu_used[i] = false;
            self.gpus[i] = [0; 16];
            i += 1;
        }
        let mut j = 0;
        while j < RANGES {
            self.range_used[j] = false;
            self.ranges[j] = UvmVaRangeDesc {
                base: 0,
                length: 0,
                gpu_slot: 0,
                flags: 0,
            };
            j += 1;
        }
    }

    fn find_gpu(&self, uuid: &[u8; 16]) -> Option<usize> {
        let mut i = 0;
        while i < GPUS {
            if self.gpu_used[i] && self.gpus[i] == *uuid {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Registers a non-zero GPU UUID and returns its session slot index.
    pub fn register_gpu(&mut self, uuid: [u8; 16]) -> Result<usize, UvmError> {
        if !self.initialized {
            return Err(UvmError::NotInitialized);
        }
        if uuid_is_zero(&uuid) {
            return Err(UvmError::InvalidArgument);
        }
        if self.find_gpu(&uuid).is_some() {
            return Err(UvmError::DuplicateGpu);
        }
        let mut i = 0;
        while i < GPUS {
            if !self.gpu_used[i] {
                self.gpu_used[i] = true;
                self.gpus[i] = uuid;
                return Ok(i);
            }
            i += 1;
        }
        Err(UvmError::TableFull)
    }

    /// Unregisters a GPU UUID if no active VA ranges reference it.
    pub fn unregister_gpu(&mut self, uuid: &[u8; 16]) -> Result<(), UvmError> {
        if !self.initialized {
            return Err(UvmError::NotInitialized);
        }
        let slot = self.find_gpu(uuid).ok_or(UvmError::GpuNotFound)?;
        let mut j = 0;
        while j < RANGES {
            if self.range_used[j] && self.ranges[j].gpu_slot as usize == slot {
                return Err(UvmError::GpuBusy);
            }
            j += 1;
        }
        self.gpu_used[slot] = false;
        self.gpus[slot] = [0; 16];
        Ok(())
    }

    /// Maps a validated, non-overlapping, page-aligned VA range for a registered GPU.
    pub fn map_va_range(
        &mut self,
        base: u64,
        length: u64,
        gpu_uuid: &[u8; 16],
    ) -> Result<(), UvmError> {
        if !self.initialized {
            return Err(UvmError::NotInitialized);
        }
        let end = validate_va_bounds(base, length)?;
        let slot = self.find_gpu(gpu_uuid).ok_or(UvmError::GpuNotFound)?;

        let mut free_idx: Option<usize> = None;
        let mut i = 0;
        while i < RANGES {
            if self.range_used[i] {
                let r = self.ranges[i];
                let r_end = r
                    .base
                    .checked_add(r.length)
                    .ok_or(UvmError::AddressOverflow)?;
                if base < r_end && r.base < end {
                    return Err(UvmError::Overlap);
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }
        let idx = free_idx.ok_or(UvmError::TableFull)?;
        self.range_used[idx] = true;
        self.ranges[idx] = UvmVaRangeDesc {
            base,
            length,
            gpu_slot: slot as u32,
            flags: 0,
        };
        Ok(())
    }

    /// Removes an exact mapped VA range.
    pub fn unmap_va_range(&mut self, base: u64, length: u64) -> Result<(), UvmError> {
        if !self.initialized {
            return Err(UvmError::NotInitialized);
        }
        let _ = validate_va_bounds(base, length)?;
        let mut i = 0;
        while i < RANGES {
            if self.range_used[i] && self.ranges[i].base == base && self.ranges[i].length == length
            {
                self.range_used[i] = false;
                self.ranges[i] = UvmVaRangeDesc {
                    base: 0,
                    length: 0,
                    gpu_slot: 0,
                    flags: 0,
                };
                return Ok(());
            }
            i += 1;
        }
        Err(UvmError::RangeNotFound)
    }

    /// Checks whether `[base, base + length)` is fully covered by a single active VA range.
    #[must_use]
    pub fn validate_va_range(&self, base: u64, length: u64) -> bool {
        if !self.initialized {
            return false;
        }
        let Ok(end) = validate_va_bounds(base, length) else {
            return false;
        };
        let mut i = 0;
        while i < RANGES {
            if self.range_used[i] {
                let r = self.ranges[i];
                if let Some(r_end) = r.base.checked_add(r.length)
                    && base >= r.base
                    && end <= r_end
                {
                    return true;
                }
            }
            i += 1;
        }
        false
    }
}

fn uuid_is_zero(uuid: &[u8; 16]) -> bool {
    let mut i = 0;
    while i < 16 {
        if uuid[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

fn validate_va_bounds(base: u64, length: u64) -> Result<u64, UvmError> {
    if length == 0 || (base & (UVM_VA_ALIGNMENT - 1)) != 0 || (length & (UVM_VA_ALIGNMENT - 1)) != 0
    {
        return Err(UvmError::InvalidArgument);
    }
    base.checked_add(length).ok_or(UvmError::AddressOverflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uvm_session_full_lifecycle() {
        let uuid_a = [0xAA; 16];
        let mut sess: UvmSession<2, 4> = UvmSession::new();
        assert_eq!(sess.register_gpu(uuid_a), Err(UvmError::NotInitialized));
        assert_eq!(sess.initialize(1 << 4), Err(UvmError::InvalidArgument));
        assert_eq!(sess.initialize(0), Ok(()));
        assert_eq!(sess.initialize(0), Err(UvmError::AlreadyInitialized));
        assert_eq!(sess.register_gpu([0; 16]), Err(UvmError::InvalidArgument));
        assert_eq!(sess.register_gpu(uuid_a), Ok(0));
        assert_eq!(sess.register_gpu(uuid_a), Err(UvmError::DuplicateGpu));
        assert_eq!(sess.map_va_range(0x1000, 0x2000, &uuid_a), Ok(()));
        assert_eq!(
            sess.map_va_range(0x2000, 0x2000, &uuid_a),
            Err(UvmError::Overlap)
        );
        assert_eq!(
            sess.map_va_range(u64::MAX - 0xFFF, 0x2000, &uuid_a),
            Err(UvmError::AddressOverflow)
        );
        assert!(sess.validate_va_range(0x1000, 0x1000));
        assert!(sess.validate_va_range(0x2000, 0x1000));
        assert!(!sess.validate_va_range(0x1000, 0x3000));
        assert_eq!(sess.unregister_gpu(&uuid_a), Err(UvmError::GpuBusy));
        assert_eq!(sess.unmap_va_range(0x1000, 0x2000), Ok(()));
        assert_eq!(sess.unregister_gpu(&uuid_a), Ok(()));
        sess.deinitialize();
        assert!(!sess.is_initialized());
        assert_eq!(sess.registered_gpu_count(), 0);
        assert_eq!(sess.va_range_count(), 0);
    }
}
