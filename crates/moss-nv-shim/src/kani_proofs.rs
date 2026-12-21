//! Zero-`kani::assume` Kani verification harnesses for `moss-nv-shim`.

use crate::nv_state::{MIN_BAR0_BYTES, NVIDIA_PCI_VENDOR_ID, NvPciBdf, NvShimDeviceState};
use crate::prime::{
    DMA_BUF_SYNC_VALID_FLAGS_MASK, NvidiaPrimeMeta, PrimeLifecycle, validate_export,
    validate_import, validate_sync_flags,
};
use crate::uvm::{UVM_INIT_FLAGS_VALID_MASK, UVM_VA_ALIGNMENT, UvmSession};

#[kani::proof]
fn nv_uvm_init_deinit_lifecycle() {
    let flags: u64 = kani::any();
    let mut sess: UvmSession<1, 2> = UvmSession::new();
    let res = sess.initialize(flags);
    if (flags & !UVM_INIT_FLAGS_VALID_MASK) == 0 {
        assert!(res.is_ok());
        assert!(sess.is_initialized());
        assert!(sess.initialize(0).is_err());
        sess.deinitialize();
        assert!(!sess.is_initialized());
    } else {
        assert!(res.is_err());
        assert!(!sess.is_initialized());
    }
}

#[kani::proof]
fn nv_uvm_va_range_rejects_overlap_and_overflow() {
    let base: u64 = kani::any();
    let len: u64 = kani::any();
    let mut sess: UvmSession<1, 2> = UvmSession::new();
    let uuid = [1u8; 16];
    assert!(sess.initialize(0).is_ok());
    assert!(sess.register_gpu(uuid).is_ok());
    if sess.map_va_range(base, len, &uuid).is_ok() {
        assert!(len > 0);
        assert_eq!(base & (UVM_VA_ALIGNMENT - 1), 0);
        assert_eq!(len & (UVM_VA_ALIGNMENT - 1), 0);
        assert!(base.checked_add(len).is_some());
        assert!(sess.validate_va_range(base, len));
        // Remapping the exact same range must always be rejected as overlapping.
        assert!(sess.map_va_range(base, len, &uuid).is_err());
    }
}

#[kani::proof]
fn nv_uvm_gpu_register_unique_and_bounded() {
    let b0: u8 = kani::any();
    let mut sess: UvmSession<2, 1> = UvmSession::new();
    assert!(sess.initialize(0).is_ok());
    let mut uuid = [0u8; 16];
    uuid[0] = b0;
    if b0 == 0 {
        assert!(sess.register_gpu(uuid).is_err());
    } else {
        assert_eq!(sess.register_gpu(uuid), Ok(0));
        assert!(sess.register_gpu(uuid).is_err());
        assert_eq!(sess.registered_gpu_count(), 1);
    }
}

#[kani::proof]
fn nv_prime_export_rejects_overflow_and_misaligned() {
    let size: u64 = kani::any();
    let width: u32 = kani::any();
    let height: u32 = kani::any();
    let pitch: u32 = kani::any();
    let meta = NvidiaPrimeMeta {
        gpu_index: 0,
        width,
        height,
        pitch,
        fourcc: 0,
    };
    if validate_export(1, size, 64 * 1024 * 1024, meta).is_ok() {
        assert!(size > 0);
        assert_eq!(size & 4095, 0);
        assert!(size <= 64 * 1024 * 1024);
        assert_eq!(width == 0, height == 0);
        if width != 0 {
            assert!(pitch >= width);
            assert!((pitch as u64) * (height as u64) <= size);
        }
    }
}

#[kani::proof]
fn nv_prime_import_accepts_only_valid_geometry() {
    let size: u64 = kani::any();
    let width: u32 = kani::any();
    let height: u32 = kani::any();
    let pitch: u32 = kani::any();
    let meta = NvidiaPrimeMeta {
        gpu_index: 0,
        width,
        height,
        pitch,
        fourcc: 0,
    };
    if validate_import(size, 64 * 1024 * 1024, Some(meta)).is_ok() {
        assert!(size > 0 && (size & 4095) == 0);
        assert_eq!(width == 0, height == 0);
    }
}

#[kani::proof]
fn nv_prime_sync_flags_mask_exact() {
    let flags: u64 = kani::any();
    assert_eq!(
        validate_sync_flags(flags).is_ok(),
        (flags & !DMA_BUF_SYNC_VALID_FLAGS_MASK) == 0
    );
}

#[kani::proof]
fn nv_prime_lifecycle_pages_outlive_either_handle() {
    let mut lc = PrimeLifecycle::new_gem();
    assert!(lc.export_fd());
    let close_gem_first: bool = kani::any();
    if close_gem_first {
        assert!(lc.close_gem());
        assert!(lc.pages_alive());
        assert!(lc.close_fd());
        assert!(!lc.pages_alive());
    } else {
        assert!(lc.close_fd());
        assert!(lc.pages_alive());
        assert!(lc.close_gem());
        assert!(!lc.pages_alive());
    }
}

#[kani::proof]
fn nv_shim_state_bar_validation_no_overflow() {
    let bar0_phys: u64 = kani::any();
    let bar0_size: u64 = kani::any();
    let bar1_phys: u64 = kani::any();
    let bar1_size: u64 = kani::any();
    let bdf = NvPciBdf::new(0, 1, 0, 0).unwrap();
    if let Ok(st) = NvShimDeviceState::validate(
        NVIDIA_PCI_VENDOR_ID,
        0x2684,
        bdf,
        bar0_phys,
        bar0_size,
        bar1_phys,
        bar1_size,
    ) {
        assert!(st.bar0.size() >= MIN_BAR0_BYTES);
        assert!(st.bar0.base().checked_add(st.bar0.size()).is_some());
        assert!(st.bar1.base().checked_add(st.bar1.size()).is_some());
    }
}
