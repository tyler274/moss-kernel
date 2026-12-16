//! Linux KVM ioctl ABI constants and `#[repr(C)]` structures (`M8a`).

/// KVM API version reported by `KVM_GET_API_VERSION`.
pub const KVM_API_VERSION: u32 = 12;

/// `KVM_GET_API_VERSION` ioctl number (`_IO(0xAE, 0x00)`).
pub const KVM_GET_API_VERSION: u32 = 0xAE00;
/// `KVM_CREATE_VM` ioctl number (`_IO(0xAE, 0x01)`).
pub const KVM_CREATE_VM: u32 = 0xAE01;
/// `KVM_CREATE_VCPU` ioctl number (`_IO(0xAE, 0x41)`).
pub const KVM_CREATE_VCPU: u32 = 0xAE41;
/// `KVM_SET_USER_MEMORY_REGION` ioctl number (`_IOW(0xAE, 0x46, 32)`).
pub const KVM_SET_USER_MEMORY_REGION: u32 = 0x4020_AE46;
/// `KVM_RUN` ioctl number (`_IO(0xAE, 0x80)`).
pub const KVM_RUN: u32 = 0xAE80;
/// `KVM_GET_REGS` ioctl number (`_IOR(0xAE, 0x81, 144)`).
pub const KVM_GET_REGS: u32 = 0x8090_AE81;
/// `KVM_SET_REGS` ioctl number (`_IOW(0xAE, 0x82, 144)`).
pub const KVM_SET_REGS: u32 = 0x4090_AE82;
/// `KVM_GET_SREGS` ioctl number (`_IOR(0xAE, 0x83, 312)`).
pub const KVM_GET_SREGS: u32 = 0x8138_AE83;
/// `KVM_SET_SREGS` ioctl number (`_IOW(0xAE, 0x84, 312)`).
pub const KVM_SET_SREGS: u32 = 0x4138_AE84;

/// `KVM_EXIT_*` reason codes in `KvmRun::exit_reason`.
pub mod exit_reason {
    /// Unknown exit.
    pub const UNKNOWN: u32 = 0;
    /// Guest port I/O (`IN` / `OUT`).
    pub const IO: u32 = 2;
    /// Guest executed `HLT`.
    pub const HLT: u32 = 5;
    /// Guest MMIO access.
    pub const MMIO: u32 = 6;
    /// Guest triple-fault / shutdown.
    pub const SHUTDOWN: u32 = 8;
    /// VMENTRY failed.
    pub const FAIL_ENTRY: u32 = 9;
}

/// Direction values for `KvmRunIo::direction`.
pub const KVM_EXIT_IO_IN: u8 = 0;
/// Direction value for `OUT`.
pub const KVM_EXIT_IO_OUT: u8 = 1;

/// `struct kvm_userspace_memory_region` passed to `KVM_SET_USER_MEMORY_REGION`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmUserspaceMemoryRegion {
    /// Memory slot index.
    pub slot: u32,
    /// Slot flags (`KVM_MEM_LOG_DIRTY_PAGES`, `KVM_MEM_READONLY`).
    pub flags: u32,
    /// Guest physical address.
    pub guest_phys_addr: u64,
    /// Region size in bytes.
    pub memory_size: u64,
    /// Host userspace virtual address.
    pub userspace_addr: u64,
}

/// `kvm_run.io` sub-descriptor for `KVM_EXIT_IO`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmRunIo {
    /// `KVM_EXIT_IO_IN` or `KVM_EXIT_IO_OUT`.
    pub direction: u8,
    /// Access width in bytes (`1`, `2`, `4`).
    pub size: u8,
    /// Target I/O port.
    pub port: u16,
    /// Repeat count.
    pub count: u32,
    /// Byte offset from start of `kvm_run` mmap page where data resides.
    pub data_offset: u64,
}

/// `kvm_run.mmio` sub-descriptor for `KVM_EXIT_MMIO`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmRunMmio {
    /// Faulting guest physical address.
    pub phys_addr: u64,
    /// Read/write payload bytes.
    pub data: [u8; 8],
    /// Access length (`1`, `2`, `4`, `8`).
    pub len: u32,
    /// Non-zero for write, `0` for read.
    pub is_write: u8,
    _pad: [u8; 3],
}

/// Union payload inside `KvmRun`.
#[derive(Clone, Copy)]
#[repr(C)]
pub union KvmRunExitData {
    /// `KVM_EXIT_IO` payload.
    pub io: KvmRunIo,
    /// `KVM_EXIT_MMIO` payload.
    pub mmio: KvmRunMmio,
    /// Raw padding to 256 bytes.
    pub padding: [u8; 256],
}

impl Default for KvmRunExitData {
    fn default() -> Self {
        Self { padding: [0; 256] }
    }
}

/// Subset of Linux `struct kvm_run` shared between kernel VMM and userspace.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct KvmRun {
    /// Request interrupt window.
    pub request_interrupt_window: u8,
    /// Immediate exit flag.
    pub immediate_exit: u8,
    _padding1: [u8; 6],
    /// `KVM_EXIT_*` reason.
    pub exit_reason: u32,
    /// Ready for interrupt injection.
    pub ready_for_interrupt_injection: u8,
    /// Interrupt flag.
    pub if_flag: u8,
    /// Flags.
    pub flags: u16,
    /// Current CR8.
    pub cr8: u64,
    /// Current APIC base.
    pub apic_base: u64,
    /// Exit-reason-specific payload.
    pub exit_data: KvmRunExitData,
}

impl Default for KvmRun {
    fn default() -> Self {
        Self {
            request_interrupt_window: 0,
            immediate_exit: 0,
            _padding1: [0; 6],
            exit_reason: exit_reason::UNKNOWN,
            ready_for_interrupt_injection: 0,
            if_flag: 0,
            flags: 0,
            cr8: 0,
            apic_base: 0,
            exit_data: KvmRunExitData::default(),
        }
    }
}

/// `struct kvm_regs` general-purpose x86_64 register state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmRegs {
    /// RAX.
    pub rax: u64,
    /// RBX.
    pub rbx: u64,
    /// RCX.
    pub rcx: u64,
    /// RDX.
    pub rdx: u64,
    /// RSI.
    pub rsi: u64,
    /// RDI.
    pub rdi: u64,
    /// RSP.
    pub rsp: u64,
    /// RBP.
    pub rbp: u64,
    /// R8..R15.
    pub r8: u64,
    /// R9.
    pub r9: u64,
    /// R10.
    pub r10: u64,
    /// R11.
    pub r11: u64,
    /// R12.
    pub r12: u64,
    /// R13.
    pub r13: u64,
    /// R14.
    pub r14: u64,
    /// R15.
    pub r15: u64,
    /// RIP.
    pub rip: u64,
    /// RFLAGS.
    pub rflags: u64,
}
