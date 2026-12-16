//! AMD SVM `VMEXIT` code and `EXITINFO1/2` decoder.

/// `VMEXIT` codes defined by AMD APM Vol. 2 Appendix C.
pub mod codes {
    /// External interrupt (`SVM_EXIT_INTR`).
    pub const INTR: u64 = 0x060;
    /// Non-maskable interrupt (`SVM_EXIT_NMI`).
    pub const NMI: u64 = 0x061;
    /// `CPUID` instruction (`SVM_EXIT_CPUID`).
    pub const CPUID: u64 = 0x072;
    /// `HLT` instruction (`SVM_EXIT_HLT`).
    pub const HLT: u64 = 0x078;
    /// I/O port access (`SVM_EXIT_IOIO`).
    pub const IOIO: u64 = 0x07B;
    /// `RDMSR` / `WRMSR` (`SVM_EXIT_MSR`).
    pub const MSR: u64 = 0x07C;
    /// Guest triple-fault / shutdown (`SVM_EXIT_SHUTDOWN`).
    pub const SHUTDOWN: u64 = 0x07F;
    /// `VMRUN` instruction (`SVM_EXIT_VMRUN`).
    pub const VMRUN: u64 = 0x080;
    /// `VMMCALL` hypercall (`SVM_EXIT_VMMCALL`).
    pub const VMMCALL: u64 = 0x081;
    /// `VMLOAD` instruction (`SVM_EXIT_VMLOAD`).
    pub const VMLOAD: u64 = 0x082;
    /// `VMSAVE` instruction (`SVM_EXIT_VMSAVE`).
    pub const VMSAVE: u64 = 0x083;
    /// `STGI` instruction (`SVM_EXIT_STGI`).
    pub const STGI: u64 = 0x084;
    /// `CLGI` instruction (`SVM_EXIT_CLGI`).
    pub const CLGI: u64 = 0x085;
    /// `SKINIT` instruction (`SVM_EXIT_SKINIT`).
    pub const SKINIT: u64 = 0x086;
    /// Nested Page Fault (`SVM_EXIT_NPF`).
    pub const NPF: u64 = 0x400;
    /// Invalid guest state (`SVM_EXIT_ERR`).
    pub const INVALID: u64 = u64::MAX;
}

/// Decoded AMD SVM `VMEXIT` reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmExitReason {
    /// Port I/O (`IN` / `OUT`).
    Ioio {
        /// 16-bit I/O port number (`exit_info1[31:16]`).
        port: u16,
        /// `true` for `OUT`, `false` for `IN` (`exit_info1[0] == 0`).
        is_out: bool,
        /// Access width in bytes (`1`, `2`, or `4`).
        size: u8,
        /// `true` if `REP`-prefixed (`exit_info1[3]`).
        rep: bool,
        /// `true` if string I/O (`INS`/`OUTS`, `exit_info1[2]`).
        str_op: bool,
        /// Next sequential guest RIP (`next_rip`).
        next_rip: u64,
    },
    /// Guest executed `HLT`.
    Hlt,
    /// Nested Page Fault (`NPF`).
    NestedPageFault {
        /// Faulting guest physical address (`exit_info2`).
        gpa: u64,
        /// Raw NPF error code (`exit_info1`).
        error_code: u64,
        /// `true` if write fault (`error_code[1]`).
        is_write: bool,
        /// `true` if instruction fetch (`error_code[4]`).
        is_exec: bool,
        /// `true` if page was present (`error_code[0]`).
        is_present: bool,
    },
    /// Guest executed `CPUID`.
    Cpuid,
    /// Guest executed `RDMSR` or `WRMSR`.
    Msr {
        /// `true` for `WRMSR` (`exit_info1[0] != 0`), `false` for `RDMSR`.
        is_write: bool,
    },
    /// Physical interrupt intercepted.
    Intr,
    /// Non-maskable interrupt intercepted.
    Nmi,
    /// Guest shutdown / triple fault.
    Shutdown,
    /// Guest executed `VMMCALL`.
    Vmmcall,
    /// Guest executed `VMRUN`.
    Vmrun,
    /// Guest executed `VMLOAD`.
    Vmload,
    /// Guest executed `VMSAVE`.
    Vmsave,
    /// Guest executed `STGI`.
    Stgi,
    /// Guest executed `CLGI`.
    Clgi,
    /// Guest executed `SKINIT`.
    Skinit,
    /// Hardware rejected `VMCB` guest state (`exit_code == -1`).
    InvalidGuestState,
    /// Unhandled or reserved `VMEXIT` code.
    Unknown(u64),
}

impl VmExitReason {
    /// Decodes a `VMEXIT` from raw `VMCB` control fields.
    #[must_use]
    pub fn decode(exit_code: u64, exit_info1: u64, exit_info2: u64, next_rip: u64) -> Self {
        match exit_code {
            codes::INTR => Self::Intr,
            codes::NMI => Self::Nmi,
            codes::CPUID => Self::Cpuid,
            codes::HLT => Self::Hlt,
            codes::IOIO => {
                let port = ((exit_info1 >> 16) & 0xFFFF) as u16;
                let is_out = (exit_info1 & 1) == 0;
                let str_op = (exit_info1 & (1 << 2)) != 0;
                let rep = (exit_info1 & (1 << 3)) != 0;
                let size = if (exit_info1 & (1 << 6)) != 0 {
                    4
                } else if (exit_info1 & (1 << 5)) != 0 {
                    2
                } else {
                    1
                };
                Self::Ioio {
                    port,
                    is_out,
                    size,
                    rep,
                    str_op,
                    next_rip,
                }
            }
            codes::MSR => Self::Msr {
                is_write: (exit_info1 & 1) != 0,
            },
            codes::SHUTDOWN => Self::Shutdown,
            codes::VMRUN => Self::Vmrun,
            codes::VMMCALL => Self::Vmmcall,
            codes::VMLOAD => Self::Vmload,
            codes::VMSAVE => Self::Vmsave,
            codes::STGI => Self::Stgi,
            codes::CLGI => Self::Clgi,
            codes::SKINIT => Self::Skinit,
            codes::NPF => Self::NestedPageFault {
                gpa: exit_info2,
                error_code: exit_info1,
                is_present: (exit_info1 & (1 << 0)) != 0,
                is_write: (exit_info1 & (1 << 1)) != 0,
                is_exec: (exit_info1 & (1 << 4)) != 0,
            },
            codes::INVALID => Self::InvalidGuestState,
            other => Self::Unknown(other),
        }
    }
}
