use crate::drivers::fdt_prober::get_fdt;
use core::arch::naked_asm;
use libkernel::{
    error::{KernelError, Result},
    memory::address::PA,
};

pub struct PSCIEntry {
    pub method: PSCIMethod,
    pub cpu_on_id: Option<u32>,
}

pub enum PSCIMethod {
    Hvc,
    Smc,
}

const CPU_ON_ID: u32 = 0xc400_0003;

static PSCI: crate::sync::OnceLock<PSCIEntry> = crate::sync::OnceLock::new();

pub fn init() {
    match PSCIEntry::from_fdt() {
        Ok(entry) => {
            let _ = PSCI.set(entry);
        }
        Err(err) => log::warn!("PSCI unavailable: {err}"),
    }
}

pub fn entry() -> Option<&'static PSCIEntry> {
    PSCI.get()
}

impl PSCIEntry {
    fn from_fdt() -> Result<Self> {
        let fdt = get_fdt();
        let node = fdt
            .get_node_by_name("psci")
            .ok_or(KernelError::Other("psci node missing"))?;
        let method = match node.find_property("method").map(|x| x.str()) {
            Some("hvc") => PSCIMethod::Hvc,
            Some("smc") => PSCIMethod::Smc,
            _ => return Err(KernelError::Other("Unknown method in psci node")),
        };
        let cpu_on_id = node.find_property("cpu_on").map(|x| x.u32());
        Ok(Self { method, cpu_on_id })
    }

    pub fn system_off(&self) {
        const SYSTEM_OFF: u32 = 0x8400_0008;
        // SAFETY: use the firmware-advertised conduit; SYSTEM_OFF takes no arguments.
        let status = unsafe {
            match self.method {
                PSCIMethod::Hvc => do_psci_hyp_call(SYSTEM_OFF, 0, 0, 0),
                PSCIMethod::Smc => do_psci_smc_call(SYSTEM_OFF, 0, 0, 0),
            }
        };
        log::error!("PSCI SYSTEM_OFF returned {status}");
    }
}

pub fn boot_secondary_psci(entry: &PSCIEntry, core_id: usize, entry_fn: PA, ctx: PA) {
    let method_id = entry.cpu_on_id.unwrap_or(CPU_ON_ID);

    match entry.method {
        PSCIMethod::Hvc => unsafe {
            do_psci_hyp_call(
                method_id,
                core_id as _,
                entry_fn.value() as _,
                ctx.value() as _,
            )
        },
        PSCIMethod::Smc => unsafe {
            do_psci_smc_call(
                method_id,
                core_id as _,
                entry_fn.value() as _,
                ctx.value() as _,
            )
        },
    };
}

#[unsafe(naked)]
pub unsafe extern "C" fn do_psci_hyp_call(id: u32, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    naked_asm!("hvc #0", "ret")
}

#[unsafe(naked)]
pub unsafe extern "C" fn do_psci_smc_call(id: u32, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    naked_asm!("smc #0", "ret")
}
