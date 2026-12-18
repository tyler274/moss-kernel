use crate::drivers::init::PlatformBus;
use crate::drivers::mmio::{MmioRegion, map_mmio_region};
use crate::drivers::probe::{DeviceDescriptor, DeviceMatchType};
use crate::drivers::rtc::{Rtc, set_rtc_driver};
use crate::drivers::{Driver, DriverManager};
use crate::kernel_driver;
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::time::Duration;
use libkernel::error::{ProbeError, Result};
use libkernel::memory::address::PA;

/// Data register: current time in seconds (read-only).
const PL031_DR: usize = 0x00;
/// Load register: writing sets the current time in seconds.
const PL031_LR: usize = 0x08;

/// Driver for a PL031 real-time clock.
pub struct PL031 {
    regs: MmioRegion,
}

impl PL031 {
    /// Constructs a new instance of the RTC driver for a PL031 device whose
    /// registers are mapped at `regs`.
    pub fn new(regs: MmioRegion) -> Self {
        Self { regs }
    }
}

impl Rtc for PL031 {
    fn time(&self) -> Option<Duration> {
        let secs = self.regs.read::<u32>(PL031_DR).ok()?;
        Some(Duration::new(secs as u64, 0))
    }

    fn set_time(&mut self, time: Duration) -> libkernel::error::Result<()> {
        self.regs.write::<u32>(PL031_LR, time.as_secs() as u32)
    }
}

impl Driver for PL031 {
    fn name(&self) -> &'static str {
        "ARM PrimeCell Real Time Clock"
    }
}

pub fn pl031_probe(_dm: &mut DriverManager, d: DeviceDescriptor) -> Result<Arc<dyn Driver>> {
    match d {
        DeviceDescriptor::Fdt(fdt_node, _flags) => {
            let region = fdt_node
                .reg()
                .ok_or(ProbeError::NoReg)?
                .next()
                .ok_or(ProbeError::NoReg)?;

            let size = region.size.ok_or(ProbeError::NoRegSize)?;

            let mem = map_mmio_region(PA::from_value(region.address as usize), size)?;

            let dev = Arc::new(PL031::new(mem));
            set_rtc_driver(dev.clone());
            Ok(dev)
        }
    }
}

pub fn pl031_init(bus: &mut PlatformBus, _dm: &mut DriverManager) -> Result<()> {
    bus.register_platform_driver(
        DeviceMatchType::FdtCompatible("arm,pl031"),
        Box::new(pl031_probe),
    );

    Ok(())
}

kernel_driver!(pl031_init);
