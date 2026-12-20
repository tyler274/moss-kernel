use moss_ostd::mmio_regs;

mmio_regs! {
    /// Example device register block.
    pub struct DemoRegs<0x10> {
        /// Read-only status register.
        0x00 => status: u32 [Ro],
        /// Write-only doorbell register.
        0x04 => doorbell: u32 [Wo],
        /// Read-write control register.
        0x08 => ctrl: u32 [Rw],
        /// Write-1-to-clear interrupt status register.
        0x0c => irq_status: u32 [Rw1c],
    }
}

#[test]
fn macro_expands_outside_crate() {
    let _ = core::any::type_name::<DemoRegs<moss_ostd::mmio::MmioRegion>>();
}
