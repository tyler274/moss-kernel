//! Formal state-machine model of Moss's lock-free Dekker-synchronized x86_64
//! SMP TLB shootdown protocol (`src/arch/x86_64/memory/tlb.rs`).
//!
//! Models two CPUs (shooter + remote target) sharing an address space with an
//! IRQ-disabled spinlock (`ProcVM`), proving two core safety properties:
//! 1. **No missed flush**: After `shootdown()` returns (and after any Ring-0
//!    CPU drains via `prepare_return_to_userspace()` or `uaccess`), a target CPU
//!    executing in Ring 3 or `uaccess` can never observe a stale TLB entry.
//! 2. **No ABBA deadlock**: `shootdown()` never spin-waits on a remote CPU that
//!    is currently in Ring 0 (`in_kernel == true`, `IF=0`), even when that CPU
//!    is simultaneously waiting on `ProcVM`.

/// Logical state of one remote CPU participating in SMP TLB shootdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteCpuModel {
    /// Physical PML4 root loaded in `CR3` (`0` for kernel PML4).
    pub active_pml4: u64,
    /// `true` while executing in Ring 0 (`IF=0`), `false` while in Ring 3 (`IF=1`).
    pub in_kernel: bool,
    /// Monotonic cross-CPU flush request counter.
    pub tlb_req: u64,
    /// Monotonic local flush acknowledgment counter.
    pub tlb_ack: u64,
    /// Whether this CPU's hardware TLB may hold a stale translation for `active_pml4`.
    pub tlb_stale: bool,
    /// Whether an `APIC_TLB_SHOOTDOWN_VECTOR` (`0xF1`) IPI is latched in LAPIC IRR.
    pub ipi_pending: bool,
}

/// Outcome of a shooter's `shootdown_address_space` step against one remote CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShootdownWait {
    /// Remote CPU was on another PML4 or in Ring 0 (`IF=0`): no spin-wait needed.
    NoWait,
    /// Remote CPU was in Ring 3 (`IF=1`): IPI latched; shooter waits for ack, kernel entry, or CR3 switch.
    AwaitIpi {
        /// The monotonic `tlb_req` value the shooter waits for `tlb_ack` to reach.
        target_req: u64,
    },
}

impl RemoteCpuModel {
    /// Creates a remote CPU running `active_pml4` in either Ring 0 or Ring 3.
    pub const fn new(active_pml4: u64, in_kernel: bool, tlb_stale: bool) -> Self {
        Self {
            active_pml4,
            in_kernel,
            tlb_req: 0,
            tlb_ack: 0,
            tlb_stale,
            ipi_pending: false,
        }
    }

    /// Shooter executes `shootdown_address_space(target_pml4)` after updating PTEs.
    pub fn shooter_request(&mut self, target_pml4: u64) -> ShootdownWait {
        if self.active_pml4 != target_pml4 {
            return ShootdownWait::NoWait;
        }
        self.tlb_req = self.tlb_req.wrapping_add(1);
        if !self.in_kernel {
            self.ipi_pending = true;
            ShootdownWait::AwaitIpi {
                target_req: self.tlb_req,
            }
        } else {
            ShootdownWait::NoWait
        }
    }

    /// Returns `true` when the shooter's bounded wait condition is satisfied.
    pub const fn shooter_wait_satisfied(&self, target_pml4: u64, target_req: u64) -> bool {
        self.tlb_ack >= target_req || self.in_kernel || self.active_pml4 != target_pml4
    }

    /// Target executes `flush_if_pending()` (called on Ring-0 entry and before `uaccess`).
    pub fn flush_if_pending(&mut self) {
        let target = self.tlb_req;
        if self.tlb_ack != target {
            self.tlb_stale = false;
            self.tlb_ack = target;
        }
    }

    /// Target handles `APIC_TLB_SHOOTDOWN_VECTOR` (`0xF1`) while `IF=1` (Ring 3).
    pub fn handle_shootdown_ipi(&mut self) {
        if !self.ipi_pending {
            return;
        }
        self.ipi_pending = false;
        while self.tlb_ack != self.tlb_req {
            let target = self.tlb_req;
            self.tlb_stale = false;
            self.tlb_ack = target;
        }
    }

    /// Target transitions Ring 3 -> Ring 0 (`enter_kernel`).
    pub fn enter_kernel(&mut self) {
        self.in_kernel = true;
        self.flush_if_pending();
    }

    /// Target switches `CR3` (`switch_cr3`), flushing all non-global TLB entries.
    pub fn switch_cr3(&mut self, new_pml4: u64) {
        self.active_pml4 = new_pml4;
        let req = self.tlb_req;
        self.tlb_stale = false;
        self.tlb_ack = req;
    }

    /// Target executes Dekker-synchronized Ring 0 -> Ring 3 return (`prepare_return_to_userspace`).
    pub fn prepare_return_to_userspace(&mut self) {
        loop {
            self.flush_if_pending();
            self.in_kernel = false;
            if self.tlb_req == self.tlb_ack {
                break;
            }
            self.in_kernel = true;
        }
        // Upon `iretq`/`sysretq`, any latched IPI fires before the next Ring-3 instruction.
        if self.ipi_pending {
            self.handle_shootdown_ipi();
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_dekker_tlb_no_missed_flush_and_no_abba_deadlock() {
        let target_pml4: u64 = 0x2000;
        let in_kernel: bool = kani::any();
        let same_cr3: bool = kani::any();
        let initial_pml4 = if same_cr3 { target_pml4 } else { 0x3000 };

        let mut remote = RemoteCpuModel::new(initial_pml4, in_kernel, same_cr3);
        let wait = remote.shooter_request(target_pml4);

        // Property 1 (No ABBA deadlock): if remote was in Ring 0 (e.g. spinning on
        // ProcVM with IF=0), shooter MUST NOT wait for an IPI ack.
        if in_kernel {
            assert_eq!(wait, ShootdownWait::NoWait);
        }

        // Property 2 (No missed flush): regardless of the interleaving taken by remote,
        // once remote is in Ring 3 (or performs uaccess) on `target_pml4`, `tlb_stale` is false.
        match wait {
            ShootdownWait::NoWait => {
                if same_cr3 {
                    // Remote is in Ring 0: either performs uaccess or returns to Ring 3.
                    let do_uaccess: bool = kani::any();
                    if do_uaccess {
                        remote.flush_if_pending();
                        assert!(!remote.tlb_stale);
                    }
                    remote.prepare_return_to_userspace();
                    assert!(!remote.in_kernel);
                    assert!(!remote.tlb_stale);
                } else {
                    // Remote later switches CR3 to `target_pml4`: hardware CR3 load flushes TLB.
                    remote.switch_cr3(target_pml4);
                    assert!(!remote.tlb_stale);
                }
            }
            ShootdownWait::AwaitIpi { target_req } => {
                // Remote was in Ring 3: either delivers IPI, or concurrently enters Ring 0.
                let concurrent_kernel_entry: bool = kani::any();
                if concurrent_kernel_entry {
                    remote.enter_kernel();
                    assert!(remote.shooter_wait_satisfied(target_pml4, target_req));
                    assert!(!remote.tlb_stale);
                    remote.prepare_return_to_userspace();
                    assert!(!remote.tlb_stale);
                } else {
                    remote.handle_shootdown_ipi();
                    assert!(remote.shooter_wait_satisfied(target_pml4, target_req));
                    assert!(!remote.tlb_stale);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exhaustive host twin of `kani_dekker_tlb_no_missed_flush_and_no_abba_deadlock`.
    #[test]
    fn exhaustive_dekker_tlb_shootdown_invariants() {
        const TARGET: u64 = 0x2000;
        for in_kernel in [false, true] {
            for same_cr3 in [false, true] {
                for branch in [false, true] {
                    let initial_pml4 = if same_cr3 { TARGET } else { 0x3000 };
                    let mut remote = RemoteCpuModel::new(initial_pml4, in_kernel, same_cr3);
                    let wait = remote.shooter_request(TARGET);

                    if in_kernel {
                        assert_eq!(wait, ShootdownWait::NoWait);
                    }

                    match wait {
                        ShootdownWait::NoWait => {
                            if same_cr3 {
                                if branch {
                                    remote.flush_if_pending();
                                    assert!(!remote.tlb_stale);
                                }
                                remote.prepare_return_to_userspace();
                                assert!(!remote.in_kernel);
                                assert!(!remote.tlb_stale);
                            } else {
                                remote.switch_cr3(TARGET);
                                assert!(!remote.tlb_stale);
                            }
                        }
                        ShootdownWait::AwaitIpi { target_req } => {
                            if branch {
                                remote.enter_kernel();
                                assert!(remote.shooter_wait_satisfied(TARGET, target_req));
                                assert!(!remote.tlb_stale);
                                remote.prepare_return_to_userspace();
                                assert!(!remote.tlb_stale);
                            } else {
                                remote.handle_shootdown_ipi();
                                assert!(remote.shooter_wait_satisfied(TARGET, target_req));
                                assert!(!remote.tlb_stale);
                            }
                        }
                    }
                }
            }
        }
    }
}
