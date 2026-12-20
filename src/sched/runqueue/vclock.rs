use crate::{drivers::timer::Instant, sched::sched_task::RunnableTask};
use libkernel_sched_state::VClockCore;

pub struct VClock {
    last_update: Option<Instant>,
    core: VClockCore,
}

impl VClock {
    pub fn new() -> Self {
        Self {
            last_update: None,
            core: VClockCore::new(),
        }
    }

    pub fn now(&self) -> u128 {
        self.core.now()
    }

    pub fn is_task_eligible(&self, tsk: &RunnableTask) -> bool {
        self.core.is_eligible(tsk.v_eligible)
    }

    /// Fast forward the clk to the specified clock, `new_clk`.
    pub fn fast_forward(&mut self, new_clk: u128) {
        self.core.fast_forward(new_clk);
    }

    /// Advance the virtual clock (`v_clock`) by converting the elapsed real time
    /// since the last update into 65.63-format fixed-point virtual-time units.
    pub fn advance(&mut self, now_inst: Instant, weight: u64) {
        if let Some(prev) = self.last_update {
            let delta_real = now_inst - prev;
            self.core.advance_by_delta(delta_real.as_nanos(), weight);
        }
        self.last_update = Some(now_inst);
    }
}
