use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

#[derive(PartialEq, Eq, Structural)]
pub enum PressureLevel {
    Nominal,
    Elevated,
    High,
    Critical,
}

pub open spec fn level_rank(l: PressureLevel) -> nat {
    match l {
        PressureLevel::Nominal => 0,
        PressureLevel::Elevated => 1,
        PressureLevel::High => 2,
        PressureLevel::Critical => 3,
    }
}

pub open spec fn next_level_spec(
    elev_hi: nat,
    high_hi: nat,
    crit_hi: nat,
    hyst: nat,
    current: PressureLevel,
    permille: nat,
) -> PressureLevel {
    let elev_lo = (elev_hi - hyst) as nat;
    let high_lo = (high_hi - hyst) as nat;
    let crit_lo = (crit_hi - hyst) as nat;
    if permille >= crit_hi {
        PressureLevel::Critical
    } else if current == PressureLevel::Critical && permille >= crit_lo {
        PressureLevel::Critical
    } else if permille >= high_hi {
        PressureLevel::High
    } else if (current == PressureLevel::High || current == PressureLevel::Critical)
        && permille >= high_lo
    {
        PressureLevel::High
    } else if permille >= elev_hi {
        PressureLevel::Elevated
    } else if current != PressureLevel::Nominal && permille >= elev_lo {
        PressureLevel::Elevated
    } else {
        PressureLevel::Nominal
    }
}

tokenized_state_machine! {
    WatermarkProtocol {
        fields {
            // Validated threshold constants (permille 0..=1000).
            #[sharding(constant)]
            pub elev_hi: nat,
            #[sharding(constant)]
            pub high_hi: nat,
            #[sharding(constant)]
            pub crit_hi: nat,
            #[sharding(constant)]
            pub hyst: nat,

            // Floor, capacity, and per-tick budget constants.
            #[sharding(constant)]
            pub arc_min_pages: nat,
            #[sharding(constant)]
            pub zswap_max_pages: nat,
            #[sharding(constant)]
            pub max_arc_shrink: nat,
            #[sharding(constant)]
            pub max_zswap_compress: nat,
            #[sharding(constant)]
            pub max_zswap_writeback: nat,
            #[sharding(constant)]
            pub swap_backing_reserve: nat,
            #[sharding(constant)]
            pub cooldown_ticks: nat,

            // Dynamic coordinator and pool state.
            #[sharding(variable)]
            pub level: PressureLevel,
            #[sharding(variable)]
            pub cooldown_remaining: nat,
            #[sharding(variable)]
            pub arc_pages: nat,
            #[sharding(variable)]
            pub zswap_pages: nat,
            #[sharding(variable)]
            pub swap_backing_free: nat,

            // Most recently emitted directive.
            #[sharding(variable)]
            pub last_arc_shrink: nat,
            #[sharding(variable)]
            pub last_zswap_compress: nat,
            #[sharding(variable)]
            pub last_zswap_writeback: nat,
            #[sharding(variable)]
            pub last_permille: nat,
            #[sharding(variable)]
            pub total_reclaimed: nat,
        }

        init! {
            initialize(
                elev_hi: nat,
                high_hi: nat,
                crit_hi: nat,
                hyst: nat,
                arc_min_pages: nat,
                zswap_max_pages: nat,
                max_arc_shrink: nat,
                max_zswap_compress: nat,
                max_zswap_writeback: nat,
                swap_backing_reserve: nat,
                cooldown_ticks: nat,
                init_arc_pages: nat,
                init_zswap_pages: nat,
                init_swap_backing_free: nat,
            ) {
                require(elev_hi > 0);
                require(elev_hi <= high_hi);
                require(high_hi <= crit_hi);
                require(crit_hi <= 1000);
                require(hyst < elev_hi);
                require(init_arc_pages >= arc_min_pages);
                require(init_zswap_pages <= zswap_max_pages);

                init elev_hi = elev_hi;
                init high_hi = high_hi;
                init crit_hi = crit_hi;
                init hyst = hyst;
                init arc_min_pages = arc_min_pages;
                init zswap_max_pages = zswap_max_pages;
                init max_arc_shrink = max_arc_shrink;
                init max_zswap_compress = max_zswap_compress;
                init max_zswap_writeback = max_zswap_writeback;
                init swap_backing_reserve = swap_backing_reserve;
                init cooldown_ticks = cooldown_ticks;
                init level = PressureLevel::Nominal;
                init cooldown_remaining = 0;
                init arc_pages = init_arc_pages;
                init zswap_pages = init_zswap_pages;
                init swap_backing_free = init_swap_backing_free;
                init last_arc_shrink = 0;
                init last_zswap_compress = 0;
                init last_zswap_writeback = 0;
                init last_permille = 0;
                init total_reclaimed = 0;
            }
        }

        transition! {
            tick_nominal(permille: nat) {
                require(permille <= 1000);
                let next = next_level_spec(
                    pre.elev_hi,
                    pre.high_hi,
                    pre.crit_hi,
                    pre.hyst,
                    pre.level,
                    permille,
                );
                require(next == PressureLevel::Nominal);
                update level = PressureLevel::Nominal;
                update cooldown_remaining = if pre.cooldown_remaining > 0 {
                    (pre.cooldown_remaining - 1) as nat
                } else {
                    0
                };
                update last_arc_shrink = 0;
                update last_zswap_compress = 0;
                update last_zswap_writeback = 0;
                update last_permille = permille;
            }
        }

        transition! {
            tick_damped(permille: nat) {
                require(permille <= 1000);
                let next = next_level_spec(
                    pre.elev_hi,
                    pre.high_hi,
                    pre.crit_hi,
                    pre.hyst,
                    pre.level,
                    permille,
                );
                require(next == PressureLevel::Elevated || next == PressureLevel::High);
                // Damping applies only when staying at or stepping down while cooldown is active.
                require(level_rank(next) <= level_rank(pre.level));
                require(pre.cooldown_remaining > 0);
                update level = next;
                update cooldown_remaining = (pre.cooldown_remaining - 1) as nat;
                update last_arc_shrink = 0;
                update last_zswap_compress = 0;
                update last_zswap_writeback = 0;
                update last_permille = permille;
            }
        }

        transition! {
            tick_reclaim(
                permille: nat,
                arc_clean_pages: nat,
                anon_cold_pages: nat,
                arc_shrink: nat,
                zswap_compress: nat,
                zswap_writeback: nat,
            ) {
                require(permille <= 1000);
                let next = next_level_spec(
                    pre.elev_hi,
                    pre.high_hi,
                    pre.crit_hi,
                    pre.hyst,
                    pre.level,
                    permille,
                );
                require(next != PressureLevel::Nominal);
                // Either cooldown has elapsed, or we escalated, or we are in Critical.
                require(
                    pre.cooldown_remaining == 0
                    || level_rank(next) > level_rank(pre.level)
                    || next == PressureLevel::Critical
                );

                // ARC floor and clean-page bounds.
                require(arc_shrink <= pre.arc_pages - pre.arc_min_pages);
                require(arc_shrink <= arc_clean_pages);
                require(arc_shrink <= pre.max_arc_shrink);

                // zswap compression bounds and pool capacity cap.
                require(zswap_compress <= anon_cold_pages);
                require(pre.zswap_pages + zswap_compress <= pre.zswap_max_pages);
                require(zswap_compress <= pre.max_zswap_compress);

                // zswap writeback bounds and backing swap reserve guard.
                require(zswap_writeback <= pre.zswap_pages);
                require(zswap_writeback <= pre.max_zswap_writeback);
                let backing_avail = if pre.swap_backing_free > pre.swap_backing_reserve {
                    (pre.swap_backing_free - pre.swap_backing_reserve) as nat
                } else {
                    0
                };
                require(zswap_writeback <= backing_avail);

                // Gentle Elevated level never triggers writeback.
                require(next == PressureLevel::Elevated ==> zswap_writeback == 0);
                // Gentle Elevated level engages at most one primary lever.
                require(
                    next == PressureLevel::Elevated
                    ==> (arc_shrink == 0 || zswap_compress == 0)
                );

                update level = next;
                update cooldown_remaining = if next == PressureLevel::Critical {
                    if pre.cooldown_ticks > 0 { 1 } else { 0 }
                } else {
                    pre.cooldown_ticks
                };
                update arc_pages = (pre.arc_pages - arc_shrink) as nat;
                update zswap_pages = (pre.zswap_pages + zswap_compress - zswap_writeback) as nat;
                update swap_backing_free = (pre.swap_backing_free - zswap_writeback) as nat;
                update last_arc_shrink = arc_shrink;
                update last_zswap_compress = zswap_compress;
                update last_zswap_writeback = zswap_writeback;
                update last_permille = permille;
                update total_reclaimed = pre.total_reclaimed + arc_shrink + zswap_compress + zswap_writeback;
            }
        }

        transition! {
            arc_grow(delta: nat) {
                update arc_pages = pre.arc_pages + delta;
            }
        }

        #[invariant]
        pub fn inv_thresholds_ordered(&self) -> bool {
            self.elev_hi > 0
                && self.elev_hi <= self.high_hi
                && self.high_hi <= self.crit_hi
                && self.crit_hi <= 1000
                && self.hyst < self.elev_hi
        }

        #[invariant]
        pub fn inv_arc_floor_preserved(&self) -> bool {
            self.arc_pages >= self.arc_min_pages
        }

        #[invariant]
        pub fn inv_zswap_cap_preserved(&self) -> bool {
            self.zswap_pages <= self.zswap_max_pages
        }

        #[invariant]
        pub fn inv_nominal_zero_directive(&self) -> bool {
            self.level == PressureLevel::Nominal
                ==> self.last_arc_shrink == 0
                    && self.last_zswap_compress == 0
                    && self.last_zswap_writeback == 0
        }

        #[invariant]
        pub fn inv_bounded_budgets(&self) -> bool {
            self.last_arc_shrink <= self.max_arc_shrink
                && self.last_zswap_compress <= self.max_zswap_compress
                && self.last_zswap_writeback <= self.max_zswap_writeback
        }

        #[invariant]
        pub fn inv_elevated_no_writeback_and_single_lever(&self) -> bool {
            self.level == PressureLevel::Elevated
                ==> self.last_zswap_writeback == 0
                    && (self.last_arc_shrink == 0 || self.last_zswap_compress == 0)
        }

        #[inductive(initialize)]
        fn initialize_inductive(
            post: Self,
            elev_hi: nat,
            high_hi: nat,
            crit_hi: nat,
            hyst: nat,
            arc_min_pages: nat,
            zswap_max_pages: nat,
            max_arc_shrink: nat,
            max_zswap_compress: nat,
            max_zswap_writeback: nat,
            swap_backing_reserve: nat,
            cooldown_ticks: nat,
            init_arc_pages: nat,
            init_zswap_pages: nat,
            init_swap_backing_free: nat,
        ) {
        }

        #[inductive(tick_nominal)]
        fn tick_nominal_inductive(pre: Self, post: Self, permille: nat) {
        }

        #[inductive(tick_damped)]
        fn tick_damped_inductive(pre: Self, post: Self, permille: nat) {
        }

        #[inductive(tick_reclaim)]
        fn tick_reclaim_inductive(
            pre: Self,
            post: Self,
            permille: nat,
            arc_clean_pages: nat,
            anon_cold_pages: nat,
            arc_shrink: nat,
            zswap_compress: nat,
            zswap_writeback: nat,
        ) {
        }

        #[inductive(arc_grow)]
        fn arc_grow_inductive(pre: Self, post: Self, delta: nat) {
        }
    }
}

proof fn lemma_hysteresis_deadband_holds(
    elev_hi: nat,
    high_hi: nat,
    crit_hi: nat,
    hyst: nat,
    permille: nat,
)
    requires
        elev_hi > 0,
        elev_hi <= high_hi,
        high_hi <= crit_hi,
        crit_hi <= 1000,
        hyst < elev_hi,
        permille <= 1000,
    ensures
        permille >= (crit_hi - hyst) as nat
            ==> next_level_spec(elev_hi, high_hi, crit_hi, hyst, PressureLevel::Critical, permille)
                == PressureLevel::Critical,
        permille >= (high_hi - hyst) as nat
            ==> level_rank(
                next_level_spec(elev_hi, high_hi, crit_hi, hyst, PressureLevel::High, permille)
            ) >= level_rank(PressureLevel::High),
        permille >= (elev_hi - hyst) as nat
            ==> level_rank(
                next_level_spec(elev_hi, high_hi, crit_hi, hyst, PressureLevel::Elevated, permille)
            ) >= level_rank(PressureLevel::Elevated),
        permille < elev_hi
            ==> next_level_spec(elev_hi, high_hi, crit_hi, hyst, PressureLevel::Nominal, permille)
                == PressureLevel::Nominal,
{
}

proof fn lemma_no_oscillation_inside_elevated_band(
    elev_hi: nat,
    high_hi: nat,
    crit_hi: nat,
    hyst: nat,
    low_sample: nat,
    high_sample: nat,
)
    requires
        elev_hi > 0,
        elev_hi <= high_hi,
        high_hi <= crit_hi,
        crit_hi <= 1000,
        hyst < elev_hi,
        elev_hi - hyst <= low_sample,
        low_sample < elev_hi,
        high_hi > elev_hi,
        elev_hi <= high_sample,
        high_sample < high_hi,
    ensures
        next_level_spec(elev_hi, high_hi, crit_hi, hyst, PressureLevel::Nominal, high_sample)
            == PressureLevel::Elevated,
        next_level_spec(elev_hi, high_hi, crit_hi, hyst, PressureLevel::Elevated, low_sample)
            == PressureLevel::Elevated,
{
}

proof fn lemma_deficit_conservation_no_overflow(
    deficit: nat,
    arc_reclaimable: nat,
    max_arc: nat,
    zswap_compressible: nat,
    max_zswap: nat,
    zswap_writebackable: nat,
    max_wb: nat,
)
    requires
        deficit <= u64::MAX as nat,
    ensures
        ({
            let a = if deficit < arc_reclaimable { deficit } else { arc_reclaimable };
            let arc = if a < max_arc { a } else { max_arc };
            let rem1 = (deficit - arc) as nat;
            let z = if rem1 < zswap_compressible { rem1 } else { zswap_compressible };
            let zswap = if z < max_zswap { z } else { max_zswap };
            let rem2 = (rem1 - zswap) as nat;
            let w = if rem2 < zswap_writebackable { rem2 } else { zswap_writebackable };
            let wb = if w < max_wb { w } else { max_wb };
            arc + zswap + wb <= deficit && arc + zswap + wb <= u64::MAX as nat
        }),
{
}

fn main() {}

} // verus!
