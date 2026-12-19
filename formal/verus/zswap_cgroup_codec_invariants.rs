use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

/// Clamps a compression ratio threshold in permille to `[0, 1000]`.
pub open spec fn clamp_ratio(max_ratio_permille: nat) -> nat {
    if max_ratio_permille > 1000 { 1000 } else { max_ratio_permille }
}

/// Exact integer byte budget: `floor(src_len * clamp_ratio(permille) / 1000)`.
pub open spec fn max_compressed_bytes_spec(src_len: nat, max_ratio_permille: nat) -> nat {
    (src_len * clamp_ratio(max_ratio_permille)) / 1000
}

/// Exact non-truncating short-circuit predicate: `out_len * 1000 > src_len * clamped`.
pub open spec fn exceeds_ratio_threshold_spec(
    out_len: nat,
    src_len: nat,
    max_ratio_permille: nat,
) -> bool {
    out_len * 1000 > src_len * clamp_ratio(max_ratio_permille)
}

/// Proves the cross-multiplied threshold check is strictly equivalent to
/// comparing against the floor-divided byte budget.
proof fn lemma_ratio_threshold_equiv(out_len: nat, src_len: nat, max_ratio_permille: nat)
    ensures
        exceeds_ratio_threshold_spec(out_len, src_len, max_ratio_permille)
            <==> (out_len > max_compressed_bytes_spec(src_len, max_ratio_permille)),
{
    let p = clamp_ratio(max_ratio_permille);
    let rhs = src_len * p;
    let budget = rhs / 1000;
    assert(out_len * 1000 > rhs <==> out_len > budget) by (nonlinear_arith)
        requires
            budget == rhs / 1000,
    ;
}

/// Proves that any accepted compressed output satisfies `n <= src_len`,
/// `n <= dst_len`, and `n <= max_compressed_bytes_spec(src_len, max_ratio_permille)`.
proof fn lemma_compressed_output_bounded(
    out_len: nat,
    src_len: nat,
    dst_len: nat,
    max_ratio_permille: nat,
)
    requires
        !exceeds_ratio_threshold_spec(out_len, src_len, max_ratio_permille),
        out_len <= dst_len,
    ensures
        out_len <= max_compressed_bytes_spec(src_len, max_ratio_permille),
        out_len <= src_len,
        out_len <= dst_len,
{
    lemma_ratio_threshold_equiv(out_len, src_len, max_ratio_permille);
    let p = clamp_ratio(max_ratio_permille);
    assert(p <= 1000);
    assert((src_len * p) / 1000 <= src_len) by (nonlinear_arith)
        requires
            p <= 1000,
    ;
}

/// Returns `true` iff every node in a 3-level hierarchy allows writeback.
pub open spec fn effective_wb_allowed(
    root_wb: bool,
    parent_wb: bool,
    child_wb: bool,
) -> bool {
    root_wb && parent_wb && child_wb
}

/// Checks whether adding `bytes` to `current` stays within an optional hard `max`.
pub open spec fn within_max(current: nat, max_opt: Option<nat>, bytes: nat) -> bool {
    match max_opt {
        Option::Some(m) => current + bytes <= m,
        Option::None => true,
    }
}

/// Returns `true` when `current` satisfies an optional hard `max`.
pub open spec fn respects_max(current: nat, max_opt: Option<nat>) -> bool {
    match max_opt {
        Option::Some(m) => current <= m,
        Option::None => true,
    }
}

tokenized_state_machine! {
    CgroupZswapProtocol {
        fields {
            // Hard memory.zswap.max bounds for a 3-node hierarchy:
            // root -> { child_a -> grandchild_a, child_b }.
            #[sharding(constant)]
            pub root_max: Option<nat>,
            #[sharding(constant)]
            pub child_a_max: Option<nat>,
            #[sharding(constant)]
            pub child_b_max: Option<nat>,
            #[sharding(constant)]
            pub grandchild_a_max: Option<nat>,

            // Current hierarchical memory.zswap.current usage.
            #[sharding(variable)]
            pub root_cur: nat,
            #[sharding(variable)]
            pub child_a_cur: nat,
            #[sharding(variable)]
            pub child_b_cur: nat,
            #[sharding(variable)]
            pub grandchild_a_cur: nat,

            // Local memory.zswap.writeback flags (0 = false, 1 = true).
            #[sharding(variable)]
            pub root_wb: bool,
            #[sharding(variable)]
            pub child_a_wb: bool,
            #[sharding(variable)]
            pub child_b_wb: bool,
            #[sharding(variable)]
            pub grandchild_a_wb: bool,

            // Audit counters recording writebacks allowed and denied.
            #[sharding(variable)]
            pub wb_allowed_count: nat,
            #[sharding(variable)]
            pub wb_denied_count: nat,
            #[sharding(variable)]
            pub last_wb_authorized: bool,
        }

        init! {
            initialize(
                root_max: Option<nat>,
                child_a_max: Option<nat>,
                child_b_max: Option<nat>,
                grandchild_a_max: Option<nat>,
                root_wb: bool,
                child_a_wb: bool,
                child_b_wb: bool,
                grandchild_a_wb: bool,
            ) {
                init root_max = root_max;
                init child_a_max = child_a_max;
                init child_b_max = child_b_max;
                init grandchild_a_max = grandchild_a_max;
                init root_cur = 0;
                init child_a_cur = 0;
                init child_b_cur = 0;
                init grandchild_a_cur = 0;
                init root_wb = root_wb;
                init child_a_wb = child_a_wb;
                init child_b_wb = child_b_wb;
                init grandchild_a_wb = grandchild_a_wb;
                init wb_allowed_count = 0;
                init wb_denied_count = 0;
                init last_wb_authorized = false;
            }
        }

        // Charge grandchild_a (propagates strictly through child_a and root).
        transition! {
            charge_grandchild_a(bytes: nat) {
                require(within_max(pre.grandchild_a_cur, pre.grandchild_a_max, bytes));
                require(within_max(pre.child_a_cur, pre.child_a_max, bytes));
                require(within_max(pre.root_cur, pre.root_max, bytes));
                update grandchild_a_cur = pre.grandchild_a_cur + bytes;
                update child_a_cur = pre.child_a_cur + bytes;
                update root_cur = pre.root_cur + bytes;
            }
        }

        // Charge sibling child_b (strictly isolated from child_a / grandchild_a).
        transition! {
            charge_child_b(bytes: nat) {
                require(within_max(pre.child_b_cur, pre.child_b_max, bytes));
                require(within_max(pre.root_cur, pre.root_max, bytes));
                update child_b_cur = pre.child_b_cur + bytes;
                update root_cur = pre.root_cur + bytes;
            }
        }

        // Uncharge grandchild_a cleanly across its ancestor chain.
        transition! {
            uncharge_grandchild_a(bytes: nat) {
                require(bytes <= pre.grandchild_a_cur);
                update grandchild_a_cur = (pre.grandchild_a_cur - bytes) as nat;
                update child_a_cur = (pre.child_a_cur - bytes) as nat;
                update root_cur = (pre.root_cur - bytes) as nat;
            }
        }

        // Uncharge sibling child_b without touching child_a subtree.
        transition! {
            uncharge_child_b(bytes: nat) {
                require(bytes <= pre.child_b_cur);
                update child_b_cur = (pre.child_b_cur - bytes) as nat;
                update root_cur = (pre.root_cur - bytes) as nat;
            }
        }

        // Toggle writeback flags dynamically at any level.
        transition! {
            set_root_wb(enabled: bool) {
                update root_wb = enabled;
            }
        }

        transition! {
            set_child_a_wb(enabled: bool) {
                update child_a_wb = enabled;
            }
        }

        transition! {
            set_grandchild_a_wb(enabled: bool) {
                update grandchild_a_wb = enabled;
            }
        }

        // Authorize writeback on grandchild_a: allowed iff root, child_a, and grandchild_a allow.
        transition! {
            authorize_grandchild_a_wb() {
                if effective_wb_allowed(pre.root_wb, pre.child_a_wb, pre.grandchild_a_wb) {
                    update wb_allowed_count = pre.wb_allowed_count + 1;
                    update last_wb_authorized = true;
                } else {
                    update wb_denied_count = pre.wb_denied_count + 1;
                    update last_wb_authorized = false;
                }
            }
        }

        #[invariant]
        pub fn inv_hierarchy_conservation(&self) -> bool {
            self.child_a_cur == self.grandchild_a_cur
                && self.root_cur == self.child_a_cur + self.child_b_cur
        }

        #[invariant]
        pub fn inv_quota_bounds(&self) -> bool {
            respects_max(self.root_cur, self.root_max)
                && respects_max(self.child_a_cur, self.child_a_max)
                && respects_max(self.child_b_cur, self.child_b_max)
                && respects_max(self.grandchild_a_cur, self.grandchild_a_max)
        }

        #[inductive(initialize)]
        fn ind_initialize(
            post: Self,
            root_max: Option<nat>,
            child_a_max: Option<nat>,
            child_b_max: Option<nat>,
            grandchild_a_max: Option<nat>,
            root_wb: bool,
            child_a_wb: bool,
            child_b_wb: bool,
            grandchild_a_wb: bool,
        ) {}

        #[inductive(charge_grandchild_a)]
        fn ind_charge_grandchild_a(pre: Self, post: Self, bytes: nat) {}

        #[inductive(charge_child_b)]
        fn ind_charge_child_b(pre: Self, post: Self, bytes: nat) {}

        #[inductive(uncharge_grandchild_a)]
        fn ind_uncharge_grandchild_a(pre: Self, post: Self, bytes: nat) {}

        #[inductive(uncharge_child_b)]
        fn ind_uncharge_child_b(pre: Self, post: Self, bytes: nat) {}

        #[inductive(set_root_wb)]
        fn ind_set_root_wb(pre: Self, post: Self, enabled: bool) {}

        #[inductive(set_child_a_wb)]
        fn ind_set_child_a_wb(pre: Self, post: Self, enabled: bool) {}

        #[inductive(set_grandchild_a_wb)]
        fn ind_set_grandchild_a_wb(pre: Self, post: Self, enabled: bool) {}

        #[inductive(authorize_grandchild_a_wb)]
        fn ind_authorize_grandchild_a_wb(pre: Self, post: Self) {}
    }
}

/// Proves that `writeback=0` at any ancestor strictly forces denial.
proof fn lemma_writeback_ancestor_blocks_descendant(
    root_wb: bool,
    parent_wb: bool,
    child_wb: bool,
)
    ensures
        (!root_wb || !parent_wb || !child_wb) ==> !effective_wb_allowed(root_wb, parent_wb, child_wb),
        effective_wb_allowed(root_wb, parent_wb, child_wb) ==> (root_wb && parent_wb && child_wb),
{
}

/// Proves that charging sibling `b` leaves sibling `a` unchanged while conserving root.
proof fn lemma_sibling_isolation(
    root_cur: nat,
    a_cur: nat,
    b_cur: nat,
    bytes: nat,
    root_max: Option<nat>,
    b_max: Option<nat>,
)
    requires
        root_cur == a_cur + b_cur,
        within_max(b_cur, b_max, bytes),
        within_max(root_cur, root_max, bytes),
    ensures
        (root_cur + bytes) == a_cur + (b_cur + bytes),
        respects_max(b_cur + bytes, b_max),
        respects_max(root_cur + bytes, root_max),
{
}

fn main() {}

} // verus!
