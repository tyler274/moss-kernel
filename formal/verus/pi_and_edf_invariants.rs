use vstd::prelude::*;

verus! {

pub open spec fn max_nat(a: nat, b: nat) -> nat {
    if a >= b { a } else { b }
}

pub open spec fn effective_prio(base: nat, donated: nat) -> nat {
    max_nat(base, donated)
}

pub open spec fn pi_chain_bounded(chain: Seq<nat>, max_prio: nat) -> bool {
    forall|i: int| 0 <= i < chain.len() ==> chain[i] <= max_prio
}

pub open spec fn max_seq_nat(s: Seq<nat>) -> nat
    decreases s.len()
{
    if s.len() == 0 {
        0
    } else {
        max_nat(s[0], max_seq_nat(s.subrange(1, s.len() as int)))
    }
}

pub proof fn lemma_max_seq_nat_bounded(s: Seq<nat>, max_prio: nat)
    requires
        pi_chain_bounded(s, max_prio),
    ensures
        max_seq_nat(s) <= max_prio,
    decreases s.len()
{
    if s.len() > 0 {
        let tail = s.subrange(1, s.len() as int);
        assert(forall|j: int| 0 <= j < tail.len() ==> tail[j] == s[j + 1]);
        lemma_max_seq_nat_bounded(tail, max_prio);
    }
}

pub proof fn lemma_pi_effective_dominates_waiters(
    base: nat,
    waiters: Seq<nat>,
    max_prio: nat,
    idx: int,
)
    requires
        base <= max_prio,
        pi_chain_bounded(waiters, max_prio),
        0 <= idx < waiters.len(),
    ensures
        waiters[idx] <= max_seq_nat(waiters),
        max_seq_nat(waiters) <= max_prio,
        effective_prio(base, max_seq_nat(waiters)) >= base,
        effective_prio(base, max_seq_nat(waiters)) >= waiters[idx],
        effective_prio(base, max_seq_nat(waiters)) <= max_prio,
    decreases waiters.len()
{
    lemma_max_seq_nat_bounded(waiters, max_prio);
    if waiters.len() > 0 && idx > 0 {
        let tail = waiters.subrange(1, waiters.len() as int);
        assert(forall|j: int| 0 <= j < tail.len() ==> tail[j] == waiters[j + 1]);
        lemma_pi_effective_dominates_waiters(base, tail, max_prio, idx - 1);
    }
}

pub struct EdfTask {
    pub wcet: nat,
    pub period: nat,
}

pub open spec fn edf_task_valid(t: EdfTask) -> bool {
    t.period > 0 && t.wcet <= t.period
}

pub open spec fn sum_scaled_util(tasks: Seq<EdfTask>, common_period: nat) -> nat
    decreases tasks.len()
{
    if tasks.len() == 0 {
        0
    } else {
        let t = tasks[0];
        let rest = tasks.subrange(1, tasks.len() as int);
        (t.wcet * (common_period / t.period)) + sum_scaled_util(rest, common_period)
    }
}

pub proof fn lemma_sum_scaled_util_push(
    tasks: Seq<EdfTask>,
    new_task: EdfTask,
    common_period: nat,
)
    ensures
        sum_scaled_util(tasks.push(new_task), common_period)
            == sum_scaled_util(tasks, common_period) + (new_task.wcet * (common_period / new_task.period)),
    decreases tasks.len()
{
    if tasks.len() == 0 {
        let pushed = tasks.push(new_task);
        assert(pushed.len() == 1);
        assert(pushed[0] == new_task);
        assert(pushed.subrange(1, 1) =~= Seq::<EdfTask>::empty());
        assert(sum_scaled_util(Seq::<EdfTask>::empty(), common_period) == 0);
    } else {
        let tail = tasks.subrange(1, tasks.len() as int);
        let pushed = tasks.push(new_task);
        assert(pushed.len() == tasks.len() + 1);
        assert(pushed[0] == tasks[0]);
        assert(pushed.subrange(1, pushed.len() as int) =~= tail.push(new_task));
        lemma_sum_scaled_util_push(tail, new_task, common_period);
    }
}

pub proof fn lemma_edf_admission_preserves_bound(
    tasks: Seq<EdfTask>,
    new_task: EdfTask,
    common_period: nat,
)
    requires
        common_period > 0,
        edf_task_valid(new_task),
        new_task.period <= common_period,
        sum_scaled_util(tasks, common_period) + (new_task.wcet * (common_period / new_task.period)) <= common_period,
    ensures
        sum_scaled_util(tasks.push(new_task), common_period) <= common_period,
{
    lemma_sum_scaled_util_push(tasks, new_task, common_period);
}

} // verus!
