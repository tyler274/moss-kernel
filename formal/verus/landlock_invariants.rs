use vstd::prelude::*;

verus! {

// `prior` summarizes rights denied by all earlier snapshots. Each matching
// ancestor clears its granted bits only from the current layer's needs.
pub proof fn layer_intersection(prior: u64, request: u64, handled: u64, a: u64, b: u64)
    ensures
        (request & (prior | (handled & !(a | b))) == 0) <==>
            (request & prior == 0 && (((request & handled) & !a) & !b) == 0),
        request & prior != 0 ==> request & (prior | (handled & !(a | b))) != 0,
{
    assert((request & (prior | (handled & !(a | b))) == 0) <==>
        (request & prior == 0 && (((request & handled) & !a) & !b) == 0)) by(bit_vector);
}

}

fn main() {}
