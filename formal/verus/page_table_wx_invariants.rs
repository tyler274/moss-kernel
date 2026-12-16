use vstd::prelude::*;

verus! {

pub struct PagePerm {
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub user: bool,
}

pub open spec fn wx_safe(p: PagePerm) -> bool {
    !(p.writable && p.executable)
}

pub open spec fn table_wx_invariant(pt: Map<nat, PagePerm>) -> bool {
    forall|va: nat| pt.dom().contains(va) ==> wx_safe(pt[va])
}

pub open spec fn sanitize_wx(p: PagePerm) -> PagePerm {
    PagePerm {
        readable: p.readable,
        writable: p.writable && !p.executable,
        executable: p.executable,
        user: p.user,
    }
}

pub proof fn lemma_map_page_preserves_wx(
    pt: Map<nat, PagePerm>,
    va: nat,
    req_perm: PagePerm,
)
    requires
        table_wx_invariant(pt),
    ensures
        table_wx_invariant(pt.insert(va, sanitize_wx(req_perm))),
{
    let next = pt.insert(va, sanitize_wx(req_perm));
    assert forall|v: nat| next.dom().contains(v) implies wx_safe(next[v]) by {
        if v == va {
            assert(wx_safe(sanitize_wx(req_perm)));
        } else {
            assert(pt.dom().contains(v));
        }
    }
}

pub proof fn lemma_protect_page_preserves_wx(
    pt: Map<nat, PagePerm>,
    va: nat,
    new_perm: PagePerm,
)
    requires
        table_wx_invariant(pt),
        pt.dom().contains(va),
        wx_safe(new_perm),
    ensures
        table_wx_invariant(pt.insert(va, new_perm)),
{
}

pub proof fn lemma_unmap_page_preserves_wx(
    pt: Map<nat, PagePerm>,
    va: nat,
)
    requires
        table_wx_invariant(pt),
    ensures
        table_wx_invariant(pt.remove(va)),
{
}

} // verus!
