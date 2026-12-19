use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

#[derive(PartialEq, Eq, Structural)]
pub enum PageSensitivity {
    Normal,
    MemfdSecret,
    Vtl1Private,
    DmaPinned,
    HardRtPartition,
}

#[derive(PartialEq, Eq, Structural)]
pub enum BackingDeviceKind {
    RawBlock,
    Nvme,
    Zram,
}

pub open spec fn is_swappable(s: PageSensitivity) -> bool {
    s == PageSensitivity::Normal
}

pub open spec fn allows_swap_backing(k: BackingDeviceKind) -> bool {
    k != BackingDeviceKind::Zram
}

tokenized_state_machine! {
    ZramNonSwappableProtocol {
        fields {
            #[sharding(constant)]
            pub disksize_pages: nat,
            #[sharding(constant)]
            pub encryption_required: bool,

            // Backing device configuration.
            #[sharding(variable)]
            pub attached_backing: Option<BackingDeviceKind>,
            #[sharding(variable)]
            pub cipher_configured: bool,

            // Active pages residing in RAM slab or backing store, with their
            // classification and encryption status.
            #[sharding(variable)]
            pub ram_sensitivity: Map<nat, PageSensitivity>,
            #[sharding(variable)]
            pub backing_sensitivity: Map<nat, PageSensitivity>,
            #[sharding(variable)]
            pub ram_encrypted: Map<nat, bool>,
            #[sharding(variable)]
            pub backing_encrypted: Map<nat, bool>,

            // Per-page handle generation and discarded/freed generation history.
            #[sharding(variable)]
            pub page_gen: Seq<nat>,
            #[sharding(variable)]
            pub freed_handles: Set<(nat, nat)>,

            // Explicit zeroization tracking for discarded/freed pages:
            // true means the backing buffer for that page contains only zeros.
            #[sharding(variable)]
            pub ram_slot_zeroized: Seq<bool>,
            #[sharding(variable)]
            pub backing_slot_zeroized: Seq<bool>,
        }

        init! {
            initialize(
                disksize_pages: nat,
                encryption_required: bool,
                cipher_configured: bool,
            ) {
                require(disksize_pages > 0);
                init disksize_pages = disksize_pages;
                init encryption_required = encryption_required;
                init attached_backing = None;
                init cipher_configured = cipher_configured;
                init ram_sensitivity = Map::empty();
                init backing_sensitivity = Map::empty();
                init ram_encrypted = Map::empty();
                init backing_encrypted = Map::empty();
                init page_gen = Seq::new(disksize_pages, |_i: int| 1nat);
                init freed_handles = Set::empty();
                init ram_slot_zeroized = Seq::new(disksize_pages, |_i: int| true);
                init backing_slot_zeroized = Seq::new(disksize_pages, |_i: int| true);
            }
        }

        transition! {
            attach_backing(kind: BackingDeviceKind) {
                require(allows_swap_backing(kind));
                require(pre.backing_sensitivity.dom().len() == 0);
                update attached_backing = Some(kind);
            }
        }

        transition! {
            write_page(page: nat, sens: PageSensitivity) {
                require(page < pre.disksize_pages);
                require(is_swappable(sens));
                require(!pre.encryption_required || pre.cipher_configured);
                let enc = pre.cipher_configured;
                let had_backing = pre.backing_sensitivity.contains_key(page);
                let old_gen = pre.page_gen[page as int];
                update ram_sensitivity = pre.ram_sensitivity.insert(page, sens);
                update ram_encrypted = pre.ram_encrypted.insert(page, enc);
                update ram_slot_zeroized = pre.ram_slot_zeroized.update(page as int, false);
                update backing_sensitivity = if had_backing {
                    pre.backing_sensitivity.remove(page)
                } else {
                    pre.backing_sensitivity
                };
                update backing_encrypted = if had_backing {
                    pre.backing_encrypted.remove(page)
                } else {
                    pre.backing_encrypted
                };
                update backing_slot_zeroized = if had_backing {
                    pre.backing_slot_zeroized.update(page as int, true)
                } else {
                    pre.backing_slot_zeroized
                };
                update page_gen = if had_backing {
                    pre.page_gen.update(page as int, old_gen + 1)
                } else {
                    pre.page_gen
                };
                update freed_handles = if had_backing {
                    pre.freed_handles.insert((page, old_gen))
                } else {
                    pre.freed_handles
                };
            }
        }

        transition! {
            writeback_page(page: nat) {
                require(page < pre.disksize_pages);
                require(pre.attached_backing.is_some());
                require(pre.ram_sensitivity.contains_key(page));
                require(pre.ram_encrypted.contains_key(page));
                let sens = pre.ram_sensitivity[page];
                let enc = pre.ram_encrypted[page];
                let old_gen = pre.page_gen[page as int];
                update ram_sensitivity = pre.ram_sensitivity.remove(page);
                update ram_encrypted = pre.ram_encrypted.remove(page);
                update ram_slot_zeroized = pre.ram_slot_zeroized.update(page as int, true);
                update backing_sensitivity = pre.backing_sensitivity.insert(page, sens);
                update backing_encrypted = pre.backing_encrypted.insert(page, enc);
                update backing_slot_zeroized = pre.backing_slot_zeroized.update(page as int, false);
                update page_gen = pre.page_gen.update(page as int, old_gen + 1);
                update freed_handles = pre.freed_handles.insert((page, old_gen));
            }
        }

        transition! {
            discard_page(page: nat) {
                require(page < pre.disksize_pages);
                require(pre.ram_sensitivity.contains_key(page) || pre.backing_sensitivity.contains_key(page));
                let old_gen = pre.page_gen[page as int];
                update ram_sensitivity = pre.ram_sensitivity.remove(page);
                update ram_encrypted = pre.ram_encrypted.remove(page);
                update backing_sensitivity = pre.backing_sensitivity.remove(page);
                update backing_encrypted = pre.backing_encrypted.remove(page);
                update ram_slot_zeroized = pre.ram_slot_zeroized.update(page as int, true);
                update backing_slot_zeroized = pre.backing_slot_zeroized.update(page as int, true);
                update page_gen = pre.page_gen.update(page as int, old_gen + 1);
                update freed_handles = pre.freed_handles.insert((page, old_gen));
            }
        }

        #[invariant]
        pub fn inv_constants(&self) -> bool {
            self.disksize_pages > 0
            && self.page_gen.len() == self.disksize_pages
            && self.ram_slot_zeroized.len() == self.disksize_pages
            && self.backing_slot_zeroized.len() == self.disksize_pages
        }

        #[invariant]
        pub fn inv_anti_stacking(&self) -> bool {
            self.attached_backing != Some(BackingDeviceKind::Zram)
        }

        #[invariant]
        pub fn inv_backing_attached_when_written_back(&self) -> bool {
            self.backing_sensitivity.dom().len() > 0 ==> self.attached_backing.is_some()
        }

        #[invariant]
        pub fn inv_domain_sync(&self) -> bool {
            self.ram_sensitivity.dom() == self.ram_encrypted.dom()
            && self.backing_sensitivity.dom() == self.backing_encrypted.dom()
        }

        #[invariant]
        pub fn inv_non_swappable_isolation(&self) -> bool {
            (forall|p: nat|
                #[trigger] self.ram_sensitivity.contains_key(p) ==>
                    p < self.disksize_pages && self.ram_sensitivity[p] == PageSensitivity::Normal)
            && (forall|p: nat|
                #[trigger] self.backing_sensitivity.contains_key(p) ==>
                    p < self.disksize_pages && self.backing_sensitivity[p] == PageSensitivity::Normal)
        }

        #[invariant]
        pub fn inv_disjoint_locations(&self) -> bool {
            forall|p: nat|
                !(#[trigger] self.ram_sensitivity.contains_key(p)
                    && #[trigger] self.backing_sensitivity.contains_key(p))
        }

        #[invariant]
        pub fn inv_encryption_fail_closed(&self) -> bool {
            self.encryption_required ==> (
                (forall|p: nat| #[trigger] self.ram_encrypted.contains_key(p) ==> self.ram_encrypted[p])
                && (forall|p: nat| #[trigger] self.backing_encrypted.contains_key(p) ==> self.backing_encrypted[p])
            )
        }

        #[invariant]
        pub fn inv_unmapped_slots_zeroized(&self) -> bool {
            (forall|p: nat|
                p < self.disksize_pages ==>
                    (self.ram_sensitivity.contains_key(p) || #[trigger] self.ram_slot_zeroized[p as int]))
            && (forall|p: nat|
                p < self.disksize_pages ==>
                    (self.backing_sensitivity.contains_key(p) || #[trigger] self.backing_slot_zeroized[p as int]))
        }

        #[invariant]
        pub fn inv_freed_generations_strictly_older(&self) -> bool {
            forall|p: nat, g: nat|
                #[trigger] self.freed_handles.contains((p, g)) ==>
                    p < self.disksize_pages && g < self.page_gen[p as int]
        }

        #[inductive(initialize)]
        fn initialize_inductive(
            post: Self,
            disksize_pages: nat,
            encryption_required: bool,
            cipher_configured: bool,
        ) {
            assert(post.backing_sensitivity.dom().len() == 0);
        }

        #[inductive(attach_backing)]
        fn attach_backing_inductive(pre: Self, post: Self, kind: BackingDeviceKind) {
        }

        #[inductive(write_page)]
        fn write_page_inductive(pre: Self, post: Self, page: nat, sens: PageSensitivity) {
        }

        #[inductive(writeback_page)]
        fn writeback_page_inductive(pre: Self, post: Self, page: nat) {
            assert(post.backing_sensitivity.dom() =~= pre.backing_sensitivity.dom().insert(page));
        }

        #[inductive(discard_page)]
        fn discard_page_inductive(pre: Self, post: Self, page: nat) {
            if pre.backing_sensitivity.contains_key(page) {
                assert(post.backing_sensitivity.dom() =~= pre.backing_sensitivity.dom().remove(page));
            } else {
                assert(post.backing_sensitivity.dom() =~= pre.backing_sensitivity.dom());
            }
        }
    }
}

/// Proves non-swappable isolation for all four protected page classes,
/// anti-double-compression (`zram` backing forbidden), encryption fail-closed
/// enforcement, and discard/zeroization non-readability.
pub proof fn theorem_zram_non_swappable_safety(
    s: ZramNonSwappableProtocol::State,
    page: nat,
)
    requires
        s.invariant(),
        page < s.disksize_pages,
    ensures
        // Anti-stacking: zram can never back swap/zram writeback.
        s.attached_backing != Some(BackingDeviceKind::Zram),
        // Non-swappable isolation for all four protected classes.
        s.ram_sensitivity.contains_key(page) ==> (
            s.ram_sensitivity[page] != PageSensitivity::MemfdSecret
            && s.ram_sensitivity[page] != PageSensitivity::Vtl1Private
            && s.ram_sensitivity[page] != PageSensitivity::DmaPinned
            && s.ram_sensitivity[page] != PageSensitivity::HardRtPartition
        ),
        s.backing_sensitivity.contains_key(page) ==> (
            s.backing_sensitivity[page] != PageSensitivity::MemfdSecret
            && s.backing_sensitivity[page] != PageSensitivity::Vtl1Private
            && s.backing_sensitivity[page] != PageSensitivity::DmaPinned
            && s.backing_sensitivity[page] != PageSensitivity::HardRtPartition
        ),
        // Unmapped / discarded pages are zeroized in both RAM and backing store.
        (!s.ram_sensitivity.contains_key(page) && !s.backing_sensitivity.contains_key(page)) ==> (
            s.ram_slot_zeroized[page as int] && s.backing_slot_zeroized[page as int]
        ),
        // Current handle generation is never in freed_handles.
        !s.freed_handles.contains((page, s.page_gen[page as int])),
        // Encryption fail-closed: when required, live pages are always encrypted.
        (s.encryption_required && s.ram_encrypted.contains_key(page)) ==> s.ram_encrypted[page],
        (s.encryption_required && s.backing_encrypted.contains_key(page)) ==> s.backing_encrypted[page],
{
}

} // verus!
