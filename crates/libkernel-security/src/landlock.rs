//! Landlock v1 filesystem policy model, not a syscall availability claim.
//! The caller must pin object identities (never path strings or reusable inode
//! numbers) and supply the resolved target and directory ancestors from the
//! same VFS operation. Cross-directory reparenting is not a v1 grant.

/// EXECUTE through MAKE_SYM, excluding REFER and subsequent ABI extensions.
pub const FS_V1: u64 = (1 << 13) - 1;
/// EXECUTE, WRITE_FILE and READ_FILE.
const FILE_RIGHTS: u64 = 0b111;
/// Linux limit on stacked restriction layers.
pub const MAX_LAYERS: usize = 16;

/// Policy errors, independent of syscall user-copy and descriptor errors.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Unsupported flag, rule type, or access mask.
    Invalid,
    /// No handled or allowed rights (ENOMSG).
    Empty,
    /// Rule storage exhausted.
    Full,
    /// Restriction would exceed the domain depth limit (E2BIG).
    TooDeep,
    /// Unprivileged restriction requires no_new_privs (EPERM).
    Permission,
}

/// Decode the packed 12-byte PATH_BENEATH attribute from a single copy.
/// Resolve the returned signed descriptor before inserting the rule.
pub fn path_beneath(kind: u32, flags: u32, attr: [u8; 12]) -> Result<(u64, i32), Error> {
    if kind != 1 || flags != 0 {
        return Err(Error::Invalid);
    }
    let (rights, fd) = attr.split_at(8);
    let allowed = u64::from_ne_bytes(rights.try_into().unwrap());
    validate(allowed, FS_V1)?;
    Ok((allowed, i32::from_ne_bytes(fd.try_into().unwrap())))
}

fn validate(mask: u64, supported: u64) -> Result<(), Error> {
    if mask == 0 {
        Err(Error::Empty)
    } else if mask & !supported != 0 {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}

/// A pinned object, classified by the VFS, not the user.
#[derive(Clone, PartialEq, Eq)]
pub enum Object<T> {
    /// Grants apply to this object and its descendants.
    Directory(T),
    /// Grants apply only to this object.
    File(T),
}

/// Mutable ruleset with space for N distinct objects.
#[derive(Clone)]
pub struct Ruleset<T, const N: usize> {
    handled: u64,
    rules: [Option<(Object<T>, u64)>; N],
}

impl<T: Eq, const N: usize> Ruleset<T, N> {
    /// Decode the base eight-byte create attribute. No version query here.
    pub fn create(attr: [u8; 8], flags: u32) -> Result<Self, Error> {
        if flags != 0 {
            return Err(Error::Invalid);
        }
        let handled = u64::from_ne_bytes(attr);
        validate(handled, FS_V1)?;
        Ok(Self {
            handled,
            rules: [const { None }; N],
        })
    }

    /// Merge duplicate grants even at capacity. Failure leaves the ruleset intact.
    pub fn add(&mut self, object: Object<T>, allowed: u64) -> Result<(), Error> {
        validate(allowed, self.handled)?;
        if matches!(object, Object::File(_)) && allowed & !FILE_RIGHTS != 0 {
            return Err(Error::Invalid);
        }
        for slot in &mut self.rules {
            match slot {
                Some((existing, rights)) if *existing == object => {
                    *rights |= allowed;
                    return Ok(());
                }
                None => {
                    *slot = Some((object, allowed));
                    return Ok(());
                }
                _ => (),
            }
        }
        Err(Error::Full)
    }

    fn allows(&self, target: &Object<T>, ancestors: &[T], request: u64) -> bool {
        let mut needed = request & self.handled;
        for (object, rights) in self.rules.iter().flatten() {
            if object == target || matches!(object, Object::Directory(id) if ancestors.contains(id))
            {
                needed &= !rights;
            }
        }
        needed == 0
    }
}

/// Immutable snapshots of successive restrictions. Clone for inheritance.
#[derive(Clone)]
pub struct Domain<T, const N: usize> {
    layers: [Option<Ruleset<T, N>>; MAX_LAYERS],
}

impl<T: Eq, const N: usize> Domain<T, N> {
    /// No restrictions installed.
    pub const UNRESTRICTED: Self = Self {
        layers: [const { None }; MAX_LAYERS],
    };

    /// Append an owned snapshot. Only the unprivileged path is modeled.
    pub fn restrict_self(
        &mut self,
        rules: Ruleset<T, N>,
        no_new_privs: bool,
        flags: u32,
    ) -> Result<(), Error> {
        if flags != 0 {
            return Err(Error::Invalid);
        }
        if !no_new_privs {
            return Err(Error::Permission);
        }
        let slot = self
            .layers
            .iter_mut()
            .find(|layer| layer.is_none())
            .ok_or(Error::TooDeep)?;
        *slot = Some(rules);
        Ok(())
    }

    /// Check one nonempty v1 request. Rights may accumulate along a path
    /// within a layer, but each layer must independently grant its handled bits.
    pub fn allows(&self, target: &Object<T>, ancestors: &[T], request: u64) -> bool {
        if validate(request, FS_V1).is_err() {
            return false;
        }
        // restrict_self only appends. No layer can follow the first empty slot.
        for slot in &self.layers {
            let Some(layer) = slot else { break };
            if !layer.allows(target, ancestors, request) {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Object::{Directory, File};
    type Rules = Ruleset<u8, 2>;

    #[test]
    fn packed_abi_and_masks() {
        let mut bytes = [0; 12];
        bytes[8..].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(path_beneath(1, 0, bytes), Err(Error::Empty));
        bytes[..8].copy_from_slice(&4u64.to_ne_bytes());
        assert_eq!(path_beneath(1, 0, bytes), Ok((4, -1)));
        assert_eq!(path_beneath(2, 0, bytes), Err(Error::Invalid));
        assert_eq!(path_beneath(1, 1, bytes), Err(Error::Invalid));
        assert_eq!(Rules::create([0; 8], 0).err(), Some(Error::Empty));
        assert_eq!(
            Rules::create((FS_V1 + 1).to_ne_bytes(), 0).err(),
            Some(Error::Invalid)
        );
        assert_eq!(
            Rules::create(FS_V1.to_ne_bytes(), 1).err(),
            Some(Error::Invalid)
        );
    }

    #[test]
    fn grants_union_only_within_a_snapshot() {
        let mut rules = Rules::create(15u64.to_ne_bytes(), 0).unwrap();
        assert_eq!(rules.add(File(2), 8), Err(Error::Invalid));
        assert_eq!(rules.add(Directory(1), 16), Err(Error::Invalid));
        rules.add(Directory(1), 4).unwrap();
        rules.add(File(2), 2).unwrap();
        assert_eq!(rules.add(File(3), 1), Err(Error::Full));
        let mut domain = Domain::UNRESTRICTED;
        domain.restrict_self(rules.clone(), true, 0).unwrap();
        rules.add(File(2), 1).unwrap();
        assert!(!domain.allows(&File(2), &[1], 1));
        assert!(domain.allows(&File(2), &[1], 6));
        assert!(!domain.allows(&File(2), &[3], 6));
        assert!(!domain.allows(&File(3), &[2, 1], 2));
        assert!(domain.allows(&Directory(1), &[], 4));
        let mut child = domain.clone();
        child
            .restrict_self(Rules::create(4u64.to_ne_bytes(), 0).unwrap(), true, 0)
            .unwrap();
        assert!(!child.allows(&File(2), &[1], 6));
        assert!(child.allows(&File(2), &[1], 2));
        assert!(domain.allows(&File(2), &[1], 6));
    }

    #[test]
    fn failed_install_does_not_replace_a_layer() {
        let mut domain = Domain::UNRESTRICTED;
        let rules = Rules::create(4u64.to_ne_bytes(), 0).unwrap();
        assert_eq!(
            domain.restrict_self(rules.clone(), false, 0),
            Err(Error::Permission)
        );
        assert_eq!(
            domain.restrict_self(rules.clone(), true, 1),
            Err(Error::Invalid)
        );
        assert!(domain.allows(&File(1), &[], 4));
        for _ in 0..MAX_LAYERS {
            domain.restrict_self(rules.clone(), true, 0).unwrap();
        }
        assert_eq!(domain.restrict_self(rules, true, 0), Err(Error::TooDeep));
        assert!(!domain.allows(&File(1), &[], 4));
        assert!(!domain.allows(&File(1), &[], FS_V1 + 1));
    }

    #[cfg(not(miri))]
    proptest::proptest! {
        #[test]
        fn stacking_matches_denied_bit_union(layers in proptest::collection::vec((1..=FS_V1, 0..=FS_V1), 1..=MAX_LAYERS), request in 1..=FS_V1) {
            let mut domain = Domain::<u8, 1>::UNRESTRICTED;
            let mut denied = 0;
            for (handled, grant) in layers {
                let mut rules = Ruleset::create(handled.to_ne_bytes(), 0).unwrap();
                if handled & grant != 0 {
                    rules.add(Directory(1), grant & handled).unwrap();
                }
                domain.restrict_self(rules, true, 0).unwrap();
                denied |= handled & !grant;
                proptest::prop_assert_eq!(domain.allows(&Directory(2), &[1], request), request & denied == 0);
            }
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(18)]
fn landlock_stacking_never_restores_access() {
    let mut domain = Domain::<u8, 1>::UNRESTRICTED;
    let request = kani::any();
    let mut prior = true;
    for _ in 0..2 {
        let handled = kani::any::<u64>() & FS_V1;
        kani::assume(handled != 0);
        let mut rules = Ruleset::create(handled.to_ne_bytes(), 0).unwrap();
        let grant = kani::any::<u64>() & handled;
        if grant != 0 {
            rules.add(Object::Directory(1), grant).unwrap();
        }
        domain.restrict_self(rules, true, 0).unwrap();
        let allowed = domain.allows(&Object::Directory(2), &[1], request);
        assert!(!allowed || prior);
        prior = allowed;
    }
}
