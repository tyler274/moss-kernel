//! Pure-safe `/proc` root directory entry classification and constants.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Default POSIX permission mode for `/proc` root (`0o555`).
pub const PROC_ROOT_MODE: u16 = 0o555;

/// Static non-PID entries exposed under `/proc/`.
pub const PROC_STATIC_ENTRIES: &[&str] = &[
    "self",
    "thread-self",
    "stat",
    "meminfo",
    "cmdline",
    "kmsg",
    "kdebug",
    "kallsyms",
    "moss_trace",
    "moss_perf",
    "moss_wire",
    "driver",
];

/// Classified `/proc/<name>` root lookup target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcRootEntry {
    /// `/proc/self` symlink/directory.
    Self_,
    /// `/proc/thread-self`.
    ThreadSelf,
    /// `/proc/stat`.
    Stat,
    /// `/proc/meminfo`.
    Meminfo,
    /// `/proc/cmdline`.
    Cmdline,
    /// `/proc/kmsg`.
    Kmsg,
    /// `/proc/kdebug`.
    Kdebug,
    /// `/proc/kallsyms`.
    Kallsyms,
    /// `/proc/moss_trace`.
    MossTrace,
    /// `/proc/moss_perf`.
    MossPerf,
    /// `/proc/moss_wire`.
    MossWire,
    /// `/proc/driver`.
    Driver,
    /// Numeric PID directory (`/proc/<pid>`).
    Pid(i32),
}

/// Classifies a `/proc` root lookup `name` into a [`ProcRootEntry`].
/// Returns `None` if `name` is neither a known static entry nor a valid `i32` PID.
#[must_use]
pub fn parse_proc_root_entry(name: &str) -> Option<ProcRootEntry> {
    parse_proc_root_entry_bytes(name.as_bytes())
}

/// Byte-slice variant of [`parse_proc_root_entry`].
#[must_use]
pub fn parse_proc_root_entry_bytes(name: &[u8]) -> Option<ProcRootEntry> {
    Some(match name {
        b"self" => ProcRootEntry::Self_,
        b"thread-self" => ProcRootEntry::ThreadSelf,
        b"stat" => ProcRootEntry::Stat,
        b"meminfo" => ProcRootEntry::Meminfo,
        b"cmdline" => ProcRootEntry::Cmdline,
        b"kmsg" => ProcRootEntry::Kmsg,
        b"kdebug" => ProcRootEntry::Kdebug,
        b"kallsyms" => ProcRootEntry::Kallsyms,
        b"moss_trace" => ProcRootEntry::MossTrace,
        b"moss_perf" => ProcRootEntry::MossPerf,
        b"moss_wire" => ProcRootEntry::MossWire,
        b"driver" => ProcRootEntry::Driver,
        other => ProcRootEntry::Pid(parse_ascii_pid(other)?),
    })
}

fn parse_ascii_pid(bytes: &[u8]) -> Option<i32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: i32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(i32::from(b - b'0'))?;
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_static_entry() {
        for &name in PROC_STATIC_ENTRIES {
            let entry = parse_proc_root_entry(name);
            assert!(entry.is_some(), "missing entry for {name}");
            assert!(!matches!(entry, Some(ProcRootEntry::Pid(_))));
        }
    }

    #[test]
    fn parses_numeric_pids() {
        assert_eq!(parse_proc_root_entry("1"), Some(ProcRootEntry::Pid(1)));
        assert_eq!(parse_proc_root_entry("420"), Some(ProcRootEntry::Pid(420)));
    }

    #[test]
    fn rejects_unknown_names() {
        assert_eq!(parse_proc_root_entry(""), None);
        assert_eq!(parse_proc_root_entry("cpuinfo"), None);
        assert_eq!(parse_proc_root_entry("12abc"), None);
        assert_eq!(parse_proc_root_entry("9999999999999"), None);
    }

    #[test]
    fn root_mode_is_read_execute() {
        assert_eq!(PROC_ROOT_MODE, 0o555);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_pid_round_trip_two_digits() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        if (b'0'..=b'9').contains(&b0) && (b'0'..=b'9').contains(&b1) {
            let buf = [b0, b1];
            let expected = i32::from(b0 - b'0') * 10 + i32::from(b1 - b'0');
            assert_eq!(
                parse_proc_root_entry_bytes(&buf),
                Some(ProcRootEntry::Pid(expected))
            );
        }
    }
}
