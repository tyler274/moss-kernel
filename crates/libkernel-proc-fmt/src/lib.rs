//! Pure-safe `/proc/<pid>/*` file-kind parsing, text formatting, and user
//! namespace `uid_map`/`gid_map`/`setgroups` validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{format, string::String};
use core::str::FromStr;

/// Supported `/proc/<pid>/<name>` entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskFileType {
    /// `/proc/<pid>/status`.
    Status,
    /// `/proc/<pid>/comm`.
    Comm,
    /// `/proc/<pid>/cwd`.
    Cwd,
    /// `/proc/<pid>/root`.
    Root,
    /// `/proc/<pid>/state`.
    State,
    /// `/proc/<pid>/stat`.
    Stat,
    /// `/proc/<pid>/maps`.
    Maps,
    /// `/proc/<pid>/exe`.
    Exe,
    /// `/proc/<pid>/cgroup`.
    Cgroup,
    /// `/proc/<pid>/setgroups`.
    Setgroups,
    /// `/proc/<pid>/uid_map`.
    UidMap,
    /// `/proc/<pid>/gid_map`.
    GidMap,
}

impl TaskFileType {
    /// Returns the POSIX permission mode bits (`0o644` for writable userns files).
    #[must_use]
    pub const fn mode_bits(self) -> u16 {
        match self {
            Self::Setgroups | Self::UidMap | Self::GidMap => 0o644,
            _ => 0o444,
        }
    }

    /// Returns whether this entry is exposed as a symbolic link.
    #[must_use]
    pub const fn is_symlink(self) -> bool {
        matches!(self, Self::Cwd | Self::Root | Self::Exe)
    }
}

impl FromStr for TaskFileType {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "status" => Ok(Self::Status),
            "comm" => Ok(Self::Comm),
            "state" => Ok(Self::State),
            "stat" => Ok(Self::Stat),
            "cwd" => Ok(Self::Cwd),
            "root" => Ok(Self::Root),
            "maps" => Ok(Self::Maps),
            "exe" => Ok(Self::Exe),
            "cgroup" => Ok(Self::Cgroup),
            "setgroups" => Ok(Self::Setgroups),
            "uid_map" => Ok(Self::UidMap),
            "gid_map" => Ok(Self::GidMap),
            _ => Err(()),
        }
    }
}

/// Errors produced when parsing `setgroups` / `uid_map` / `gid_map` writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcMapError {
    /// Malformed syntax, zero count, invalid id, or arithmetic overflow.
    InvalidValue,
    /// Write disallowed by current user-namespace state.
    NotPermitted,
}

/// Parsed single-line user-namespace ID mapping `(inside, outside, count)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdMapEntry {
    /// Starting ID inside the user namespace.
    pub inside: u32,
    /// Starting ID in the parent/host namespace.
    pub outside: u32,
    /// Length of the mapped ID range (`> 0`).
    pub count: u32,
}

/// Parses and validates a `setgroups` write (`"deny"` or `"allow"`).
pub fn parse_setgroups(text: &str) -> Result<bool, ProcMapError> {
    match text.trim() {
        "deny" => Ok(true),
        "allow" => Ok(false),
        _ => Err(ProcMapError::InvalidValue),
    }
}

/// Parses and validates a single `uid_map` / `gid_map` range line.
pub fn parse_id_map(text: &str) -> Result<IdMapEntry, ProcMapError> {
    let mut parts = text.split_whitespace();
    let inside: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(ProcMapError::InvalidValue)?;
    let outside: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(ProcMapError::InvalidValue)?;
    let count: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(ProcMapError::InvalidValue)?;
    if count == 0
        || inside == u32::MAX
        || outside == u32::MAX
        || inside.checked_add(count).is_none()
        || outside.checked_add(count).is_none()
        || parts.next().is_some()
    {
        return Err(ProcMapError::InvalidValue);
    }
    Ok(IdMapEntry {
        inside,
        outside,
        count,
    })
}

/// Formats a `/proc/<pid>/uid_map` or `gid_map` line.
#[must_use]
pub fn format_id_map(entry: Option<(u32, u32, u32)>) -> String {
    if let Some((ins, out, cnt)) = entry {
        format!("{ins:10} {out:10} {cnt:10}\n")
    } else {
        String::from("         0          0 4294967295\n")
    }
}

/// Formats `/proc/<pid>/status`.
#[must_use]
pub fn format_status(
    name: &str,
    state: &str,
    tgid: u32,
    fd_size: usize,
    pid: u32,
    threads: usize,
) -> String {
    format!(
        "Name:\t{name}\nState:\t{state}\nTgid:\t{tgid}\nFDSize:\t{fd_size}\nPid:\t{pid}\nThreads:\t{threads}\n"
    )
}

/// Snapshot of VMA fields formatted for `/proc/<pid>/maps`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapsVmaRow<'a> {
    /// Start virtual address.
    pub start: usize,
    /// End virtual address.
    pub end: usize,
    /// Readable flag.
    pub read: bool,
    /// Writable flag.
    pub write: bool,
    /// Executable flag.
    pub execute: bool,
    /// Shared (`s`) vs private (`p`).
    pub shared: bool,
    /// Backing file offset.
    pub file_offset: u64,
    /// Display name (path or `[stack]`, etc.).
    pub name: &'a str,
}

/// Appends one formatted `/proc/<pid>/maps` line to `out`.
pub fn push_maps_line(out: &mut String, row: &MapsVmaRow<'_>) {
    let r = if row.read { 'r' } else { '-' };
    let w = if row.write { 'w' } else { '-' };
    let x = if row.execute { 'x' } else { '-' };
    let s = if row.shared { 's' } else { 'p' };
    out.push_str(&format!(
        "{:x}-{:x} {r}{w}{x}{s} {:010x}                    {}\n",
        row.start, row.end, row.file_offset, row.name
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_file_type_parsing_and_modes() {
        assert_eq!("status".parse(), Ok(TaskFileType::Status));
        assert_eq!("uid_map".parse(), Ok(TaskFileType::UidMap));
        assert_eq!("bogus".parse::<TaskFileType>(), Err(()));
        assert_eq!(TaskFileType::UidMap.mode_bits(), 0o644);
        assert_eq!(TaskFileType::Status.mode_bits(), 0o444);
        assert!(TaskFileType::Exe.is_symlink());
        assert!(!TaskFileType::Maps.is_symlink());
    }

    #[test]
    fn setgroups_and_id_map_validation_and_formatting() {
        assert_eq!(parse_setgroups("deny\n"), Ok(true));
        assert_eq!(parse_setgroups(" allow "), Ok(false));
        assert_eq!(parse_setgroups("maybe"), Err(ProcMapError::InvalidValue));

        assert_eq!(
            parse_id_map("0 1000 1\n"),
            Ok(IdMapEntry {
                inside: 0,
                outside: 1000,
                count: 1
            })
        );
        assert_eq!(parse_id_map("0 1000 0"), Err(ProcMapError::InvalidValue));
        assert_eq!(
            parse_id_map("4294967295 0 1"),
            Err(ProcMapError::InvalidValue)
        );
        assert_eq!(
            parse_id_map("10 20 4294967290"),
            Err(ProcMapError::InvalidValue)
        );
        assert_eq!(format_id_map(None), "         0          0 4294967295\n");
        assert_eq!(
            format_id_map(Some((0, 1000, 1))),
            "         0       1000          1\n"
        );
    }

    #[test]
    fn status_and_maps_formatting() {
        let s = format_status("init", "R", 1, 4, 1, 1);
        assert!(s.contains("Name:\tinit\n"));
        assert!(s.contains("Threads:\t1\n"));
        let mut m = String::new();
        push_maps_line(
            &mut m,
            &MapsVmaRow {
                start: 0x4000,
                end: 0x5000,
                read: true,
                write: false,
                execute: true,
                shared: false,
                file_offset: 0,
                name: "[text]",
            },
        );
        assert_eq!(m, "4000-5000 r-xp 0000000000                    [text]\n");
    }
}
