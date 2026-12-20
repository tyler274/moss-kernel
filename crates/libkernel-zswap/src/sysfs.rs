//! Pure-safe `#![no_std]` `/sys/block/zram0/` attribute renderers and parsers.
//!
//! Mirrors Linux sysfs text formats for:
//! - `disksize`: trimmed unsigned decimal byte count (`PAGE_SIZE`-aligned, `> 0`)
//! - `comp_algorithm`: bracket-selected space-separated codec list
//!   (e.g. `"rle-same [lz4] zstd-light\n"`)
//! - `mm_stat`: 9 space-separated unsigned decimal fields matching Linux's
//!   `orig_data_size compr_data_size mem_used_total mem_limit mem_used_max
//!   same_pages pages_compacted huge_pages huge_pages_since`
//! - `mem_limit`: trimmed unsigned decimal byte limit (`0` allowed for
//!   `same_filled`-only pools)
//! - `reset`: `"1"` trigger
//! - `initstate`: `"1\n"` when configured, `"0\n"` otherwise
//!
//! Kept strictly `#![forbid(unsafe_code)]` and decoupled from `libkernel-fs-sys`
//! so `/sys/block/zram0` mount wiring can attach these hooks cleanly.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::PAGE_SIZE;
use crate::codecs::CodecKind;
use crate::uapi::ZramStatsSnapshot;
use crate::zram::ZramError;

/// Canonical ordered list of codecs advertised via `/sys/block/zram0/comp_algorithm`.
pub const ADVERTISED_COMP_ALGORITHMS: [CodecKind; 3] =
    [CodecKind::RleSame, CodecKind::Lz4, CodecKind::Zstd];

/// Structured representation of `/sys/block/zram0/mm_stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramMmStat {
    /// Uncompressed logical size of currently stored pages (`mapped_pages * PAGE_SIZE`).
    pub orig_data_size: u64,
    /// Compressed (or raw fallback) payload bytes across live entries (`0` for `same_filled`).
    pub compr_data_size: u64,
    /// Total RAM slab bytes currently allocated (including allocator overhead).
    pub mem_used_total: u64,
    /// Configured RAM slab byte limit.
    pub mem_limit: u64,
    /// Peak RAM bytes observed (`slab_peak_pages * PAGE_SIZE`).
    pub mem_used_max: u64,
    /// Number of currently mapped `same_filled` pages.
    pub same_pages: u64,
    /// Number of compacted pages (currently `0` until compaction exposes a counter).
    pub pages_compacted: u64,
    /// Number of currently mapped incompressible (`raw`) pages.
    pub huge_pages: u64,
    /// High-water / cumulative incompressible count (`incompressible_pages` snapshot).
    pub huge_pages_since: u64,
}

impl ZramMmStat {
    /// Builds an [`ZramMmStat`] from a [`ZramStatsSnapshot`] and live compressed
    /// payload byte total.
    #[must_use]
    pub const fn from_snapshot(snap: &ZramStatsSnapshot, compr_data_size: u64) -> Self {
        let orig_data_size = snap.mapped_pages.saturating_mul(PAGE_SIZE as u64);
        let mem_used_max = snap.slab_peak_pages.saturating_mul(PAGE_SIZE as u64);
        Self {
            orig_data_size,
            compr_data_size,
            mem_used_total: snap.slab_allocated_bytes,
            mem_limit: snap.mem_limit_bytes,
            mem_used_max,
            same_pages: snap.same_filled_pages,
            pages_compacted: 0,
            huge_pages: snap.incompressible_pages,
            huge_pages_since: snap.incompressible_pages,
        }
    }

    /// Renders Linux `/sys/block/zram0/mm_stat` format (9 space-separated decimals + newline).
    #[must_use]
    pub fn render(&self) -> String {
        format!(
            "{} {} {} {} {} {} {} {} {}\n",
            self.orig_data_size,
            self.compr_data_size,
            self.mem_used_total,
            self.mem_limit,
            self.mem_used_max,
            self.same_pages,
            self.pages_compacted,
            self.huge_pages,
            self.huge_pages_since,
        )
    }

    /// Parses a Linux `/sys/block/zram0/mm_stat` line back into [`ZramMmStat`].
    pub fn parse(raw: &str) -> Result<Self, ZramError> {
        let fields: Vec<&str> = raw.split_whitespace().collect();
        if fields.len() != 9 {
            return Err(ZramError::InvalidConfig);
        }
        let parse_u64 = |s: &str| -> Result<u64, ZramError> { parse_decimal_u64(s) };
        Ok(Self {
            orig_data_size: parse_u64(fields[0])?,
            compr_data_size: parse_u64(fields[1])?,
            mem_used_total: parse_u64(fields[2])?,
            mem_limit: parse_u64(fields[3])?,
            mem_used_max: parse_u64(fields[4])?,
            same_pages: parse_u64(fields[5])?,
            pages_compacted: parse_u64(fields[6])?,
            huge_pages: parse_u64(fields[7])?,
            huge_pages_since: parse_u64(fields[8])?,
        })
    }
}

fn parse_decimal_u64(raw: &str) -> Result<u64, ZramError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ZramError::InvalidConfig);
    }
    trimmed.parse::<u64>().map_err(|_| ZramError::InvalidConfig)
}

/// Renders `/sys/block/zram0/disksize` as decimal bytes followed by `\n`.
#[must_use]
pub fn render_disksize_attr(disksize_bytes: u64) -> String {
    format!("{disksize_bytes}\n")
}

/// Parses `/sys/block/zram0/disksize` (strict decimal bytes, `> 0`, `PAGE_SIZE`-aligned).
pub fn parse_disksize_attr(raw: &str) -> Result<u64, ZramError> {
    let bytes = parse_decimal_u64(raw)?;
    if bytes == 0 || !bytes.is_multiple_of(PAGE_SIZE as u64) {
        return Err(ZramError::InvalidConfig);
    }
    Ok(bytes)
}

/// Renders `/sys/block/zram0/comp_algorithm` with the active codec in brackets.
#[must_use]
pub fn render_comp_algorithm_attr(active: CodecKind) -> String {
    let mut out = String::new();
    for (idx, kind) in ADVERTISED_COMP_ALGORITHMS.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        if *kind == active {
            out.push('[');
            out.push_str(kind.as_str());
            out.push(']');
        } else {
            out.push_str(kind.as_str());
        }
    }
    out.push('\n');
    out
}

/// Parses `/sys/block/zram0/comp_algorithm` accepting canonical names and short aliases.
pub fn parse_comp_algorithm_attr(raw: &str) -> Result<CodecKind, ZramError> {
    match raw.trim() {
        "rle-same" | "rle" => Ok(CodecKind::RleSame),
        "lz4" => Ok(CodecKind::Lz4),
        "zstd-light" | "zstd" => Ok(CodecKind::Zstd),
        _ => Err(ZramError::InvalidConfig),
    }
}

/// Renders `/sys/block/zram0/mem_limit` as decimal bytes followed by `\n`.
#[must_use]
pub fn render_mem_limit_attr(mem_limit_bytes: u64) -> String {
    format!("{mem_limit_bytes}\n")
}

/// Parses `/sys/block/zram0/mem_limit` as strict decimal bytes (`0` permitted).
pub fn parse_mem_limit_attr(raw: &str) -> Result<u64, ZramError> {
    parse_decimal_u64(raw)
}

/// Parses `/sys/block/zram0/reset` (accepts `"1"` / `"1\n"` only).
pub fn parse_reset_attr(raw: &str) -> Result<(), ZramError> {
    if raw.trim() == "1" {
        Ok(())
    } else {
        Err(ZramError::InvalidConfig)
    }
}

/// Renders `/sys/block/zram0/initstate` (`"1\n"` when disksize > 0, else `"0\n"`).
#[must_use]
pub fn render_initstate_attr(disksize_bytes: u64) -> &'static str {
    if disksize_bytes > 0 { "1\n" } else { "0\n" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disksize_and_mem_limit_roundtrip_and_reject_bad_inputs() {
        assert_eq!(render_disksize_attr(16 * 1024 * 1024), "16777216\n");
        assert_eq!(parse_disksize_attr("16777216\n"), Ok(16 * 1024 * 1024));
        assert_eq!(parse_disksize_attr("  4096 \n"), Ok(4096));
        for bad in [
            "",
            "0",
            "512",
            "-4096",
            "+4096",
            "16M",
            "abc",
            "9999999999999999999999999",
        ] {
            assert_eq!(
                parse_disksize_attr(bad),
                Err(ZramError::InvalidConfig),
                "bad={bad}"
            );
        }

        assert_eq!(render_mem_limit_attr(0), "0\n");
        assert_eq!(parse_mem_limit_attr("0\n"), Ok(0));
        assert_eq!(parse_mem_limit_attr("4194304"), Ok(4 * 1024 * 1024));
        assert_eq!(parse_mem_limit_attr("-1"), Err(ZramError::InvalidConfig));
        assert_eq!(parse_reset_attr("1\n"), Ok(()));
        assert_eq!(parse_reset_attr("0\n"), Err(ZramError::InvalidConfig));
        assert_eq!(render_initstate_attr(4096), "1\n");
        assert_eq!(render_initstate_attr(0), "0\n");
    }

    #[test]
    fn comp_algorithm_render_and_parse() {
        assert_eq!(
            render_comp_algorithm_attr(CodecKind::RleSame),
            "[rle-same] lz4 zstd-light\n"
        );
        assert_eq!(
            render_comp_algorithm_attr(CodecKind::Lz4),
            "rle-same [lz4] zstd-light\n"
        );
        assert_eq!(
            render_comp_algorithm_attr(CodecKind::Zstd),
            "rle-same lz4 [zstd-light]\n"
        );
        assert_eq!(
            parse_comp_algorithm_attr("rle-same\n"),
            Ok(CodecKind::RleSame)
        );
        assert_eq!(parse_comp_algorithm_attr("rle"), Ok(CodecKind::RleSame));
        assert_eq!(parse_comp_algorithm_attr("lz4\n"), Ok(CodecKind::Lz4));
        assert_eq!(
            parse_comp_algorithm_attr("zstd-light\n"),
            Ok(CodecKind::Zstd)
        );
        assert_eq!(parse_comp_algorithm_attr("zstd"), Ok(CodecKind::Zstd));
        assert_eq!(
            parse_comp_algorithm_attr("deflate"),
            Err(ZramError::InvalidConfig)
        );
    }

    #[test]
    fn mm_stat_render_and_parse_roundtrip() {
        let stat = ZramMmStat {
            orig_data_size: 16384,
            compr_data_size: 1024,
            mem_used_total: 4096,
            mem_limit: 4 * 1024 * 1024,
            mem_used_max: 8192,
            same_pages: 2,
            pages_compacted: 0,
            huge_pages: 1,
            huge_pages_since: 1,
        };
        let rendered = stat.render();
        assert_eq!(rendered, "16384 1024 4096 4194304 8192 2 0 1 1\n");
        assert_eq!(ZramMmStat::parse(&rendered), Ok(stat));
        assert_eq!(ZramMmStat::parse("1 2 3"), Err(ZramError::InvalidConfig));
        assert_eq!(
            ZramMmStat::parse("1 2 3 4 5 6 7 8 bad"),
            Err(ZramError::InvalidConfig)
        );
    }
}
