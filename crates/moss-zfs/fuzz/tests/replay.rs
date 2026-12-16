//! Deterministic crash/regression replay sweep for all `moss-zfs` parser fuzz targets.
//!
//! Replays every checked-in corpus seed plus systematic truncations and single-byte
//! bit flips through `fuzz_xdr_nvlist`, `fuzz_blkptr_gang`, `fuzz_compress_codecs`,
//! `fuzz_zap_sa`, `fuzz_spacemap_sm1_sm2`, and `fuzz_raidz_reconstruct`, asserting
//! zero panics across all mutations.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use moss_zfs_fuzz::{
    fuzz_blkptr_gang, fuzz_compress_codecs, fuzz_raidz_reconstruct, fuzz_spacemap_sm1_sm2,
    fuzz_xdr_nvlist, fuzz_zap_sa,
};

fn corpus_dir(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target)
}

fn collect_seeds(target: &str) -> Vec<(PathBuf, Vec<u8>)> {
    let dir = corpus_dir(target);
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read corpus {}: {e}", dir.display()))
        .map(|res| res.expect("read_dir entry").path())
        .filter(|p| p.is_file())
        .collect();
    paths.sort();
    assert!(
        !paths.is_empty(),
        "fuzz target `{target}` must have at least one checked-in seed in {}",
        dir.display()
    );
    paths
        .into_iter()
        .map(|p| {
            let bytes = fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
            (p, bytes)
        })
        .collect()
}

fn replay_target(target: &str, f: fn(&[u8])) {
    let seeds = collect_seeds(target);
    for (_path, data) in seeds {
        // Exact seed
        f(&data);

        // Deterministic truncations
        for cut in [
            0usize,
            1,
            7,
            16,
            64,
            127,
            128,
            511,
            512,
            1024,
            data.len() / 2,
        ] {
            if cut <= data.len() {
                f(&data[..cut]);
            }
        }

        // Deterministic single-byte 0xFF bit-flip sweep (stride 13 up to 4096 bytes)
        let mut flipped = data.clone();
        let limit = flipped.len().min(4096);
        let mut idx = 0usize;
        while idx < limit {
            flipped[idx] ^= 0xFF;
            f(&flipped);
            flipped[idx] ^= 0xFF;
            idx += 13;
        }
    }
}

#[test]
fn replay_xdr_nvlist() {
    replay_target("xdr_nvlist", fuzz_xdr_nvlist);
}

#[test]
fn replay_blkptr_gang() {
    replay_target("blkptr_gang", fuzz_blkptr_gang);
}

#[test]
fn replay_compress_codecs() {
    replay_target("compress_codecs", fuzz_compress_codecs);
}

#[test]
fn replay_zap_sa() {
    replay_target("zap_sa", fuzz_zap_sa);
}

#[test]
fn replay_spacemap_sm1_sm2() {
    replay_target("spacemap_sm1_sm2", fuzz_spacemap_sm1_sm2);
}

#[test]
fn replay_raidz_reconstruct() {
    replay_target("raidz_reconstruct", fuzz_raidz_reconstruct);
}
