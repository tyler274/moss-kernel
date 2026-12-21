//! Differential OpenZFS 2.4.5 oracle and invariant tests for `moss-zfs-cli`'s `zdb` applet.

use std::path::PathBuf;
use std::process::Command;

use moss_zfs::{ExtentTree, MetaslabState};
use moss_zfs_cli::dispatch;
use moss_zfs_cli::zdb::{parse_raw_read_spec, verify_metaslab_invariants};

use moss_zfs as zfs_root;
#[path = "../../moss-zfs/tests/common/mod.rs"]
mod common;

fn oracle_dir() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("MOSS_ZFS_ORACLE_DIR") {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return Some(pb);
        }
    }
    let default = PathBuf::from("/tmp/curie-zfs-oracle-fixtures");
    if default.is_dir() {
        Some(default)
    } else {
        None
    }
}

fn run_cli(args: &[&str]) -> Result<String, String> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    match dispatch(&owned, &mut out, &mut err) {
        Ok(()) => Ok(String::from_utf8_lossy(&out).into_owned()),
        Err(_) => Err(String::from_utf8_lossy(&err).into_owned()),
    }
}

#[test]
fn metaslab_verifier_enforces_bounds_disjointness_and_conservation() {
    let mut alloc = ExtentTree::default();
    alloc.add(0x1000, 0x2000).unwrap();
    let mut free = ExtentTree::default();
    free.add(0x0000, 0x1000).unwrap();
    free.add(0x3000, 0x5000).unwrap();
    let clean = MetaslabState {
        id: 0,
        start: 0,
        size: 0x8000,
        sm_object: 10,
        sm_phys: None,
        allocated: alloc.clone(),
        free: free.clone(),
    };
    assert_eq!(
        verify_metaslab_invariants(&clean, 0x10000, true),
        Ok((0x2000, 0x6000))
    );

    // Out of vdev asize bounds.
    assert!(verify_metaslab_invariants(&clean, 0x4000, true).is_err());

    // Overlapping free & allocated extent.
    let mut overlap_free = ExtentTree::default();
    overlap_free.add(0x0000, 0x1500).unwrap();
    overlap_free.add(0x3000, 0x5000).unwrap();
    let bad_overlap = MetaslabState {
        free: overlap_free,
        ..clean.clone()
    };
    assert!(verify_metaslab_invariants(&bad_overlap, 0x10000, true).is_err());

    // Broken conservation (missing byte range).
    let mut short_free = ExtentTree::default();
    short_free.add(0x3000, 0x5000).unwrap();
    let bad_sum = MetaslabState {
        free: short_free,
        ..clean.clone()
    };
    assert!(verify_metaslab_invariants(&bad_sum, 0x10000, true).is_err());

    // Header smp_alloc mismatch (checked when no log space maps are active).
    let bad_phys = MetaslabState {
        sm_phys: Some(moss_zfs::SpaceMapPhys {
            smp_object: 10,
            smp_length: 16,
            smp_alloc: 0x1000,
            smp_pad: [0; 5],
            smp_histogram: [0; 32],
            raw_len: 320,
        }),
        ..clean
    };
    assert!(verify_metaslab_invariants(&bad_phys, 0x10000, true).is_err());
    assert_eq!(
        verify_metaslab_invariants(&bad_phys, 0x10000, false),
        Ok((0x2000, 0x6000))
    );
}

#[test]
fn raw_read_spec_validation_and_bounds() {
    let ok = parse_raw_read_spec("0:0x100:256:d").unwrap();
    assert_eq!(ok.vdev_index, 0);
    assert_eq!(ok.offset, 0x100);
    assert_eq!(ok.size, 256);
    assert!(ok.dump_hex && !ok.raw_bytes);

    let raw = parse_raw_read_spec("1:0:64:r").unwrap();
    assert!(raw.raw_bytes && !raw.dump_hex);

    assert!(parse_raw_read_spec("0:0").is_err());
    assert!(parse_raw_read_spec("0:0:0").is_err());
    assert!(parse_raw_read_spec("0:0:999999999").is_err());
    assert!(parse_raw_read_spec("0:18446744073709551615:16").is_err());
}

#[test]
fn zdb_flags_matrix_on_synthetic_pool() {
    let img = std::env::temp_dir().join(format!("moss-zdb-parity-{}.img", std::process::id()));
    std::fs::write(&img, common::build_minimal_synthetic_pool()).unwrap();
    let p = img.to_str().unwrap();

    // -y reports honest skip on label-only synthetic pool lacking metaslab_array.
    let y_out = run_cli(&["zdb", "-y", p]).unwrap();
    assert!(y_out.contains("metaslab_verify:"), "got: {y_out}");

    // -D reports real MOS DDT state (none present on minimal pool).
    let d_out = run_cli(&["zdb", "-D", p]).unwrap();
    assert!(
        d_out.contains("no dedup tables present"),
        "expected honest DDT absence, got: {d_out}"
    );

    // -G reports honest on-disk absence.
    let g_out = run_cli(&["zdb", "-G", p]).unwrap();
    assert!(g_out.contains("ZFS_DBGMSG"), "got: {g_out}");

    // -R reads exact raw bytes and rejects out-of-bounds.
    let r_out = run_cli(&["zdb", "-R", "0:0:16:d", p]).unwrap();
    assert!(r_out.contains("00000000:"), "got: {r_out}");
    assert!(run_cli(&["zdb", "-R", "0:999999999999:16:d", p]).is_err());

    // -A, -Y, -e, -L, -U, -X, -S accepted cleanly.
    let flags_out = run_cli(&[
        "zdb",
        "-A",
        "-Y",
        "-e",
        "-L",
        "-X",
        "-U",
        "/dev/null",
        "-u",
        p,
    ])
    .unwrap();
    assert!(flags_out.contains("Uberblock["), "got: {flags_out}");

    let _ = std::fs::remove_file(&img);
}

#[test]
fn zdb_oracle_parity_against_host_openzfs_2_4_5() {
    let Some(dir) = oracle_dir() else {
        eprintln!("skipping live OpenZFS oracle test: no fixture directory");
        return;
    };
    let plain = dir.join("plain.img");
    if !plain.is_file() {
        eprintln!("skipping live OpenZFS oracle test: plain.img absent");
        return;
    }
    let p = plain.to_str().unwrap();

    // Real metaslab verification (-y) and detailed dump (-m / -M) on OpenZFS 2.4.5 pool.
    let y_out = run_cli(&["zdb", "-y", p]).unwrap();
    assert!(
        y_out.contains("metaslab_verify: ok ("),
        "expected real metaslab_verify ok, got: {y_out}"
    );
    let m_out = run_cli(&["zdb", "-M", p]).unwrap();
    assert!(
        m_out.contains("metaslab ") && m_out.contains("smp_alloc="),
        "expected per-metaslab dump, got: {m_out}"
    );

    // Real ZIL header inspection (-i) parses real objset_phys_t zil_header_t.
    let i_out = run_cli(&["zdb", "-i", p]).unwrap();
    assert!(
        i_out.contains("claim_txg=") && i_out.contains("replay_seq=") && i_out.contains("log_bp="),
        "expected parsed ZIL header fields, got: {i_out}"
    );

    // Real DDT check (-D) against MOS directory.
    let d_out = run_cli(&["zdb", "-D", p]).unwrap();
    assert!(
        d_out.contains("DDT"),
        "expected DDT status output, got: {d_out}"
    );

    // Simulated dedup (-S) reports block count.
    let s_out = run_cli(&["zdb", "-S", p]).unwrap();
    assert!(
        s_out.contains("blocks_examined="),
        "expected -S summary, got: {s_out}"
    );

    // Cross-check pool_guid & name against host OpenZFS `zdb -l`.
    let lbl_json = run_cli(&["zdb", "-l", "--json", p]).unwrap();
    if let Ok(host) = Command::new("zdb").args(["-l", p]).output()
        && host.status.success()
    {
        let host_txt = String::from_utf8_lossy(&host.stdout);
        for field in ["pool_guid", "top_guid", "guid"] {
            if let Some(val) = host_txt.lines().find_map(|line| {
                let trimmed = line.trim();
                trimmed
                    .strip_prefix(&format!("{field}: "))
                    .map(|v| v.trim().to_string())
            }) {
                assert!(
                    lbl_json.contains(&format!("\"{field}\":{val}")),
                    "mismatch for {field}={val} in {lbl_json}"
                );
            }
        }
        for field in ["metaslab_array", "metaslab_shift", "asize"] {
            if let Some(val) = host_txt.lines().find_map(|line| {
                let trimmed = line.trim();
                trimmed
                    .strip_prefix(&format!("{field}: "))
                    .map(|v| v.trim().to_string())
            }) {
                assert!(
                    m_out.contains(&format!("{field}={val}")),
                    "mismatch for {field}={val} in {m_out}"
                );
            }
        }
    }

    // Encrypted fixture: -i fails closed with clear message without key, succeeds with key.
    let encraw = dir.join("encraw.img");
    let raw_key = dir.join("encrypted-raw.key");
    if encraw.is_file() && raw_key.is_file() {
        let ep = encraw.to_str().unwrap();
        let kp = raw_key.to_str().unwrap();
        let enc_no_key = run_cli(&["zdb", "-i", ep]).unwrap();
        assert!(
            enc_no_key.contains("encrypted"),
            "expected encrypted notice without key, got: {enc_no_key}"
        );
        let enc_with_key = run_cli(&["zdb", "-i", "--key", kp, ep]).unwrap();
        assert!(
            enc_with_key.contains("claim_txg="),
            "expected parsed ZIL header with key, got: {enc_with_key}"
        );
    }
}
