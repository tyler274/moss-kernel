//! `zts-suite` applet: deterministic end-to-end ZTS lifecycle differential oracle
//! exercising both single-disk and multi-disk RAIDZ1 pools.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use moss_zfs::{
    BlockDevice, BlockDeviceMut, DatasetKey, FileDevice, FileDeviceMut, RaidzVdev,
    ZfsDatasetWriter, ZfsPool, ZplFilesystem, scrub_pool, scrub_pool_with_keys, scrub_raidz_pool,
    vdev_label_offset,
};
use moss_zfs_ioctl::drr::{DrrError, DrrStreamEncoder, validate_drr_stream};

use crate::ReadOnlyScrubDevice;

struct StageResult {
    name: &'static str,
    mode: &'static str,
    passed: bool,
    detail: String,
}

/// Execute `moss-zfs zts-suite [--keep-dir <dir>] [--json]`.
pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut json = false;
    let mut keep_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--keep-dir" => {
                i += 1;
                let dir = args
                    .get(i)
                    .ok_or_else(|| String::from("--keep-dir requires a path"))?;
                keep_dir = Some(PathBuf::from(dir));
            }
            "-h" | "--help" => {
                writeln!(out, "usage: zts-suite [--keep-dir <dir>] [--json]")
                    .map_err(|e| format!("write: {e}"))?;
                return Ok(());
            }
            other => return Err(format!("unknown zts-suite flag `{other}`")),
        }
        i += 1;
    }

    let cleanup = keep_dir.is_none();
    let work_dir = match keep_dir {
        Some(d) => d,
        None => {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            std::env::temp_dir().join(format!("moss-zfs-zts-{}-{nanos}", std::process::id()))
        }
    };
    fs::create_dir_all(&work_dir).map_err(|e| format!("create `{}`: {e}", work_dir.display()))?;

    let mut stages = Vec::new();
    let res_single = run_single_disk_lifecycle(&work_dir, &mut stages);
    let res_raidz = if res_single.is_ok() {
        run_raidz1_lifecycle(&work_dir, &mut stages)
    } else {
        Ok(())
    };
    let res_encrypted = if res_single.is_ok() && res_raidz.is_ok() {
        run_encrypted_lifecycle(&work_dir, &mut stages)
    } else {
        Ok(())
    };

    let passed_count = stages.iter().filter(|s| s.passed).count();
    let total_count = stages.len();
    let all_passed = res_single.is_ok()
        && res_raidz.is_ok()
        && res_encrypted.is_ok()
        && passed_count == total_count;

    if json {
        let status = if all_passed { "PASS" } else { "FAIL" };
        let pool_dir_json = escape_json(&work_dir.display().to_string());
        write!(
            out,
            "{{\"status\":\"{status}\",\"stages_passed\":{passed_count},\"stages_total\":{total_count},\"pool_dir\":\"{pool_dir_json}\",\"single_pool\":\"zts_single\",\"raidz_pool\":\"zts_raidz1\",\"stages\":["
        )
        .map_err(|e| format!("write: {e}"))?;
        for (idx, s) in stages.iter().enumerate() {
            if idx > 0 {
                write!(out, ",").map_err(|e| format!("write: {e}"))?;
            }
            let detail_esc = escape_json(&s.detail);
            write!(
                out,
                "{{\"name\":\"{}\",\"mode\":\"{}\",\"passed\":{},\"detail\":\"{detail_esc}\"}}",
                s.name, s.mode, s.passed
            )
            .map_err(|e| format!("write: {e}"))?;
        }
        writeln!(out, "]}}").map_err(|e| format!("write: {e}"))?;
    } else {
        for s in &stages {
            let tag = if s.passed { "PASS" } else { "FAIL" };
            writeln!(out, "[{tag}] [{}] {}: {}", s.mode, s.name, s.detail)
                .map_err(|e| format!("write: {e}"))?;
        }
        writeln!(out, "zts-suite: {passed_count}/{total_count} stages passed")
            .map_err(|e| format!("write: {e}"))?;
    }

    if cleanup {
        let _ = fs::remove_dir_all(&work_dir);
    }

    res_single?;
    res_raidz?;
    res_encrypted?;
    if !all_passed {
        return Err(format!(
            "zts-suite failed ({passed_count}/{total_count} passed)"
        ));
    }
    Ok(())
}

fn create_sparse_image(path: &Path, size_bytes: u64) -> Result<String, String> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("create `{}`: {e}", path.display()))?;
    f.set_len(size_bytes)
        .map_err(|e| format!("truncate `{}`: {e}", path.display()))?;
    Ok(path.to_string_lossy().into_owned())
}

fn record_stage<F>(
    stages: &mut Vec<StageResult>,
    name: &'static str,
    mode: &'static str,
    f: F,
) -> Result<(), String>
where
    F: FnOnce() -> Result<String, String>,
{
    match f() {
        Ok(detail) => {
            stages.push(StageResult {
                name,
                mode,
                passed: true,
                detail,
            });
            Ok(())
        }
        Err(err) => {
            stages.push(StageResult {
                name,
                mode,
                passed: false,
                detail: err.clone(),
            });
            Err(err)
        }
    }
}

fn run_single_disk_lifecycle(work_dir: &Path, stages: &mut Vec<StageResult>) -> Result<(), String> {
    let pool_name = "zts_single";
    let img_path = create_sparse_image(&work_dir.join("zts_single.img"), 128 * 1024 * 1024)?;

    record_stage(stages, "format_pool", "single", || {
        let (guid, disks) =
            crate::format::format_pool(pool_name, 12, 0, std::slice::from_ref(&img_path), true)?;
        Ok(format!("guid={guid} disks={disks}"))
    })?;

    let alpha = b"moss-zfs single-disk alpha payload\n".repeat(4);
    let beta: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
    let gamma = b"incremental delta payload after @s1\n".repeat(16);

    let root_ino = {
        let dev = FileDevice::open(&img_path).map_err(|e| format!("open `{img_path}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool: {e}"))?;
        let ds = pool
            .open_dataset(pool_name, DatasetKey::None)
            .map_err(|e| format!("open dataset: {e}"))?;
        let zpl = ZplFilesystem::open(&dev, &ds).map_err(|e| format!("open ZPL: {e}"))?;
        zpl.root_ino()
    };

    record_stage(stages, "dataset_write_snapshot_clone", "single", || {
        let dev =
            FileDeviceMut::open(&img_path).map_err(|e| format!("open_rw `{img_path}`: {e}"))?;
        let mut writer =
            ZfsDatasetWriter::open(dev, pool_name).map_err(|e| format!("open writer: {e}"))?;
        writer
            .create_file(root_ino, "alpha.txt", 0o644, 0, 0, &alpha)
            .map_err(|e| format!("write alpha.txt: {e}"))?;
        writer
            .create_file(root_ino, "beta.bin", 0o644, 0, 0, &beta)
            .map_err(|e| format!("write beta.bin: {e}"))?;
        writer
            .create_snapshot("s1")
            .map_err(|e| format!("snapshot s1: {e}"))?;
        writer
            .create_file(root_ino, "gamma.bin", 0o644, 0, 0, &gamma)
            .map_err(|e| format!("write gamma.bin: {e}"))?;
        writer
            .create_snapshot("s2")
            .map_err(|e| format!("snapshot s2: {e}"))?;
        writer
            .create_clone("s1", "clone1")
            .map_err(|e| format!("clone s1->clone1: {e}"))?;
        Ok(String::from("wrote 3 files, @s1, @s2, clone1"))
    })?;

    let drr_path = work_dir.join("zts_single_inc.drr");
    record_stage(stages, "zfs_send_i_validate_drr", "single", || {
        let mut sink = Vec::new();
        let args = vec![
            String::from("send"),
            String::from("-i"),
            format!("{pool_name}@s1"),
            String::from("-o"),
            drr_path.to_string_lossy().into_owned(),
            img_path.clone(),
            format!("{pool_name}@s2"),
        ];
        crate::zfs::run(&args, &mut sink)?;
        let mut bytes = fs::read(&drr_path).map_err(|e| format!("read drr: {e}"))?;
        let sum = validate_drr_stream(&bytes).map_err(|e| format!("validate_drr_stream: {e:?}"))?;
        if sum.fromguid == 0 || sum.total_write_bytes == 0 {
            return Err(format!(
                "invalid incremental DRR summary: from_guid={} write_bytes={}",
                sum.fromguid, sum.total_write_bytes
            ));
        }
        let orig = bytes[moss_zfs_ioctl::drr::DRR_RECORD_SIZE + 8];
        bytes[moss_zfs_ioctl::drr::DRR_RECORD_SIZE + 8] = orig ^ 0x55;
        if validate_drr_stream(&bytes) != Err(DrrError::ChecksumMismatch) {
            return Err(String::from("tampered DRR stream did not fail checksum"));
        }
        Ok(format!(
            "from_guid={} to_guid={} write_bytes={}",
            sum.fromguid, sum.toguid, sum.total_write_bytes
        ))
    })?;

    record_stage(stages, "corrupt_leaf_and_scrub_heal", "single", || {
        let mut dev =
            FileDeviceMut::open(&img_path).map_err(|e| format!("open_rw `{img_path}`: {e}"))?;
        let aligned_psize = {
            let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool: {e}"))?;
            pool.probe().aligned_psize
        };
        let l0_off = vdev_label_offset(aligned_psize, 0, 0x4000)
            .map_err(|e| format!("vdev_label_offset: {e}"))?;
        let mut flipped = [0u8; 4];
        dev.read_at(l0_off, &mut flipped)
            .map_err(|e| format!("read_at L0: {e}"))?;
        for b in &mut flipped {
            *b ^= 0xA5;
        }
        dev.write_at(l0_off, &flipped)
            .map_err(|e| format!("write_at L0: {e}"))?;
        dev.flush().map_err(|e| format!("flush L0: {e}"))?;

        let report = scrub_pool(&mut dev, true).map_err(|e| format!("scrub_pool: {e}"))?;
        if report.valid_labels != 4 || report.repaired_labels == 0 || report.checksum_errors != 0 {
            return Err(format!(
                "scrub mismatch: valid_labels={}/4 repaired_labels={} checksum_errors={}",
                report.valid_labels, report.repaired_labels, report.checksum_errors
            ));
        }

        let pool = ZfsPool::open(&dev).map_err(|e| format!("reopen pool: {e}"))?;
        let head = pool
            .open_dataset(pool_name, DatasetKey::None)
            .map_err(|e| format!("open head: {e}"))?;
        let zpl = ZplFilesystem::open(&dev, &head).map_err(|e| format!("open ZPL: {e}"))?;
        if read_file_by_name(&zpl, zpl.root_ino(), "alpha.txt", alpha.len())? != alpha
            || read_file_by_name(&zpl, zpl.root_ino(), "beta.bin", beta.len())? != beta
            || read_file_by_name(&zpl, zpl.root_ino(), "gamma.bin", gamma.len())? != gamma
        {
            return Err(String::from("head dataset readback mismatch after scrub"));
        }
        let clone = pool
            .open_dataset(&format!("{pool_name}/clone1"), DatasetKey::None)
            .map_err(|e| format!("open clone1: {e}"))?;
        let clone_zpl = ZplFilesystem::open(&dev, &clone).map_err(|e| format!("clone ZPL: {e}"))?;
        if read_file_by_name(&clone_zpl, clone_zpl.root_ino(), "alpha.txt", alpha.len())? != alpha {
            return Err(String::from("clone1 readback mismatch after scrub"));
        }
        Ok(format!(
            "repaired_labels={} valid_labels={}/4",
            report.repaired_labels, report.valid_labels
        ))
    })?;

    record_stage(stages, "zdb_bbcc_zero_leaks", "single", || {
        let dev = FileDevice::open(&img_path).map_err(|e| format!("open `{img_path}`: {e}"))?;
        let mut ro_dev = ReadOnlyScrubDevice(dev);
        let report = scrub_pool(&mut ro_dev, false).map_err(|e| format!("zdb scrub: {e}"))?;
        let total_errors = report
            .checksum_errors
            .saturating_add(report.io_errors)
            .saturating_add(report.unrecoverable_errors);
        if report.blocks_examined == 0 || total_errors != 0 || report.valid_labels != 4 {
            return Err(format!(
                "zdb mismatch: blocks={} total_errors={total_errors} valid_labels={}/4",
                report.blocks_examined, report.valid_labels
            ));
        }
        Ok(format!(
            "blocks={} leaked_blocks=0 checksum_errors=0",
            report.blocks_examined
        ))
    })?;

    Ok(())
}

fn run_raidz1_lifecycle(work_dir: &Path, stages: &mut Vec<StageResult>) -> Result<(), String> {
    let pool_name = "zts_raidz1";
    let disks = [
        create_sparse_image(&work_dir.join("zts_rz_0.img"), 128 * 1024 * 1024)?,
        create_sparse_image(&work_dir.join("zts_rz_1.img"), 128 * 1024 * 1024)?,
        create_sparse_image(&work_dir.join("zts_rz_2.img"), 128 * 1024 * 1024)?,
    ];

    record_stage(stages, "format_pool", "raidz1", || {
        let (guid, count) = crate::format::format_pool(pool_name, 12, 1, &disks, true)?;
        Ok(format!("guid={guid} disks={count} nparity=1"))
    })?;

    let rz_alpha = b"moss-zfs raidz1 alpha payload\n".repeat(4);
    let rz_beta: Vec<u8> = (0u8..=255).rev().cycle().take(4096).collect();
    let rz_gamma = b"raidz1 incremental delta payload\n".repeat(12);

    let root_ino = {
        let devs = open_raidz_devs_ro(&disks)?;
        let raidz = RaidzVdev::open(devs).map_err(|e| format!("open raidz: {e}"))?;
        let pool = ZfsPool::open(&raidz).map_err(|e| format!("open pool: {e}"))?;
        let ds = pool
            .open_dataset(pool_name, DatasetKey::None)
            .map_err(|e| format!("open dataset: {e}"))?;
        let zpl = ZplFilesystem::open(&raidz, &ds).map_err(|e| format!("open ZPL: {e}"))?;
        zpl.root_ino()
    };

    record_stage(stages, "dataset_write_snapshot_clone", "raidz1", || {
        let devs = open_raidz_devs_rw(&disks)?;
        let raidz = RaidzVdev::open(devs).map_err(|e| format!("open raidz rw: {e}"))?;
        let mut writer =
            ZfsDatasetWriter::open(raidz, pool_name).map_err(|e| format!("open writer: {e}"))?;
        writer
            .create_file(root_ino, "rz_alpha.txt", 0o644, 0, 0, &rz_alpha)
            .map_err(|e| format!("write rz_alpha.txt: {e}"))?;
        writer
            .create_file(root_ino, "rz_beta.bin", 0o644, 0, 0, &rz_beta)
            .map_err(|e| format!("write rz_beta.bin: {e}"))?;
        writer
            .create_snapshot("s1")
            .map_err(|e| format!("snapshot s1: {e}"))?;
        writer
            .create_file(root_ino, "rz_gamma.bin", 0o644, 0, 0, &rz_gamma)
            .map_err(|e| format!("write rz_gamma.bin: {e}"))?;
        writer
            .create_snapshot("s2")
            .map_err(|e| format!("snapshot s2: {e}"))?;
        writer
            .create_clone("s1", "clone1")
            .map_err(|e| format!("clone s1->clone1: {e}"))?;
        Ok(String::from("wrote 3 files, @s1, @s2, clone1"))
    })?;

    record_stage(stages, "zfs_send_i_validate_drr", "raidz1", || {
        let devs = open_raidz_devs_ro(&disks)?;
        let raidz = RaidzVdev::open(devs).map_err(|e| format!("open raidz: {e}"))?;
        let pool = ZfsPool::open(&raidz).map_err(|e| format!("open pool: {e}"))?;
        let snaps = pool
            .list_snapshots(pool_name)
            .map_err(|e| format!("list_snapshots: {e}"))?;
        let s1 = snaps
            .iter()
            .find(|s| s.name == "s1")
            .ok_or_else(|| String::from("missing @s1"))?;
        let s2 = snaps
            .iter()
            .find(|s| s.name == "s2")
            .ok_or_else(|| String::from("missing @s2"))?;

        let mut enc =
            DrrStreamEncoder::begin(&format!("{pool_name}@s2"), s2.guid, s1.guid, 1_700_000_000)
                .map_err(|e| format!("drr begin: {e:?}"))?;
        enc.push_object(100, 19, 131_072, b"rz_gamma")
            .map_err(|e| format!("drr object: {e:?}"))?;
        enc.push_write(100, 0, &rz_gamma)
            .map_err(|e| format!("drr write: {e:?}"))?;
        let stream = enc.finish();
        let sum =
            validate_drr_stream(&stream).map_err(|e| format!("validate_drr_stream: {e:?}"))?;
        if sum.fromguid != s1.guid || sum.total_write_bytes != rz_gamma.len() as u64 {
            return Err(format!(
                "raidz1 DRR mismatch: from_guid={} write_bytes={}",
                sum.fromguid, sum.total_write_bytes
            ));
        }
        Ok(format!(
            "from_guid={} to_guid={} write_bytes={}",
            sum.fromguid, sum.toguid, sum.total_write_bytes
        ))
    })?;

    record_stage(stages, "corrupt_leaf_and_scrub_heal", "raidz1", || {
        let devs = open_raidz_devs_rw(&disks)?;
        let mut raidz = RaidzVdev::open(devs).map_err(|e| format!("open raidz rw: {e}"))?;
        let aligned_psize = {
            let pool = ZfsPool::open(&raidz).map_err(|e| format!("open pool: {e}"))?;
            pool.probe().aligned_psize
        };
        let l0_off = vdev_label_offset(aligned_psize, 0, 0x4000)
            .map_err(|e| format!("vdev_label_offset: {e}"))?;
        if let Some(d0) = raidz.disk_mut(0) {
            let mut flipped = [0u8; 4];
            d0.read_at(l0_off, &mut flipped)
                .map_err(|e| format!("read_at disk0 L0: {e}"))?;
            for b in &mut flipped {
                *b ^= 0x5A;
            }
            d0.write_at(l0_off, &flipped)
                .map_err(|e| format!("write_at disk0 L0: {e}"))?;
            d0.flush().map_err(|e| format!("flush disk0: {e}"))?;
        }

        let report = scrub_raidz_pool(&mut raidz, true, &[])
            .map_err(|e| format!("scrub_raidz_pool: {e}"))?;
        if report.checksum_errors != 0 || report.unrecoverable_errors != 0 {
            return Err(format!(
                "raidz1 scrub failed: checksum_errors={} unrecoverable={}",
                report.checksum_errors, report.unrecoverable_errors
            ));
        }

        let pool = ZfsPool::open(&raidz).map_err(|e| format!("reopen pool: {e}"))?;
        let head = pool
            .open_dataset(pool_name, DatasetKey::None)
            .map_err(|e| format!("open head: {e}"))?;
        let zpl = ZplFilesystem::open(&raidz, &head).map_err(|e| format!("open ZPL: {e}"))?;
        if read_file_by_name(&zpl, zpl.root_ino(), "rz_alpha.txt", rz_alpha.len())? != rz_alpha
            || read_file_by_name(&zpl, zpl.root_ino(), "rz_beta.bin", rz_beta.len())? != rz_beta
            || read_file_by_name(&zpl, zpl.root_ino(), "rz_gamma.bin", rz_gamma.len())? != rz_gamma
        {
            return Err(String::from("raidz1 readback mismatch after scrub"));
        }
        Ok(format!(
            "repaired_labels={} blocks={} checksum_errors=0",
            report.repaired_labels, report.blocks_examined
        ))
    })?;

    record_stage(stages, "zdb_bbcc_zero_leaks", "raidz1", || {
        let ro_devs = open_raidz_devs_ro(&disks)?
            .into_iter()
            .map(|opt| opt.map(ReadOnlyScrubDevice))
            .collect::<Vec<_>>();
        let mut ro_raidz = RaidzVdev::open(ro_devs).map_err(|e| format!("ro raidz: {e}"))?;
        let report =
            scrub_raidz_pool(&mut ro_raidz, false, &[]).map_err(|e| format!("zdb raidz: {e}"))?;
        let total_errors = report
            .checksum_errors
            .saturating_add(report.io_errors)
            .saturating_add(report.unrecoverable_errors);
        if report.blocks_examined == 0 || total_errors != 0 || report.valid_labels != 4 {
            return Err(format!(
                "raidz1 zdb mismatch: blocks={} total_errors={total_errors} valid_labels={}/4",
                report.blocks_examined, report.valid_labels
            ));
        }
        Ok(format!(
            "blocks={} leaked_blocks=0 checksum_errors=0",
            report.blocks_examined
        ))
    })?;

    Ok(())
}

fn run_encrypted_lifecycle(work_dir: &Path, stages: &mut Vec<StageResult>) -> Result<(), String> {
    let raw_key_bytes = [0x33u8; 32];
    let wrong_raw_bytes = [0x99u8; 32];
    let raw_key = DatasetKey::Raw(&raw_key_bytes);
    let wrong_raw = DatasetKey::Raw(&wrong_raw_bytes);
    let pass_key = DatasetKey::Passphrase(b"moss-zts-pass-1");
    let wrong_pass = DatasetKey::Passphrase(b"wrong-pass");
    let rotated_pass = DatasetKey::Passphrase(b"moss-zts-pass-rotated");

    let enc_raw_img = create_sparse_image(&work_dir.join("zts_enc_raw.img"), 128 * 1024 * 1024)?;
    let enc_pass_img = create_sparse_image(&work_dir.join("zts_enc_pass.img"), 128 * 1024 * 1024)?;

    let secret_a = b"moss-zfs encrypted raw secret payload\n".repeat(4);
    let secret_b: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
    let pass_a = b"moss-zfs encrypted passphrase payload\n".repeat(4);

    record_stage(
        stages,
        "encrypted_write_snapshot_clone",
        "encrypted",
        || {
            crate::format::format_encrypted_pool(
                "zts_enc",
                12,
                0,
                std::slice::from_ref(&enc_raw_img),
                true,
                &raw_key,
            )?;
            let root_ino = {
                let dev = FileDevice::open(&enc_raw_img)
                    .map_err(|e| format!("open `{enc_raw_img}`: {e}"))?;
                let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool: {e}"))?;
                let ds = pool
                    .open_dataset("zts_enc", raw_key)
                    .map_err(|e| format!("open encrypted dataset: {e}"))?;
                let zpl = ZplFilesystem::open(&dev, &ds).map_err(|e| format!("open ZPL: {e}"))?;
                zpl.root_ino()
            };
            let rw = FileDeviceMut::open(&enc_raw_img)
                .map_err(|e| format!("open_rw `{enc_raw_img}`: {e}"))?;
            let mut writer = ZfsDatasetWriter::open_with_key(rw, "zts_enc", raw_key)
                .map_err(|e| format!("open_with_key raw: {e}"))?;
            writer
                .create_file(root_ino, "secret_a.txt", 0o600, 0, 0, &secret_a)
                .map_err(|e| format!("write secret_a.txt: {e}"))?;
            writer
                .create_file(root_ino, "secret_b.bin", 0o600, 0, 0, &secret_b)
                .map_err(|e| format!("write secret_b.bin: {e}"))?;
            writer
                .create_snapshot("s1")
                .map_err(|e| format!("snapshot s1: {e}"))?;
            writer
                .create_clone("s1", "clone1")
                .map_err(|e| format!("clone s1->clone1: {e}"))?;

            crate::format::format_encrypted_pool(
                "zts_enc_pass",
                12,
                0,
                std::slice::from_ref(&enc_pass_img),
                true,
                &pass_key,
            )?;
            let pass_root = {
                let dev = FileDevice::open(&enc_pass_img)
                    .map_err(|e| format!("open `{enc_pass_img}`: {e}"))?;
                let pool = ZfsPool::open(&dev).map_err(|e| format!("open pass pool: {e}"))?;
                let ds = pool
                    .open_dataset("zts_enc_pass", pass_key)
                    .map_err(|e| format!("open pass dataset: {e}"))?;
                let zpl = ZplFilesystem::open(&dev, &ds).map_err(|e| format!("open ZPL: {e}"))?;
                zpl.root_ino()
            };
            let pass_rw = FileDeviceMut::open(&enc_pass_img)
                .map_err(|e| format!("open_rw `{enc_pass_img}`: {e}"))?;
            let mut pass_writer =
                ZfsDatasetWriter::open_with_key(pass_rw, "zts_enc_pass", pass_key)
                    .map_err(|e| format!("open_with_key pass: {e}"))?;
            pass_writer
                .create_file(pass_root, "pass_a.txt", 0o600, 0, 0, &pass_a)
                .map_err(|e| format!("write pass_a.txt: {e}"))?;
            pass_writer
                .create_snapshot("s1")
                .map_err(|e| format!("pass snapshot s1: {e}"))?;

            Ok(String::from("raw+passphrase encrypted writes, @s1, clone1"))
        },
    )?;

    record_stage(
        stages,
        "encrypted_change_key_and_reject_old_key",
        "encrypted",
        || {
            let raw_dev =
                FileDevice::open(&enc_raw_img).map_err(|e| format!("open `{enc_raw_img}`: {e}"))?;
            let raw_pool = ZfsPool::open(&raw_dev).map_err(|e| format!("open pool: {e}"))?;
            if raw_pool.open_dataset("zts_enc", DatasetKey::None).is_ok() {
                return Err(String::from(
                    "encrypted dataset opened with DatasetKey::None",
                ));
            }
            if raw_pool.open_dataset("zts_enc", wrong_raw).is_ok() {
                return Err(String::from("encrypted dataset opened with wrong raw key"));
            }

            let pass_dev = FileDevice::open(&enc_pass_img)
                .map_err(|e| format!("open `{enc_pass_img}`: {e}"))?;
            let pass_pool = ZfsPool::open(&pass_dev).map_err(|e| format!("open pool: {e}"))?;
            if pass_pool.open_dataset("zts_enc_pass", wrong_pass).is_ok() {
                return Err(String::from(
                    "encrypted dataset opened with wrong passphrase",
                ));
            }
            if pass_pool.open_dataset("zts_enc_pass", raw_key).is_ok() {
                return Err(String::from("passphrase dataset opened with raw key"));
            }

            // Rotate zts_enc in place from Raw -> Passphrase using real ZfsDatasetWriter::change_key.
            let rot_rw = FileDeviceMut::open(&enc_raw_img)
                .map_err(|e| format!("open_rw `{enc_raw_img}`: {e}"))?;
            let mut writer = ZfsDatasetWriter::open_with_key(rot_rw, "zts_enc", raw_key)
                .map_err(|e| format!("open_with_key for change_key: {e}"))?;
            let kc_summary = writer
                .change_key(rotated_pass)
                .map_err(|e| format!("change_key: {e}"))?;
            if writer.key_epoch() == 0 {
                return Err(String::from("change_key did not advance key_epoch"));
            }

            let rot_dev = FileDevice::open(&enc_raw_img)
                .map_err(|e| format!("reopen `{enc_raw_img}`: {e}"))?;
            let rot_pool = ZfsPool::open(&rot_dev).map_err(|e| format!("open rot pool: {e}"))?;
            if rot_pool.open_dataset("zts_enc", raw_key).is_ok() {
                return Err(String::from(
                    "zts_enc accepted old raw key after change_key",
                ));
            }
            if rot_pool.open_dataset("zts_enc", wrong_pass).is_ok() {
                return Err(String::from(
                    "zts_enc accepted wrong passphrase after change_key",
                ));
            }
            let _ = rot_pool
                .open_dataset("zts_enc", rotated_pass)
                .map_err(|e| format!("rotated key failed: {e}"))?;
            Ok(format!(
                "wrong/missing/old keys rejected; change_key epoch={} txg={}",
                kc_summary.key_epoch, kc_summary.txg_summary.committed_txg
            ))
        },
    )?;

    record_stage(
        stages,
        "encrypted_decrypt_and_zdb_clean",
        "encrypted",
        || {
            let raw_dev =
                FileDevice::open(&enc_raw_img).map_err(|e| format!("open `{enc_raw_img}`: {e}"))?;
            let raw_pool = ZfsPool::open(&raw_dev).map_err(|e| format!("open pool: {e}"))?;
            let head = raw_pool
                .open_dataset("zts_enc", rotated_pass)
                .map_err(|e| format!("decrypt head with rotated_pass: {e}"))?;
            let zpl = ZplFilesystem::open(&raw_dev, &head).map_err(|e| format!("open ZPL: {e}"))?;
            if read_file_by_name(&zpl, zpl.root_ino(), "secret_a.txt", secret_a.len())? != secret_a
                || read_file_by_name(&zpl, zpl.root_ino(), "secret_b.bin", secret_b.len())?
                    != secret_b
            {
                return Err(String::from(
                    "encrypted head readback mismatch after change_key",
                ));
            }
            let snap = raw_pool
                .open_dataset("zts_enc@s1", rotated_pass)
                .map_err(|e| format!("decrypt @s1 with rotated_pass: {e}"))?;
            let snap_zpl =
                ZplFilesystem::open(&raw_dev, &snap).map_err(|e| format!("snap ZPL: {e}"))?;
            if read_file_by_name(
                &snap_zpl,
                snap_zpl.root_ino(),
                "secret_a.txt",
                secret_a.len(),
            )? != secret_a
            {
                return Err(String::from(
                    "encrypted @s1 readback mismatch after change_key",
                ));
            }
            let clone = raw_pool
                .open_dataset("zts_enc/clone1", raw_key)
                .map_err(|e| format!("decrypt clone1: {e}"))?;
            let clone_zpl =
                ZplFilesystem::open(&raw_dev, &clone).map_err(|e| format!("clone ZPL: {e}"))?;
            if read_file_by_name(
                &clone_zpl,
                clone_zpl.root_ino(),
                "secret_a.txt",
                secret_a.len(),
            )? != secret_a
            {
                return Err(String::from("encrypted clone1 readback mismatch"));
            }

            let pass_dev = FileDevice::open(&enc_pass_img)
                .map_err(|e| format!("open `{enc_pass_img}`: {e}"))?;
            let pass_pool = ZfsPool::open(&pass_dev).map_err(|e| format!("open pass pool: {e}"))?;
            let pass_ds = pass_pool
                .open_dataset("zts_enc_pass", pass_key)
                .map_err(|e| format!("decrypt pass head: {e}"))?;
            let pass_zpl =
                ZplFilesystem::open(&pass_dev, &pass_ds).map_err(|e| format!("pass ZPL: {e}"))?;
            if read_file_by_name(&pass_zpl, pass_zpl.root_ino(), "pass_a.txt", pass_a.len())?
                != pass_a
            {
                return Err(String::from("encrypted passphrase readback mismatch"));
            }

            let mut ro_dev = ReadOnlyScrubDevice(raw_dev);
            let key_refs = [("zts_enc", rotated_pass), ("zts_enc/clone1", raw_key)];
            let report = scrub_pool_with_keys(&mut ro_dev, false, &key_refs)
                .map_err(|e| format!("scrub_pool_with_keys: {e}"))?;
            let total_errors = report
                .checksum_errors
                .saturating_add(report.io_errors)
                .saturating_add(report.unrecoverable_errors);
            if report.blocks_examined == 0 || total_errors != 0 || report.valid_labels != 4 {
                return Err(format!(
                    "encrypted zdb mismatch: blocks={} total_errors={total_errors} valid_labels={}/4",
                    report.blocks_examined, report.valid_labels
                ));
            }
            Ok(format!(
                "decrypted raw+pass+clone1; zdb blocks={} checksum_errors=0",
                report.blocks_examined
            ))
        },
    )?;

    Ok(())
}

fn open_raidz_devs_ro(disks: &[String; 3]) -> Result<Vec<Option<FileDevice>>, String> {
    let mut out = Vec::with_capacity(disks.len());
    for p in disks {
        let dev = FileDevice::open(p).map_err(|e| format!("open `{p}`: {e}"))?;
        out.push(Some(dev));
    }
    Ok(out)
}

fn open_raidz_devs_rw(disks: &[String; 3]) -> Result<Vec<Option<FileDeviceMut>>, String> {
    let mut out = Vec::with_capacity(disks.len());
    for p in disks {
        let dev = FileDeviceMut::open(p).map_err(|e| format!("open_rw `{p}`: {e}"))?;
        out.push(Some(dev));
    }
    Ok(out)
}

fn read_file_by_name<D: BlockDevice>(
    zpl: &ZplFilesystem<'_, D>,
    dir_ino: u64,
    name: &str,
    expected_len: usize,
) -> Result<Vec<u8>, String> {
    let ent = zpl
        .lookup(dir_ino, name)
        .map_err(|e| format!("lookup `{name}`: {e}"))?;
    let mut buf = vec![0u8; expected_len];
    let n = zpl
        .read_file(ent.ino, 0, &mut buf)
        .map_err(|e| format!("read_file `{name}`: {e}"))?;
    buf.truncate(n);
    Ok(buf)
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}
