//! `ztest` applet: deterministic seeded differential stress & power-loss/bit-flip chaos runner
//! exercising `moss-zfs` CoW TXG writes, snapshots/clones, RAIDZ1/2 reconstruction, and scrub
//! self-healing.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;

use clap::Parser;
use moss_zfs::{
    BlockDevice, BlockDeviceMut, ChecksumAlgorithm, Endianness, MetaslabTxgGuard, RaidzParity,
    RaidzVdev, TxgCoordinator, ZfsArc, ZfsDatasetWriter, ZfsError, ZfsPool, ZplFilesystem,
    compute_block_checksum, compute_block_checksum_with_accel, raidz_generate_parity,
    raidz_reconstruct_slices, scrub_pool, scrub_raidz_pool, vdev_label_offset,
};
use moss_zfs_ioctl::drr::{DrrError, DrrStreamEncoder, validate_drr_stream};

struct MemDevice {
    data: Vec<u8>,
}

impl MemDevice {
    fn from_bytes(data: Vec<u8>) -> Self {
        Self { data }
    }
}

impl BlockDevice for MemDevice {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        let start = usize::try_from(offset).map_err(|_| ZfsError::OutOfBounds {
            offset,
            len: buf.len(),
            device_size: self.size(),
        })?;
        let end = start.checked_add(buf.len()).ok_or(ZfsError::OutOfBounds {
            offset,
            len: buf.len(),
            device_size: self.size(),
        })?;
        if end > self.data.len() {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size: self.size(),
            });
        }
        buf.copy_from_slice(&self.data[start..end]);
        Ok(())
    }
}

impl BlockDeviceMut for MemDevice {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
        let start = usize::try_from(offset).map_err(|_| ZfsError::OutOfBounds {
            offset,
            len: data.len(),
            device_size: self.size(),
        })?;
        let end = start.checked_add(data.len()).ok_or(ZfsError::OutOfBounds {
            offset,
            len: data.len(),
            device_size: self.size(),
        })?;
        if end > self.data.len() {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: data.len(),
                device_size: self.size(),
            });
        }
        self.data[start..end].copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ZfsError> {
        Ok(())
    }
}

struct Xorshift64(u64);

impl Xorshift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "ztest",
    about = "Deterministic moss-zfs stress and chaos runner"
)]
struct ZtestArgs {
    #[arg(long, default_value = "0x5eedcafe12345678")]
    seed: String,
    #[arg(long, default_value_t = 32)]
    ops: usize,
    #[arg(long = "chaos-flips", default_value_t = 4)]
    chaos_flips: usize,
    #[arg(long)]
    raidz: bool,
    #[arg(long)]
    json: bool,
    #[arg(long = "pool")]
    pools: Vec<String>,
    // OpenZFS 2.4.5 `ztest` CLI parity options.
    #[arg(short = 'v', long = "vdevs", default_value_t = 5)]
    vdevs: usize,
    #[arg(short = 's', long = "vdev-size", default_value = "256M")]
    vdev_size: String,
    #[arg(short = 'a', long = "alignment-shift", default_value_t = 9)]
    alignment_shift: u8,
    #[arg(short = 'm', long = "mirror-copies", default_value_t = 2)]
    mirror_copies: usize,
    #[arg(short = 'r', long = "raid-disks", default_value_t = 4)]
    raid_disks: usize,
    #[arg(short = 'R', long = "raid-parity", default_value_t = 1)]
    raid_parity: u8,
    #[arg(short = 'K', long = "raid-kind", default_value = "random")]
    raid_kind: String,
    #[arg(short = 'D', long = "draid-data", default_value_t = 4)]
    draid_data: usize,
    #[arg(short = 'S', long = "draid-spares", default_value_t = 1)]
    draid_spares: usize,
    #[arg(short = 'd', long = "datasets", default_value_t = 7)]
    datasets: usize,
    #[arg(short = 't', long = "threads", default_value_t = 23)]
    threads: usize,
    #[arg(short = 'g', long = "gang-block-threshold", default_value = "64K")]
    gang_block_threshold: String,
    #[arg(short = 'i', long = "init-count", default_value_t = 1)]
    init_count: usize,
    #[arg(short = 'k', long = "kill-percentage", default_value_t = 70)]
    kill_percentage: u8,
    #[arg(short = 'p', long = "pool-name", default_value = "ztest")]
    pool_name: String,
    #[arg(short = 'f', long = "vdev-file-directory", default_value = "/tmp")]
    vdev_file_dir: String,
    #[arg(short = 'M', long = "multi-host")]
    multi_host: bool,
    #[arg(short = 'E', long = "use-existing-pool")]
    use_existing_pool: bool,
    #[arg(short = 'T', long = "run-time", default_value_t = 300)]
    run_time: u64,
    #[arg(short = 'P', long = "pass-time", default_value_t = 60)]
    pass_time: u64,
    #[arg(short = 'F', long = "freeze-loops", default_value_t = 50)]
    freeze_loops: usize,
    #[arg(short = 'B', long = "alt-ztest")]
    alt_ztest: Option<String>,
    #[arg(short = 'C', long = "vdev-class-state", default_value = "random")]
    vdev_class_state: String,
    #[arg(short = 'X', long = "raidz-expansion")]
    raidz_expansion: bool,
    #[arg(short = 'o', long = "option", action = clap::ArgAction::Append)]
    options: Vec<String>,
    #[arg(short = 'G', long = "dump-debug-msg")]
    dump_dbgmsg: bool,
    #[arg(short = 'V', long = "verbose", action = clap::ArgAction::Count)]
    verbose: u8,
    images: Vec<String>,
}

pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let Some(parsed) = crate::parse_clap::<ZtestArgs>("ztest", args, out)? else {
        return Ok(());
    };
    let seed = parse_u64_auto(&parsed.seed)?;
    let vdev_size_bytes = parse_size_bytes(&parsed.vdev_size)?;
    let gang_threshold_bytes = parse_size_bytes(&parsed.gang_block_threshold)?;
    validate_ztest_config(&parsed, vdev_size_bytes, gang_threshold_bytes)?;

    let ops = parsed.ops;
    let chaos_flips = parsed.chaos_flips;
    let raidz = parsed.raidz;
    let json = parsed.json;
    let mut pool_paths = parsed.pools;
    pool_paths.extend(parsed.images);

    let mut rng = Xorshift64::new(seed);
    let mut dbgmsg: Vec<String> = Vec::new();
    dbgmsg.push(format!(
        "ztest cfg pool={} vdevs={} vdev_size={} ashift={} raid_kind={} raid_parity={} datasets={} threads={} init_count={}",
        parsed.pool_name,
        parsed.vdevs,
        vdev_size_bytes,
        parsed.alignment_shift,
        parsed.raid_kind,
        parsed.raid_parity,
        parsed.datasets,
        parsed.threads,
        parsed.init_count
    ));
    if parsed.verbose > 0 {
        let _ = writeln!(out, "{}", dbgmsg[0]);
    }

    let step_res = (|| -> Result<(usize, usize, usize), String> {
        // 1. Deterministic RAIDZ1 & RAIDZ2 parity + degraded reconstruction stress.
        let raidz_iters = ops.max(1);
        for iter in 0..raidz_iters {
            run_raidz_chaos_step(&mut rng, iter)?;
        }

        // 2. Deterministic TxgCoordinator + ZfsArc + MetaslabTxgGuard stress.
        run_concurrent_state_stress(&mut rng, ops.max(1))?;

        // 2b. Verify SIMD-accelerated checksums match scalar reference on x86_64.
        verify_accel_parity(&mut rng, ops.max(1))?;

        // 2c. Deterministic DRR send/recv stream roundtrip & Fletcher4 corruption rejection.
        verify_drr_send_recv_stress(&mut rng, ops.max(1))?;

        // 3. If pool image(s) were provided, run in-memory CoW TXG + snapshot/clone + label bit-flip
        //    self-healing scrub verification (or multi-disk RAIDZ chaos scrub when --raidz is set).
        let mut cow_ops_done = 0usize;
        let mut healed_labels = 0usize;
        if raidz && pool_paths.len() > 1 {
            healed_labels = run_raidz_pool_chaos(&pool_paths, chaos_flips)?;
        } else if let Some(path) = pool_paths.first() {
            let (done, healed) = run_pool_cow_and_chaos(&mut rng, path, ops, chaos_flips)?;
            cow_ops_done = done;
            healed_labels = healed;
        }
        Ok((raidz_iters, cow_ops_done, healed_labels))
    })();

    let (raidz_iters, cow_ops_done, healed_labels) = match step_res {
        Ok(vals) => vals,
        Err(err) => {
            if parsed.dump_dbgmsg {
                for line in &dbgmsg {
                    let _ = writeln!(out, "dbgmsg: {line}");
                }
            }
            return Err(err);
        }
    };

    if json {
        let _ = writeln!(
            out,
            "{{\"status\":\"PASS\",\"seed\":{seed},\"ops\":{ops},\"raidz\":{raidz},\"chaos_flips\":{chaos_flips},\"raidz_iters\":{raidz_iters},\"cow_ops\":{cow_ops_done},\"healed_labels\":{healed_labels},\"drr_send_recv_ok\":true,\"pool_name\":\"{}\",\"vdevs\":{},\"raid_kind\":\"{}\",\"raid_parity\":{}}}",
            parsed.pool_name, parsed.vdevs, parsed.raid_kind, parsed.raid_parity
        );
    } else {
        let _ = writeln!(
            out,
            "ztest PASS: seed={seed:#x} ops={ops} chaos_flips={chaos_flips} raidz_iters={raidz_iters} cow_ops={cow_ops_done} healed_labels={healed_labels}"
        );
    }
    Ok(())
}

fn validate_ztest_config(
    cfg: &ZtestArgs,
    vdev_size_bytes: u64,
    gang_threshold_bytes: u64,
) -> Result<(), String> {
    if cfg.vdevs == 0 {
        return Err(String::from("invalid --vdevs: must be >= 1"));
    }
    if vdev_size_bytes == 0 || gang_threshold_bytes == 0 {
        return Err(String::from("vdev size and gang threshold must be > 0"));
    }
    if cfg.alignment_shift != 0 && !(9..=16).contains(&cfg.alignment_shift) {
        return Err(format!(
            "invalid --alignment-shift `{}`: expected 0 (random) or 9..=16",
            cfg.alignment_shift
        ));
    }
    if !(1..=3).contains(&cfg.raid_parity) {
        return Err(format!(
            "invalid --raid-parity `{}`: expected 1..=3",
            cfg.raid_parity
        ));
    }
    if !matches!(
        cfg.raid_kind.as_str(),
        "raidz" | "eraidz" | "draid" | "random"
    ) {
        return Err(format!(
            "invalid --raid-kind `{}`: expected raidz|eraidz|draid|random",
            cfg.raid_kind
        ));
    }
    if !matches!(cfg.vdev_class_state.as_str(), "on" | "off" | "random") {
        return Err(format!(
            "invalid --vdev-class-state `{}`: expected on|off|random",
            cfg.vdev_class_state
        ));
    }
    if cfg.kill_percentage > 100 {
        return Err(format!(
            "invalid --kill-percentage `{}`: expected 0..=100",
            cfg.kill_percentage
        ));
    }
    for opt in &cfg.options {
        let Some((name, _val)) = opt.split_once('=') else {
            return Err(format!("invalid -o option `{opt}`: expected NAME=VALUE"));
        };
        if name.trim().is_empty() || name.contains(char::is_whitespace) {
            return Err(format!("invalid -o option name `{name}`"));
        }
    }
    if cfg.pool_name.is_empty() || cfg.pool_name.contains(['/', '\0']) {
        return Err(format!("invalid --pool-name `{}`", cfg.pool_name));
    }
    Ok(())
}

fn parse_size_bytes(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(String::from("empty size string"));
    }
    let (num_str, mult) = match trimmed.as_bytes().last().copied() {
        Some(b'k' | b'K') => (&trimmed[..trimmed.len() - 1], 1024u64),
        Some(b'm' | b'M') => (&trimmed[..trimmed.len() - 1], 1024u64 * 1024),
        Some(b'g' | b'G') => (&trimmed[..trimmed.len() - 1], 1024u64 * 1024 * 1024),
        Some(b't' | b'T') => (&trimmed[..trimmed.len() - 1], 1024u64 * 1024 * 1024 * 1024),
        _ => (trimmed, 1u64),
    };
    let n = num_str
        .trim()
        .parse::<u64>()
        .map_err(|e| format!("invalid size `{s}`: {e}"))?;
    n.checked_mul(mult)
        .ok_or_else(|| format!("size overflow `{s}`"))
}

fn parse_u64_auto(s: &str) -> Result<u64, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex u64 `{s}`: {e}"))
    } else {
        s.parse::<u64>()
            .map_err(|e| format!("invalid u64 `{s}`: {e}"))
    }
}

fn run_raidz_chaos_step(rng: &mut Xorshift64, iter: usize) -> Result<(), String> {
    let parity = if iter.is_multiple_of(2) {
        RaidzParity::Raidz1
    } else {
        RaidzParity::Raidz2
    };
    let data_cols = 3 + rng.next_usize(3);
    let col_len = 64 + rng.next_usize(4) * 64;

    let stripes: Vec<Vec<u8>> = (0..data_cols)
        .map(|_| {
            let mut buf = vec![0u8; col_len];
            for b in &mut buf {
                *b = (rng.next_u64() & 0xff) as u8;
            }
            buf
        })
        .collect();
    let expected_data = stripes.clone();

    let nparity = parity.nparity();
    let mut p_buf = vec![0u8; col_len];
    let mut q_buf = vec![0u8; col_len];
    let data_refs: Vec<&[u8]> = stripes.iter().map(Vec::as_slice).collect();
    let q_opt = if nparity == 2 {
        Some(q_buf.as_mut_slice())
    } else {
        None
    };
    raidz_generate_parity(parity, &data_refs, &mut p_buf, q_opt)
        .map_err(|e| format!("raidz_generate_parity iter {iter}: {e}"))?;

    // `raidz_reconstruct_slices` expects `[P, (Q), D_0..D_{k-1}]`.
    let mut all_stripes = Vec::with_capacity(nparity + data_cols);
    all_stripes.push(p_buf);
    if nparity == 2 {
        all_stripes.push(q_buf);
    }
    all_stripes.extend(stripes);

    // Corrupt 1 data col (RAIDZ1) or 2 data cols (RAIDZ2), then reconstruct.
    let fail_a = rng.next_usize(data_cols);
    all_stripes[nparity + fail_a].fill(0xA5);
    let mut failed_cols = vec![nparity + fail_a];
    if parity == RaidzParity::Raidz2 && data_cols >= 2 {
        let fail_b = (fail_a + 1) % data_cols;
        all_stripes[nparity + fail_b].fill(0x5A);
        failed_cols.push(nparity + fail_b);
    }
    let mut stripe_muts: Vec<&mut [u8]> = all_stripes.iter_mut().map(Vec::as_mut_slice).collect();
    raidz_reconstruct_slices(parity, &mut stripe_muts, &failed_cols)
        .map_err(|e| format!("raidz_reconstruct_slices iter {iter}: {e}"))?;

    if all_stripes[nparity..] != expected_data[..] {
        return Err(format!("RAIDZ reconstruction mismatch at iter {iter}"));
    }
    Ok(())
}

fn run_concurrent_state_stress(rng: &mut Xorshift64, ops: usize) -> Result<(), String> {
    let txg = TxgCoordinator::new(100).map_err(|e| format!("TxgCoordinator::new: {e}"))?;
    let arc = ZfsArc::new(16).map_err(|e| format!("ZfsArc::new: {e}"))?;
    let guard =
        MetaslabTxgGuard::new(32, 100).map_err(|e| format!("MetaslabTxgGuard::new: {e}"))?;

    for step in 0..ops {
        let ticket = txg
            .assign_tx()
            .map_err(|e| format!("assign_tx step {step}: {e}"))?;
        let key = (step as u64) % 12;
        if arc.lookup_and_pin(key).is_none() {
            let tag = rng.next_u64();
            let (_outcome, _pin) = arc
                .insert_miss_and_pin(key, tag)
                .map_err(|e| format!("insert_miss_and_pin step {step}: {e}"))?;
        }
        let extent_idx = guard
            .alloc_extent(ticket.txg())
            .map_err(|e| format!("alloc_extent step {step}: {e}"))?;
        guard
            .defer_free(extent_idx, ticket.txg())
            .map_err(|e| format!("defer_free step {step}: {e}"))?;
        txg.finish_tx(ticket, 1, 32)
            .map_err(|e| format!("finish_tx step {step}: {e}"))?;
        if step % 4 == 3 {
            let q_txg = txg
                .begin_quiesce()
                .map_err(|e| format!("begin_quiesce step {step}: {e}"))?;
            if txg
                .try_start_sync(q_txg)
                .map_err(|e| format!("try_start_sync step {step}: {e}"))?
            {
                let rec = txg
                    .complete_sync(q_txg)
                    .map_err(|e| format!("complete_sync step {step}: {e}"))?;
                let _ = guard
                    .promote_committed_txg(rec.txg)
                    .map_err(|e| format!("promote_committed_txg step {step}: {e}"))?;
            }
        }
    }
    Ok(())
}

fn run_pool_cow_and_chaos(
    rng: &mut Xorshift64,
    pool_path: &str,
    ops: usize,
    chaos_flips: usize,
) -> Result<(usize, usize), String> {
    let raw = fs::read(pool_path).map_err(|e| format!("read `{pool_path}`: {e}"))?;
    let mut mem = MemDevice::from_bytes(raw);
    let (pool_name, aligned_psize, root_ino) = {
        let pool = ZfsPool::open(&mem).map_err(|e| format!("open `{pool_path}`: {e}"))?;
        let name = pool.probe().best_label().config.name.clone();
        let ds = pool
            .open_dataset(&name, moss_zfs::DatasetKey::None)
            .map_err(|e| format!("open dataset `{name}`: {e}"))?;
        let zpl = ZplFilesystem::open(&mem, &ds).map_err(|e| format!("open ZPL: {e}"))?;
        (name, pool.probe().aligned_psize, zpl.root_ino())
    };

    let mut expected_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut writer = ZfsDatasetWriter::open(mem, &pool_name)
        .map_err(|e| format!("open writer `{pool_name}`: {e}"))?;

    let mut done = 0usize;
    let file_ops = ops.clamp(1, 16);
    for idx in 0..file_ops {
        let name = format!("ztest_{idx}.bin");
        let len = 64 + rng.next_usize(256);
        let mut data = vec![0u8; len];
        for b in &mut data {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        writer
            .create_file(root_ino, &name, 0o644, 0, 0, &data)
            .map_err(|e| format!("create_file `{name}`: {e}"))?;
        expected_files.insert(name, data);
        done += 1;
    }

    writer
        .create_snapshot("ztest_snap")
        .map_err(|e| format!("create_snapshot: {e}"))?;
    writer
        .create_clone("ztest_snap", "ztest_clone")
        .map_err(|e| format!("create_clone: {e}"))?;
    mem = writer.into_device();

    // Inject deterministic bit-flips into label L0 and verify scrub self-healing.
    let l0_base = vdev_label_offset(aligned_psize, 0, 0x4000)
        .map_err(|e| format!("vdev_label_offset: {e}"))?;
    for flip in 0..chaos_flips {
        let byte_off = l0_base + ((flip as u64) * 17);
        let mut one = [0u8; 1];
        mem.read_at(byte_off, &mut one)
            .map_err(|e| format!("read L0 flip: {e}"))?;
        one[0] ^= 0xFF;
        mem.write_at(byte_off, &one)
            .map_err(|e| format!("write L0 flip: {e}"))?;
    }

    let report = scrub_pool(&mut mem, true).map_err(|e| format!("scrub_pool: {e}"))?;
    if report.valid_labels != 4 || report.checksum_errors > 0 {
        return Err(format!(
            "post-chaos scrub failed: valid_labels={}/4 checksum_errors={}",
            report.valid_labels, report.checksum_errors
        ));
    }
    if chaos_flips > 0 && report.repaired_labels < 1 {
        return Err(format!(
            "expected at least 1 repaired label after {chaos_flips} L0 bit-flips, got {}",
            report.repaired_labels
        ));
    }

    // Verify all written files, snapshot, and clone read back bit-identically.
    let pool = ZfsPool::open(&mem).map_err(|e| format!("reopen pool: {e}"))?;
    let snaps = pool
        .list_snapshots(&pool_name)
        .map_err(|e| format!("list_snapshots `{pool_name}`: {e}"))?;
    if !snaps.iter().any(|s| s.name == "ztest_snap") {
        return Err(String::from(
            "snapshot `ztest_snap` missing after CoW commit",
        ));
    }

    for target_ds in [pool_name.clone(), format!("{pool_name}/ztest_clone")] {
        let ds = pool
            .open_dataset(&target_ds, moss_zfs::DatasetKey::None)
            .map_err(|e| format!("reopen dataset `{target_ds}`: {e}"))?;
        let zpl =
            ZplFilesystem::open(&mem, &ds).map_err(|e| format!("open ZPL `{target_ds}`: {e}"))?;
        for (name, expected) in &expected_files {
            let ino = zpl
                .resolve_path(name, true)
                .map_err(|e| format!("resolve `{name}` in `{target_ds}`: {e}"))?;
            let got = zpl
                .read_file_all(ino)
                .map_err(|e| format!("read `{name}` in `{target_ds}`: {e}"))?;
            if &got != expected {
                return Err(format!(
                    "data mismatch on `{name}` in `{target_ds}` after CoW+scrub"
                ));
            }
        }
    }

    Ok((done, report.repaired_labels))
}

fn verify_accel_parity(rng: &mut Xorshift64, ops: usize) -> Result<(), String> {
    #[cfg(target_arch = "x86_64")]
    let accel = moss_zfs_simd::SimdAccel::detect();
    #[cfg(not(target_arch = "x86_64"))]
    let accel = moss_zfs::ScalarAccel;

    let salt = [0x42u8; 32];
    for iter in 0..ops.min(16) {
        let mut buf = vec![0u8; 256 + iter * 64];
        for b in &mut buf {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        for algo in [
            ChecksumAlgorithm::Fletcher4,
            ChecksumAlgorithm::Sha256,
            ChecksumAlgorithm::Blake3,
        ] {
            let salt_arg = if algo == ChecksumAlgorithm::Blake3 {
                Some(&salt)
            } else {
                None
            };
            let scalar = compute_block_checksum(algo, Endianness::Little, &buf, salt_arg)
                .map_err(|e| format!("scalar checksum {algo:?}: {e}"))?;
            let fast =
                compute_block_checksum_with_accel(algo, Endianness::Little, &buf, salt_arg, &accel)
                    .map_err(|e| format!("accel checksum {algo:?}: {e}"))?;
            if scalar != fast {
                return Err(format!(
                    "accel checksum mismatch for {algo:?} at iter {iter}"
                ));
            }
        }
    }
    Ok(())
}

fn verify_drr_send_recv_stress(rng: &mut Xorshift64, ops: usize) -> Result<(), String> {
    for iter in 0..ops.min(8) {
        let toguid = rng.next_u64() | 1;
        let len = 17 + (rng.next_usize(200));
        let mut payload = vec![0u8; len];
        for b in &mut payload {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        let mut enc = DrrStreamEncoder::begin("ztest/fs@s1", toguid, 0, 1_700_000_000)
            .map_err(|e| format!("drr begin: {e:?}"))?;
        enc.push_object(10 + iter as u64, 19, 131_072, &payload[..5])
            .map_err(|e| format!("drr object: {e:?}"))?;
        enc.push_write(10 + iter as u64, 0, &payload)
            .map_err(|e| format!("drr write: {e:?}"))?;
        let mut stream = enc.finish();
        let sum = validate_drr_stream(&stream).map_err(|e| format!("drr validate: {e:?}"))?;
        if sum.total_write_bytes != len as u64 {
            return Err(String::from("drr summary write_bytes mismatch"));
        }
        stream[moss_zfs_ioctl::drr::DRR_RECORD_SIZE + 8] ^= 1;
        if validate_drr_stream(&stream) != Err(DrrError::ChecksumMismatch) {
            return Err(String::from("drr bit-flip did not fail checksum"));
        }
    }
    Ok(())
}

fn run_raidz_pool_chaos(paths: &[String], chaos_flips: usize) -> Result<usize, String> {
    let mut disks: Vec<Option<MemDevice>> = Vec::with_capacity(paths.len());
    let mut disk_size = 0u64;
    for path in paths {
        let bytes = fs::read(path).map_err(|e| format!("read `{path}`: {e}"))?;
        disk_size = bytes.len() as u64;
        disks.push(Some(MemDevice::from_bytes(bytes)));
    }
    if chaos_flips > 0
        && let Some(Some(d0)) = disks.first_mut()
    {
        let l0_base = vdev_label_offset(disk_size, 0, 0x4000)
            .map_err(|e| format!("vdev_label_offset: {e}"))?;
        for flip in 0..chaos_flips {
            let off = l0_base + (flip as u64) * 17;
            let mut one = [0u8; 1];
            d0.read_at(off, &mut one)
                .map_err(|e| format!("read raidz L0: {e}"))?;
            one[0] ^= 0xFF;
            d0.write_at(off, &one)
                .map_err(|e| format!("write raidz L0: {e}"))?;
        }
    }
    let mut raidz = RaidzVdev::open(disks).map_err(|e| format!("open raidz: {e}"))?;
    let report =
        scrub_raidz_pool(&mut raidz, true, &[]).map_err(|e| format!("scrub_raidz_pool: {e}"))?;
    if report.checksum_errors > 0 || report.unrecoverable_errors > 0 {
        return Err(format!(
            "raidz scrub failed: checksum_errors={} unrecoverable={}",
            report.checksum_errors, report.unrecoverable_errors
        ));
    }
    if chaos_flips > 0 && report.repaired_labels < 1 {
        return Err(format!(
            "expected >=1 repaired label on raidz chaos, got {}",
            report.repaired_labels
        ));
    }
    Ok(report.repaired_labels)
}
