//! `bench-simd` applet: differential correctness + throughput benchmark comparing
//! `moss_zfs_simd` accelerated checksums and RAIDZ1/RAIDZ2 PQ erasure paths
//! against scalar `moss_zfs` reference implementations.

use std::io::Write;
use std::time::Instant;

use moss_zfs::checksum::{fletcher4_native, zio_checksum_blake3_native, zio_checksum_sha256};
use moss_zfs::raidz::{RaidzParity, raidz_generate_parity, raidz_reconstruct_slices};

struct BenchRow {
    name: &'static str,
    bytes: usize,
    scalar_ns: u128,
    simd_ns: u128,
    matched: bool,
}

/// Execute `moss-zfs bench-simd [--bytes <size>] [--json]`.
pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut json = false;
    let mut bytes: usize = 1024 * 1024;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--bytes" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| String::from("--bytes requires a size"))?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --bytes `{raw}`"))?;
                bytes = parsed.clamp(4096, 64 * 1024 * 1024).next_multiple_of(4096);
            }
            "-h" | "--help" => {
                writeln!(out, "usage: bench-simd [--bytes <size>] [--json]")
                    .map_err(|e| format!("write: {e}"))?;
                return Ok(());
            }
            other => return Err(format!("unknown bench-simd flag `{other}`")),
        }
        i += 1;
    }

    let payload = deterministic_payload(bytes);
    let iters = if bytes <= 131_072 { 16 } else { 4 };

    #[cfg(target_arch = "x86_64")]
    let caps = moss_zfs_simd::CpuSimdCaps::detect();
    #[cfg(not(target_arch = "x86_64"))]
    let caps_tuple = (false, false, false, false, false);
    #[cfg(target_arch = "x86_64")]
    let caps_tuple = (
        caps.avx2,
        caps.avx512_full,
        caps.sha_ni,
        caps.vaes_avx512,
        caps.aes_ni_pclmul,
    );

    let mut rows = Vec::new();

    // 1. Fletcher-4 (native)
    let (sc_ns, sm_ns, matched) = bench_fletcher4(&payload, iters);
    rows.push(BenchRow {
        name: "fletcher4_native",
        bytes: bytes * iters,
        scalar_ns: sc_ns,
        simd_ns: sm_ns,
        matched,
    });

    // 2. SHA-256 (ZIO checksum)
    let (sc_ns, sm_ns, matched) = bench_sha256(&payload, iters);
    rows.push(BenchRow {
        name: "sha256_zio",
        bytes: bytes * iters,
        scalar_ns: sc_ns,
        simd_ns: sm_ns,
        matched,
    });

    // 3. BLAKE3 (ZIO checksum)
    let (sc_ns, sm_ns, matched) = bench_blake3(&payload, iters);
    rows.push(BenchRow {
        name: "blake3_zio",
        bytes: bytes * iters,
        scalar_ns: sc_ns,
        simd_ns: sm_ns,
        matched,
    });

    // 4. RAIDZ1 (P) parity + single-column erasure
    let (sc_ns, sm_ns, matched) = bench_raidz1_pq(&payload)?;
    rows.push(BenchRow {
        name: "raidz1_p_erasure",
        bytes,
        scalar_ns: sc_ns,
        simd_ns: sm_ns,
        matched,
    });

    // 5. RAIDZ2 (P + Q) parity + dual-column erasure
    let (sc_ns, sm_ns, matched) = bench_raidz2_pq(&payload)?;
    rows.push(BenchRow {
        name: "raidz2_pq_erasure",
        bytes,
        scalar_ns: sc_ns,
        simd_ns: sm_ns,
        matched,
    });

    let verified = rows.iter().all(|r| r.matched);

    if json {
        write!(
            out,
            "{{\"verified\":{verified},\"bytes\":{bytes},\"caps\":{{\"avx2\":{},\"avx512f\":{},\"sha_ni\":{},\"vaes\":{},\"pclmulqdq\":{}}},\"benchmarks\":[",
            caps_tuple.0, caps_tuple.1, caps_tuple.2, caps_tuple.3, caps_tuple.4
        )
        .map_err(|e| format!("write: {e}"))?;
        for (idx, r) in rows.iter().enumerate() {
            if idx > 0 {
                write!(out, ",").map_err(|e| format!("write: {e}"))?;
            }
            let sc_mib = mib_per_sec(r.bytes, r.scalar_ns);
            let sm_mib = mib_per_sec(r.bytes, r.simd_ns);
            let speedup = if r.simd_ns > 0 {
                r.scalar_ns as f64 / r.simd_ns as f64
            } else {
                1.0
            };
            write!(
                out,
                "{{\"name\":\"{}\",\"bytes\":{},\"scalar_ns\":{},\"simd_ns\":{},\"scalar_mib_s\":{sc_mib:.2},\"simd_mib_s\":{sm_mib:.2},\"speedup\":{speedup:.2},\"match\":{}}}",
                r.name, r.bytes, r.scalar_ns, r.simd_ns, r.matched
            )
            .map_err(|e| format!("write: {e}"))?;
        }
        writeln!(out, "]}}").map_err(|e| format!("write: {e}"))?;
    } else {
        writeln!(
            out,
            "bench-simd (bytes={bytes}, avx2={}, avx512f={}, sha_ni={}, vaes={}):",
            caps_tuple.0, caps_tuple.1, caps_tuple.2, caps_tuple.3
        )
        .map_err(|e| format!("write: {e}"))?;
        for r in &rows {
            let sc_mib = mib_per_sec(r.bytes, r.scalar_ns);
            let sm_mib = mib_per_sec(r.bytes, r.simd_ns);
            let tag = if r.matched { "MATCH" } else { "MISMATCH" };
            writeln!(
                out,
                "  {:<20} scalar={:>8.2} MiB/s  accel={:>8.2} MiB/s  [{tag}]",
                r.name, sc_mib, sm_mib
            )
            .map_err(|e| format!("write: {e}"))?;
        }
        writeln!(out, "verified={verified}").map_err(|e| format!("write: {e}"))?;
    }

    if !verified {
        return Err(String::from(
            "bench-simd differential verification mismatch",
        ));
    }
    Ok(())
}

fn deterministic_payload(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for chunk in out.as_chunks_mut::<8>().0 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    out
}

fn mib_per_sec(bytes: usize, ns: u128) -> f64 {
    if ns == 0 {
        return 0.0;
    }
    let secs = (ns as f64) / 1_000_000_000.0;
    (bytes as f64) / (1024.0 * 1024.0) / secs
}

fn bench_fletcher4(data: &[u8], iters: usize) -> (u128, u128, bool) {
    let t0 = Instant::now();
    let mut scalar_ck = None;
    for _ in 0..iters {
        scalar_ck = fletcher4_native(data).ok();
    }
    let sc_ns = t0.elapsed().as_nanos().max(1);

    let t1 = Instant::now();
    let mut simd_ck = None;
    #[cfg(target_arch = "x86_64")]
    {
        let caps = moss_zfs_simd::CpuSimdCaps::detect();
        for _ in 0..iters {
            simd_ck = moss_zfs_simd::fletcher4_native_simd(data, caps).ok();
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        for _ in 0..iters {
            simd_ck = fletcher4_native(data).ok();
        }
    }
    let sm_ns = t1.elapsed().as_nanos().max(1);

    (sc_ns, sm_ns, scalar_ck.is_some() && scalar_ck == simd_ck)
}

fn bench_sha256(data: &[u8], iters: usize) -> (u128, u128, bool) {
    let t0 = Instant::now();
    let mut scalar_ck = zio_checksum_sha256(data);
    for _ in 1..iters {
        scalar_ck = zio_checksum_sha256(data);
    }
    let sc_ns = t0.elapsed().as_nanos().max(1);

    let t1 = Instant::now();
    let mut simd_ck;
    #[cfg(target_arch = "x86_64")]
    {
        let caps = moss_zfs_simd::CpuSimdCaps::detect();
        simd_ck = moss_zfs_simd::zio_checksum_sha256_simd(data, caps);
        for _ in 1..iters {
            simd_ck = moss_zfs_simd::zio_checksum_sha256_simd(data, caps);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        simd_ck = zio_checksum_sha256(data);
        for _ in 1..iters {
            simd_ck = zio_checksum_sha256(data);
        }
    }
    let sm_ns = t1.elapsed().as_nanos().max(1);

    (sc_ns, sm_ns, scalar_ck == simd_ck)
}

fn bench_blake3(data: &[u8], iters: usize) -> (u128, u128, bool) {
    let salt = [0x42u8; 32];
    let t0 = Instant::now();
    let mut scalar_ck = zio_checksum_blake3_native(&salt, data);
    for _ in 1..iters {
        scalar_ck = zio_checksum_blake3_native(&salt, data);
    }
    let sc_ns = t0.elapsed().as_nanos().max(1);

    let t1 = Instant::now();
    let mut simd_ck;
    #[cfg(target_arch = "x86_64")]
    {
        let caps = moss_zfs_simd::CpuSimdCaps::detect();
        simd_ck = moss_zfs_simd::zio_checksum_blake3_native_simd(&salt, data, caps);
        for _ in 1..iters {
            simd_ck = moss_zfs_simd::zio_checksum_blake3_native_simd(&salt, data, caps);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        simd_ck = zio_checksum_blake3_native(&salt, data);
        for _ in 1..iters {
            simd_ck = zio_checksum_blake3_native(&salt, data);
        }
    }
    let sm_ns = t1.elapsed().as_nanos().max(1);

    (sc_ns, sm_ns, scalar_ck == simd_ck)
}

fn bench_raidz1_pq(payload: &[u8]) -> Result<(u128, u128, bool), String> {
    let col_len = (payload.len() / 2).max(512).next_multiple_of(512);
    let d0 = &payload[..col_len.min(payload.len())];
    let d1 = &payload[payload.len() - d0.len()..];
    let len = d0.len();

    let mut ref_p = vec![0u8; len];
    let t0 = Instant::now();
    for i in 0..len {
        ref_p[i] = d0[i] ^ d1[i];
    }
    let sc_ns = t0.elapsed().as_nanos().max(1);

    let mut moss_p = vec![0u8; len];
    let t1 = Instant::now();
    raidz_generate_parity(RaidzParity::Raidz1, &[d0, d1], &mut moss_p, None)
        .map_err(|e| format!("raidz1 parity: {e}"))?;
    let mut rec_d0 = vec![0u8; len];
    let mut rec_d1 = d1.to_vec();
    let mut rec_p = moss_p.clone();
    raidz_reconstruct_slices(
        RaidzParity::Raidz1,
        &mut [&mut rec_p, &mut rec_d0, &mut rec_d1],
        &[1],
    )
    .map_err(|e| format!("raidz1 reconstruct: {e}"))?;
    let sm_ns = t1.elapsed().as_nanos().max(1);

    let matched = ref_p == moss_p && rec_d0 == d0;
    Ok((sc_ns, sm_ns, matched))
}

fn bench_raidz2_pq(payload: &[u8]) -> Result<(u128, u128, bool), String> {
    let col_len = (payload.len() / 2).max(512).next_multiple_of(512);
    let d0 = &payload[..col_len.min(payload.len())];
    let d1 = &payload[payload.len() - d0.len()..];
    let len = d0.len();

    let mut ref_p = vec![0u8; len];
    let mut ref_q = vec![0u8; len];
    let t0 = Instant::now();
    for i in 0..len {
        ref_p[i] = d0[i] ^ d1[i];
        // OpenZFS RAIDZ2 Q = d0 * 2^0 + d1 * 2^1 in GF(2^8) (poly 0x11d)
        ref_q[i] = d0[i] ^ gf_mul2(d1[i]);
    }
    let sc_ns = t0.elapsed().as_nanos().max(1);

    let mut moss_p = vec![0u8; len];
    let mut moss_q = vec![0u8; len];
    let t1 = Instant::now();
    raidz_generate_parity(
        RaidzParity::Raidz2,
        &[d0, d1],
        &mut moss_p,
        Some(&mut moss_q),
    )
    .map_err(|e| format!("raidz2 parity: {e}"))?;
    let mut rec_d0 = vec![0u8; len];
    let mut rec_d1 = vec![0u8; len];
    let mut rec_p = moss_p.clone();
    let mut rec_q = moss_q.clone();
    raidz_reconstruct_slices(
        RaidzParity::Raidz2,
        &mut [&mut rec_p, &mut rec_q, &mut rec_d0, &mut rec_d1],
        &[2, 3],
    )
    .map_err(|e| format!("raidz2 reconstruct: {e}"))?;
    let sm_ns = t1.elapsed().as_nanos().max(1);

    let matched = ref_p == moss_p && ref_q == moss_q && rec_d0 == d0 && rec_d1 == d1;
    Ok((sc_ns, sm_ns, matched))
}

#[inline]
const fn gf_mul2(b: u8) -> u8 {
    let shifted = b << 1;
    if (b & 0x80) != 0 {
        shifted ^ 0x1d
    } else {
        shifted
    }
}
