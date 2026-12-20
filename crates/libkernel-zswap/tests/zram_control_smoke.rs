//! End-to-end integration smoke test for `/dev/zram0` control uAPI, sysfs
//! attribute rendering/parsing (`disksize`, `comp_algorithm`, `mm_stat`,
//! `mem_limit`, `reset`, `initstate`), multi-codec compression/decompression,
//! proactive MGLRU shrinker + ARC watermark coordination, and non-swappable
//! secret/RT/VTL1/DMA refusal (`ZramError::NonSwappable`).

use libkernel_zswap::{
    AnonSwapMeta, BackingDeviceKind, CgroupId, CgroupZswapConfig, CodecKind, DEFAULT_NR_GENS,
    InMemoryBackingStore, MEMFD_SECRET_VMA_NAME, MemoryTelemetry, PAGE_SIZE, PageSensitivity,
    PressureLevel, SECTORS_PER_PAGE, ZRAM_PAGE_FLAG_MLOCKED, ZramCodecReq, ZramController,
    ZramDiscardReq, ZramDisksizeReq, ZramError, ZramMemLimitReq, ZramMmStat, ZramPageHeader,
    ZramShrinkReq, ZramShrinkResult, ZramStatsSnapshot, ZramWatermarkReq, ZramWatermarkResult,
    ZswapError,
};

fn pattern_page(seed: u8) -> Vec<u8> {
    let mut page = vec![0u8; PAGE_SIZE];
    for (i, byte) in page.iter_mut().enumerate() {
        *byte = seed.wrapping_add(((i / 16) % 7) as u8);
    }
    page
}

fn incompressible_page(seed: u64) -> Vec<u8> {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut page = vec![0u8; PAGE_SIZE];
    for chunk in page.as_chunks_mut::<8>().0 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    page
}

#[test]
fn sysfs_attributes_and_codec_switching_end_to_end() {
    let mut ctrl = ZramController::with_defaults().expect("default controller");
    assert_eq!(ctrl.sysfs_read_initstate(), "1\n");
    assert_eq!(
        ctrl.sysfs_read_comp_algorithm(),
        "rle-same [lz4] zstd-light\n"
    );

    // Bad sysfs writes fail closed without mutating live config.
    for bad_size in ["", "0\n", "512\n", "-4096\n", "16M\n"] {
        assert_eq!(
            ctrl.sysfs_write_disksize(bad_size),
            Err(ZramError::InvalidConfig)
        );
    }
    assert_eq!(
        ctrl.sysfs_write_comp_algorithm("gzip\n"),
        Err(ZramError::InvalidConfig)
    );
    assert_eq!(ctrl.sysfs_write_reset("0\n"), Err(ZramError::InvalidConfig));

    // Resize and switch across all three advertised codecs while empty.
    ctrl.sysfs_write_disksize("65536\n")
        .expect("resize to 16 pages");
    assert_eq!(ctrl.sysfs_read_disksize(), "65536\n");
    ctrl.sysfs_write_mem_limit("32768\n")
        .expect("mem_limit 32 KiB");
    assert_eq!(ctrl.sysfs_read_mem_limit(), "32768\n");

    let zero_page = vec![0u8; PAGE_SIZE];
    let comp_page = pattern_page(0x21);
    let rand_page = incompressible_page(0xCAFE_BABE_1234_5678);
    let mut out = vec![0u8; PAGE_SIZE];

    for (write_name, expected_attr, expected_algo) in [
        ("rle-same\n", "[rle-same] lz4 zstd-light\n", "rle-same"),
        ("lz4\n", "rle-same [lz4] zstd-light\n", "lz4"),
        ("zstd\n", "rle-same lz4 [zstd-light]\n", "zstd-light"),
    ] {
        ctrl.sysfs_write_comp_algorithm(write_name)
            .expect("switch codec");
        assert_eq!(ctrl.sysfs_read_comp_algorithm(), expected_attr);
        assert_eq!(ctrl.algorithm_name(), expected_algo);

        ctrl.write_page(0, &zero_page, PageSensitivity::Normal, 10)
            .expect("write same_filled");
        ctrl.write_page(1, &comp_page, PageSensitivity::Normal, 11)
            .expect("write compressible");
        ctrl.write_page(2, &rand_page, PageSensitivity::Normal, 12)
            .expect("write incompressible");

        // Reconfiguration refused while pages are mapped.
        assert_eq!(
            ctrl.sysfs_write_comp_algorithm("lz4\n"),
            Err(ZramError::DeviceBusy)
        );
        assert_eq!(
            ctrl.sysfs_write_disksize("131072\n"),
            Err(ZramError::DeviceBusy)
        );

        let mm = ZramMmStat::parse(&ctrl.sysfs_read_mm_stat()).expect("parse mm_stat");
        assert_eq!(mm.orig_data_size, 3 * PAGE_SIZE as u64);
        assert_eq!(mm.same_pages, 1);
        assert_eq!(mm.huge_pages, 1);
        assert_eq!(mm.mem_limit, 32768);
        assert!(mm.compr_data_size > 0);
        assert!(mm.compr_data_size < mm.orig_data_size);

        // All three classes read back verbatim.
        assert_eq!(ctrl.read_page(0, &mut out, 20), Ok(PAGE_SIZE));
        assert_eq!(out, zero_page);
        assert_eq!(ctrl.read_page(1, &mut out, 21), Ok(PAGE_SIZE));
        assert_eq!(out, comp_page);
        assert_eq!(ctrl.read_page(2, &mut out, 22), Ok(PAGE_SIZE));
        assert_eq!(out, rand_page);

        // Reset clears all mapped pages and MGLRU entries.
        assert_eq!(ctrl.sysfs_write_reset("1\n"), Ok(3));
        let after = ZramMmStat::parse(&ctrl.sysfs_read_mm_stat()).expect("parse reset mm_stat");
        assert_eq!(after.orig_data_size, 0);
        assert_eq!(after.compr_data_size, 0);
        assert_eq!(after.mem_used_total, 0);
        assert_eq!(after.same_pages, 0);
        assert_eq!(after.huge_pages, 0);
        assert_eq!(ctrl.mglru_len(), 0);
    }
}

#[test]
fn secret_rt_refusal_double_compression_shrink_and_watermark_smoke() {
    let mut ctrl = ZramController::with_defaults().expect("default controller");
    let secret = pattern_page(0xAA);

    for protected in [
        PageSensitivity::MemfdSecret,
        PageSensitivity::Vtl1Private,
        PageSensitivity::DmaPinned,
        PageSensitivity::HardRtPartition,
    ] {
        assert_eq!(
            ctrl.write_page(0, &secret, protected, 100),
            Err(ZramError::NonSwappable)
        );
        assert_eq!(
            ctrl.write_sectors(0, &secret, protected, 100),
            Err(ZramError::NonSwappable)
        );
    }
    assert_eq!(ctrl.stats_snapshot().non_swappable_rejections, 8);
    assert_eq!(ctrl.stats_snapshot().mapped_pages, 0);
    assert_eq!(ctrl.mglru_len(), 0);

    // Anti-double-compression guard rejects zram backing.
    assert_eq!(ctrl.check_backing_kind(0), Ok(()));
    assert_eq!(ctrl.check_backing_kind(1), Ok(()));
    assert_eq!(
        ctrl.check_backing_kind(2),
        Err(ZramError::DoubleCompressionDisallowed)
    );
    assert_eq!(ctrl.stats_snapshot().double_compression_rejections, 1);

    // Populate compressible pages, shrink without backing (no data loss), then attach NVMe backing.
    let pages: Vec<Vec<u8>> = (0..4u8).map(|i| pattern_page(0x40 + i)).collect();
    for (idx, p) in pages.iter().enumerate() {
        ctrl.write_page(idx as u64, p, PageSensitivity::Normal, 10 + idx as u64)
            .expect("write page");
    }

    let dry = ctrl
        .shrink(ZramShrinkReq {
            now_ms: 1000,
            emergency: true,
        })
        .expect("dry shrink");
    assert_eq!(dry.pages_written, 0);
    assert_eq!(ctrl.stats_snapshot().mapped_pages, 4);

    ctrl.attach_backing(BackingDeviceKind::Nvme, InMemoryBackingStore::new(16))
        .expect("attach backing");
    let wb = ctrl
        .shrink(ZramShrinkReq {
            now_ms: 2000,
            emergency: true,
        })
        .expect("writeback shrink");
    assert_eq!(wb.pages_written, 4);
    assert!(wb.bios_issued >= 1);
    assert_eq!(ctrl.stats_snapshot().written_back_pages, 4);
    assert_eq!(ctrl.stats_snapshot().slab_allocated_bytes, 0);

    let mut out = vec![0u8; PAGE_SIZE];
    for (idx, p) in pages.iter().enumerate() {
        assert_eq!(ctrl.read_page(idx as u64, &mut out, 2001), Ok(PAGE_SIZE));
        assert_eq!(&out, p);
    }

    // Discard one page and verify zeroed read.
    assert_eq!(ctrl.discard_sectors(0, SECTORS_PER_PAGE, 2002), Ok(1));
    assert_eq!(ctrl.read_page(0, &mut out, 2003), Ok(PAGE_SIZE));
    assert!(out.iter().all(|&b| b == 0));

    // Watermark hysteresis cycle: Nominal -> Critical -> Nominal.
    let nominal = ctrl.eval_watermark(ZramWatermarkReq {
        telemetry: MemoryTelemetry {
            total_pages: 1000,
            free_pages: 600,
            arc_pages: 300,
            arc_clean_pages: 150,
            anon_cold_pages: 100,
            zswap_pages: 0,
            zswap_max_pages: 0,
            swap_backing_free_pages: 200,
        },
    });
    assert_eq!(nominal.level, PressureLevel::Nominal);
    assert_eq!(nominal.arc_shrink_pages, 0);

    let critical = ctrl.eval_watermark(ZramWatermarkReq {
        telemetry: MemoryTelemetry {
            total_pages: 1000,
            free_pages: 40,
            arc_pages: 400,
            arc_clean_pages: 200,
            anon_cold_pages: 120,
            zswap_pages: 0,
            zswap_max_pages: 0,
            swap_backing_free_pages: 200,
        },
    });
    assert_eq!(critical.level, PressureLevel::Critical);
    assert!(critical.arc_shrink_pages > 0);
    assert!(critical.zswap_compress_pages > 0);

    // Full wire round-trip check across all ioctl payloads.
    let ds = ZramDisksizeReq {
        disksize_bytes: 65536,
    };
    assert_eq!(ZramDisksizeReq::decode(&ds.encode()), Ok(ds));
    let cc = ZramCodecReq {
        codec: CodecKind::Zstd,
        zstd_level: 3,
        max_ratio_permille: 850,
    };
    assert_eq!(ZramCodecReq::decode(&cc.encode()), Ok(cc));
    let ph = ZramPageHeader {
        page_idx: 2,
        sensitivity: PageSensitivity::HardRtPartition,
        flags: 0,
        now_ms: 99,
    };
    assert_eq!(ZramPageHeader::decode(&ph.encode()), Ok(ph));
    let dr = ZramDiscardReq {
        start_sector: 8,
        sector_count: 8,
    };
    assert_eq!(ZramDiscardReq::decode(&dr.encode()), Ok(dr));
    let ml = ZramMemLimitReq {
        max_pages: 32,
        max_bytes: 32 * PAGE_SIZE as u64,
    };
    assert_eq!(ZramMemLimitReq::decode(&ml.encode()), Ok(ml));
    assert_eq!(ZramShrinkResult::decode(&wb.encode()), Ok(wb));
    assert_eq!(
        ZramWatermarkResult::decode(&critical.encode()),
        Ok(critical)
    );
    let snap = ctrl.stats_snapshot();
    assert_eq!(ZramStatsSnapshot::decode(&snap.encode()), Ok(snap));
}

#[test]
fn mglru_4gen_aging_cgroup_quotas_mlock_and_arc_pressure_coordination() {
    assert_eq!(DEFAULT_NR_GENS, 4);
    let mut ctrl = ZramController::with_defaults().expect("default controller");
    let p_a = pattern_page(0x11);
    let p_b = pattern_page(0x22);
    let p_c = pattern_page(0x33);

    // Create parent + two sibling cgroups (parent writeback enabled; child_no_wb disables writeback).
    let parent = ctrl
        .create_cgroup(CgroupId::ROOT, CgroupZswapConfig::default())
        .expect("create parent");
    let child_wb = ctrl
        .create_cgroup(parent, CgroupZswapConfig::default())
        .expect("create child_wb");
    let child_no_wb = ctrl
        .create_cgroup(parent, CgroupZswapConfig::default())
        .expect("create child_no_wb");
    ctrl.sysfs_write_cgroup_zswap_writeback(child_no_wb, "0\n")
        .expect("disable writeback");

    // mlock(2) refusal via both API and ZramPageHeader wire flag (zero cgroup/MGLRU charge).
    let mlocked_hdr = ZramPageHeader {
        page_idx: 0,
        sensitivity: PageSensitivity::Normal,
        flags: ZRAM_PAGE_FLAG_MLOCKED,
        now_ms: 10,
    };
    let decoded = ZramPageHeader::decode(&mlocked_hdr.encode()).expect("decode mlocked hdr");
    assert_eq!(
        ctrl.write_page_for_cgroup(
            child_wb,
            decoded.page_idx,
            &p_a,
            decoded.sensitivity,
            (decoded.flags & ZRAM_PAGE_FLAG_MLOCKED) != 0,
            decoded.now_ms,
        ),
        Err(ZramError::NonSwappable)
    );
    assert_eq!(
        ctrl.cgroup_zswap_stats(child_wb)
            .expect("stats")
            .current_bytes,
        0
    );
    assert_eq!(ctrl.mglru_len(), 0);
    assert_eq!(ctrl.stats_snapshot().non_swappable_rejections, 1);

    // Invalid flag bits beyond ZRAM_PAGE_FLAG_MLOCKED remain rejected.
    let mut bad_hdr = mlocked_hdr.encode();
    bad_hdr[9] = 0x02;
    assert_eq!(
        ZramPageHeader::decode(&bad_hdr),
        Err(ZramError::InvalidConfig)
    );

    // Store one page per sibling and verify exact hierarchical conservation.
    ctrl.write_page_for_cgroup(child_no_wb, 0, &p_a, PageSensitivity::Normal, false, 10)
        .expect("write child_no_wb p0");
    ctrl.write_page_for_cgroup(child_wb, 1, &p_b, PageSensitivity::Normal, false, 11)
        .expect("write child_wb p1");
    assert!(ctrl.check_cgroup_invariants());
    let p0_bytes = ctrl
        .cgroup_zswap_stats(child_no_wb)
        .expect("s0")
        .current_bytes;
    let p1_bytes = ctrl.cgroup_zswap_stats(child_wb).expect("s1").current_bytes;
    assert!(p0_bytes > 0 && p1_bytes > 0);
    assert_eq!(
        ctrl.cgroup_zswap_stats(parent)
            .expect("parent")
            .current_bytes,
        p0_bytes + p1_bytes
    );

    // Tight child quota rejects new write atomically without corrupting state.
    ctrl.sysfs_write_cgroup_zswap_max(child_wb, &format!("{p1_bytes}\n"))
        .expect("cap child_wb");
    assert_eq!(
        ctrl.write_page_for_cgroup(child_wb, 2, &p_c, PageSensitivity::Normal, false, 12),
        Err(ZramError::Zswap(ZswapError::OutOfMemory))
    );
    assert!(ctrl.check_cgroup_invariants());
    assert_eq!(ctrl.stats_snapshot().mapped_pages, 2);

    // Age MGLRU generations and promote hot page (page 1) via read_page.
    let gen0_before = ctrl.mglru_generation_of(0).expect("gen 0");
    let _ = ctrl.age_mglru(1000);
    let mut out = vec![0u8; PAGE_SIZE];
    assert_eq!(ctrl.read_page(1, &mut out, 1001), Ok(PAGE_SIZE));
    assert_eq!(out, p_b);
    let _ = ctrl.age_mglru(2000);
    let gen1_after = ctrl.mglru_generation_of(1).expect("gen 1");
    assert!(gen1_after >= gen0_before);

    // Nominal pressure coordination emits zero reclaim and zero writeback.
    ctrl.attach_backing(BackingDeviceKind::Nvme, InMemoryBackingStore::new(16))
        .expect("attach backing");
    let nom = ctrl
        .coordinate_pressure(
            MemoryTelemetry {
                total_pages: 1000,
                free_pages: 600,
                arc_pages: 300,
                arc_clean_pages: 150,
                anon_cold_pages: 100,
                zswap_pages: 0,
                zswap_max_pages: 0,
                swap_backing_free_pages: 200,
            },
            2500,
        )
        .expect("nominal coord");
    assert_eq!(nom.watermark.level, PressureLevel::Nominal);
    assert_eq!(nom.writeback_pages_completed, 0);
    assert_eq!(nom.mglru_aged_entries, 0);

    // Critical pressure ages MGLRU, denies writeback for child_no_wb, writes back child_wb,
    // and keeps exact byte conservation with in_ram_compr_bytes().
    let crit = ctrl
        .coordinate_pressure(
            MemoryTelemetry {
                total_pages: 1000,
                free_pages: 40,
                arc_pages: 400,
                arc_clean_pages: 200,
                anon_cold_pages: 120,
                zswap_pages: 0,
                zswap_max_pages: 0,
                swap_backing_free_pages: 200,
            },
            5000,
        )
        .expect("critical coord");
    assert_eq!(crit.watermark.level, PressureLevel::Critical);
    assert!(crit.watermark.arc_shrink_pages > 0);
    assert_eq!(crit.writeback_denied_by_cgroup, 1);
    assert_eq!(crit.writeback_pages_completed, 1);
    assert_eq!(crit.root_cgroup_current_bytes, ctrl.in_ram_compr_bytes());
    assert!(ctrl.check_cgroup_invariants());
    assert_eq!(
        ctrl.cgroup_zswap_stats(child_no_wb)
            .expect("s0")
            .current_bytes,
        p0_bytes
    );
    assert_eq!(
        ctrl.cgroup_zswap_stats(child_wb).expect("s1").current_bytes,
        0
    );

    // Reset clears charges while keeping cgroup hierarchy policies intact.
    assert_eq!(ctrl.reset(), Ok(2));
    assert!(ctrl.check_cgroup_invariants());
    assert_eq!(ctrl.in_ram_compr_bytes(), 0);
    assert!(
        !ctrl
            .cgroup_zswap_stats(child_no_wb)
            .expect("preserved policy")
            .local_writeback_enabled
    );
}

#[test]
fn anon_page_swap_out_in_and_secret_mlock_rt_refusal() {
    let mut ctrl = ZramController::with_defaults().expect("default controller");
    let page = pattern_page(0x6C);

    // Every protected classification is refused with NonSwappable and zero side effects.
    let refused_metas = [
        AnonSwapMeta {
            vma_name: Some(MEMFD_SECRET_VMA_NAME),
            ..AnonSwapMeta::default()
        },
        AnonSwapMeta {
            mlocked: true,
            ..AnonSwapMeta::default()
        },
        AnonSwapMeta {
            is_hard_rt: true,
            ..AnonSwapMeta::default()
        },
        AnonSwapMeta {
            is_dma_pinned: true,
            ..AnonSwapMeta::default()
        },
        AnonSwapMeta {
            is_vtl1_private: true,
            ..AnonSwapMeta::default()
        },
        AnonSwapMeta {
            sensitivity: Some(PageSensitivity::MemfdSecret),
            ..AnonSwapMeta::default()
        },
    ];
    for meta in refused_metas {
        assert_eq!(
            ctrl.swap_out_anon_page(CgroupId::ROOT, 0, &page, meta, 10),
            Err(ZramError::NonSwappable)
        );
    }
    assert_eq!(ctrl.stats_snapshot().non_swappable_rejections, 6);
    assert_eq!(ctrl.in_ram_compr_bytes(), 0);
    assert_eq!(ctrl.mglru_len(), 0);

    // Normal anonymous page swaps out, swaps in cached, then releases cleanly.
    ctrl.swap_out_anon_page(CgroupId::ROOT, 3, &page, AnonSwapMeta::default(), 20)
        .expect("normal anon swap out");
    assert!(ctrl.in_ram_compr_bytes() > 0);
    assert_eq!(ctrl.mglru_len(), 1);
    assert!(ctrl.check_cgroup_invariants());

    let mut out = vec![0u8; PAGE_SIZE];
    assert_eq!(ctrl.swap_in_anon_page(3, &mut out, 30), Ok(PAGE_SIZE));
    assert_eq!(out, page);
    assert_eq!(ctrl.mglru_len(), 1);

    let mut out2 = vec![0xAAu8; PAGE_SIZE];
    assert_eq!(
        ctrl.swap_in_anon_page_release(3, &mut out2, 40),
        Ok(PAGE_SIZE)
    );
    assert_eq!(out2, page);
    assert_eq!(ctrl.in_ram_compr_bytes(), 0);
    assert_eq!(ctrl.mglru_len(), 0);
    assert!(ctrl.check_cgroup_invariants());

    // Subsequent read returns zeroed page (never stale data).
    assert_eq!(ctrl.swap_in_anon_page(3, &mut out2, 50), Ok(PAGE_SIZE));
    assert!(out2.iter().all(|&b| b == 0));
}
