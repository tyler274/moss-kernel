#![no_std]
#![no_main]
#![feature(used_with_arg)]
#![feature(likely_unlikely)]
#![feature(sync_unsafe_cell)]
#![allow(internal_features)]
// Wave 1 (TYL-156): x86_64 syscall dispatch (TYL-158) and full boot bring-up
// (TYL-157) are not yet wired to every arch-independent subsystem.
#![cfg_attr(target_arch = "x86_64", allow(dead_code))]
#![cfg_attr(test, feature(core_intrinsics))]
#![feature(custom_test_frameworks)]
#![reexport_test_harness_main = "test_main"]
#![test_runner(crate::testing::test_runner)]

#[cfg(not(target_arch = "x86_64"))]
use alloc::boxed::Box;
use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};
use arch::{Arch, ArchImpl};
use core::panic::PanicInfo;
#[cfg(not(target_arch = "x86_64"))]
use drivers::fdt_prober::get_fdt;
use drivers::fs::register_fs_drivers;
use fs::VFS;
use getargs::{Opt, Options};
#[cfg(not(target_arch = "x86_64"))]
use libkernel::fs::BlockDevice;
use libkernel::{
    CpuOps,
    fs::{OpenFlags, attr::FilePermissions, path::Path, pathbuf::PathBuf},
};
#[cfg(not(target_arch = "x86_64"))]
use libkernel::{
    fs::blk::ramdisk::RamdiskBlkDev,
    memory::{
        address::{PA, VA},
        address_space::{KernAddressSpace, MappedRegion, VirtualMemory},
        paging::permissions::PtePermissions,
        region::{PhysMemoryRegion, VirtMemoryRegion},
    },
};
use log::{error, warn};
use process::ctx::UserCtx;
use sched::syscall_ctx::ProcessCtx;
use sched::{sched_init, spawn_kernel_work, uspc_ret::dispatch_userspace_task};

extern crate alloc;
extern crate moss_macros;

mod arch;
mod bpf;
mod clock;
mod console;
mod drivers;
mod fs;
mod interrupts;
mod kernel;
mod memory;
mod net;
mod process;
mod sched;
mod sync;
#[cfg(test)]
pub mod testing;

#[panic_handler]
fn on_panic(info: &PanicInfo) -> ! {
    ArchImpl::disable_interrupts();

    let panic_msg = info.message();

    #[cfg(target_arch = "x86_64")]
    {
        if let Some(location) = info.location() {
            arch::x86_64::serial::emergency_write_fmt(format_args!(
                "Kernel panicked at {}:{}:{}: {}\n",
                location.file(),
                location.line(),
                location.column(),
                panic_msg
            ));
        } else {
            arch::x86_64::serial::emergency_write_fmt(format_args!(
                "Kernel panicked at unknown location: {panic_msg}\n"
            ));
        }
        arch::x86_64::debug::dump_panic_diagnostics();
        arch::x86_64::serial::emergency_write_fmt(format_args!("CURIE_FC_EXIT=1\n"));
    }

    if let Some(location) = info.location() {
        error!(
            "Kernel panicked at {}:{}:{}: {}",
            location.file(),
            location.line(),
            location.column(),
            panic_msg
        );
    } else {
        error!("Kernel panicked at unknown location: {panic_msg}");
    }

    ArchImpl::power_off();
}

fn init_realtime_clock() {
    // Set time to RTC time if available, or built-in epoch (2026-11-05) on RTC-less
    // microVMs so `UTIME_NOW` and realtime timestamps remain sane.
    if let Some(rtc) = drivers::rtc::get_rtc()
        && let Some(time) = rtc.time()
    {
        clock::realtime::set_date(time);
    } else {
        clock::realtime::set_date(core::time::Duration::from_secs(1_793_885_120));
    }
}

#[cfg(not(target_arch = "x86_64"))]
async fn launch_init(mut ctx: ProcessCtx, mut opts: KOptions) {
    let init = opts
        .init
        .unwrap_or_else(|| panic!("No init specified in kernel command line"));

    let dt = get_fdt();

    let initrd_block_dev: Option<Box<dyn BlockDevice>> = if let Some(chosen) =
        dt.find_nodes("/chosen").next()
        && let Some(start_addr) = chosen
            .find_property("linux,initrd-start")
            .map(|prop| prop.u64())
        && let Some(end_addr) = chosen
            .find_property("linux,initrd-end")
            .map(|prop| prop.u64())
    {
        let region = PhysMemoryRegion::from_start_end_address(
            PA::from_value(start_addr as _),
            PA::from_value(end_addr as _),
        );
        let base = VA::from_value(0xffff_9800_0000_0000);
        let mut kas = ArchImpl::kern_address_space().lock_save_irq();
        kas.map_normal(
            region,
            VirtMemoryRegion::new(base, region.size()),
            PtePermissions::rw(false),
        )
        .unwrap();
        drop(kas);
        // SAFETY: `region` is the bootloader-provided initrd physical range,
        // freshly mapped RW at `base` above, and exclusively owned by this
        // `RamdiskBlkDev`.
        let mapped = unsafe { MappedRegion::from_mapped(base, region.size()) }
            .expect("ramdisk base VA must be non-null");

        Some(Box::new(RamdiskBlkDev::<ArchImpl>::new(mapped).unwrap()))
    } else {
        None
    };

    init_realtime_clock();

    let root_fs = opts
        .root_fs
        .unwrap_or_else(|| panic!("No root FS driver specified in kernel command line"));

    VFS.mount_root(&root_fs, initrd_block_dev)
        .await
        .unwrap_or_else(|e| panic!("Failed to mount root FS: {e}"));

    // Process all automounts.
    for (path, fs) in opts.automounts.iter() {
        let mount_point = VFS
            .resolve_path_absolute(path, VFS.root_inode())
            .await
            .unwrap_or_else(|e| panic!("Could not find automount path: {}. {e}", path.as_str()));

        VFS.mount(mount_point, fs, None)
            .await
            .unwrap_or_else(|e| panic!("Automount failed: {e}"));
    }

    let inode = VFS
        .resolve_path_absolute(&init, VFS.root_inode())
        .await
        .expect("Unable to find init");

    let task = ctx.shared().clone();

    // Ensure that the exec() call applies to init.
    assert!(task.process.tgid.is_init());

    // Now that the root fs has been mounted, set the real root inode as the
    // cwd and root.
    *task.cwd.lock_save_irq() = (VFS.root_inode(), PathBuf::from("/"));
    *task.root.lock_save_irq() = (VFS.root_inode(), PathBuf::from("/"));

    let console = VFS
        .open(
            Path::new("/dev/console"),
            OpenFlags::O_RDWR,
            VFS.root_inode(),
            FilePermissions::empty(),
            &task,
        )
        .await
        .expect("Could not open console for init process");

    {
        let mut fd_table = task.fd_table.lock_save_irq();

        // stdin, stdout, stderr
        fd_table
            .insert(console.clone())
            .expect("Could not clone FD");
        fd_table
            .insert(console.clone())
            .expect("Could not clone FD");
        fd_table
            .insert(console.clone())
            .expect("Could not clone FD");
    }

    #[cfg(test)]
    test_main();

    drop(task);

    let mut init_args = vec![init.as_str().to_string()];

    init_args.append(&mut opts.init_args);

    process::exec::kernel_exec(&mut ctx, init.as_path(), inode, init_args, vec![])
        .await
        .expect("Could not launch init process");
}

/// Block-device bus that provided the mounted root filesystem.
#[cfg(target_arch = "x86_64")]
enum RootDiskSource {
    Virtio(usize),
    Nvme(alloc::string::String),
}

/// Scans attached VirtIO (skipping `skip_virtio_idx`) and NVMe (skipping
/// `skip_nvme_name`) block devices and mounts the first valid OpenZFS pool at
/// `mount_point`.
#[cfg(target_arch = "x86_64")]
async fn mount_first_zfs_block_device(
    mount_point: alloc::sync::Arc<dyn libkernel::fs::Inode>,
    skip_virtio_idx: Option<usize>,
    skip_nvme_name: Option<&str>,
    target_path: &str,
) -> bool {
    let mut scan_idx = 0usize;
    while let Some(extra_blk) = drivers::virtio::block_device(scan_idx) {
        if skip_virtio_idx != Some(scan_idx)
            && VFS
                .mount(mount_point.clone(), "zfs", Some(extra_blk))
                .await
                .is_ok()
        {
            log::info!("Mounted ZFS pool at {target_path} from virtio-blk disk #{scan_idx}");
            return true;
        }
        scan_idx += 1;
    }
    for nvme_name in drivers::nvme::nvme_partition_names()
        .into_iter()
        .chain(drivers::nvme::nvme_device_names())
    {
        if skip_nvme_name == Some(nvme_name.as_str()) {
            continue;
        }
        if let Some(nvme_blk) = drivers::nvme::nvme_block_device_by_name(&nvme_name)
            && VFS
                .mount(mount_point.clone(), "zfs", Some(nvme_blk))
                .await
                .is_ok()
        {
            log::info!("Mounted ZFS pool at {target_path} from NVMe device {nvme_name}");
            return true;
        }
    }
    false
}

#[cfg(target_arch = "x86_64")]
async fn launch_x86_64_init(mut ctx: ProcessCtx, mut opts: KOptions) {
    init_realtime_clock();
    let explicit_init = opts.init.is_some();
    let mut init = opts.init.unwrap_or_else(|| PathBuf::from("/bin/usertest"));

    let explicit_root_fs = opts.root_fs.is_some();
    let root_fs = opts.root_fs.unwrap_or_else(|| "ext4fs".to_string());
    let uefi_boot = arch::x86_64::boot::pvh::is_uefi_boot();

    // Probe discovered VirtIO block devices in order. On UEFI boot, disk 0 (`vda`)
    // is often the GPT FAT32 EFI System Partition (ESP), so scan remaining disks
    // for a valid root filesystem and fall back to embedded Ring-3 smoke if only
    // an ESP is attached. When an encrypted ZFS root or TPM2 boot key is requested,
    // fail closed and never fall back to an unencrypted root or Ring-3 smoke.
    let boot_key_handoff = arch::x86_64::boot::pvh::take_boot_key();
    let require_encrypted_root =
        opts.zfs_tpm_require || opts.zfs_tpm_handle.is_some() || boot_key_handoff.is_some();
    let mut root_disk: Option<RootDiskSource> = None;
    let mut last_mount_err = None;
    let mut idx = 0usize;

    if require_encrypted_root {
        if root_fs != "zfs" {
            panic!("Encrypted TPM root requires --rootfs=zfs (got {root_fs})");
        }
        let target_dataset = opts.zfs_root_dataset.as_deref().unwrap_or("rpool/root");
        let Some(mut handoff) = boot_key_handoff else {
            panic!("Encrypted ZFS root \"{target_dataset}\" requires TPM2 boot key handoff");
        };
        let raw_handoff = moss_zfs::RawBootKeyHandoff {
            magic: handoff.magic,
            version: handoff.version,
            flags: handoff.flags,
            key_len: handoff.key_len,
            tpm_handle: handoff.tpm_handle,
            tpm_rc: handoff.tpm_rc,
            key: handoff.key,
        };
        handoff.key.fill(0);
        core::hint::black_box(&handoff.key);
        let sealed_key =
            moss_zfs::consume_and_zeroize_handoff(raw_handoff, target_dataset, opts.zfs_tpm_handle)
                .unwrap_or_else(|e| {
                    panic!("Refusing boot: encrypted ZFS root key validation failed ({e})")
                });

        while let Some(blk_dev) = drivers::virtio::block_device(idx) {
            let fs_id = VFS.alloc_fs_id();
            match drivers::fs::zfs::MossZfsFilesystem::mount_encrypted_root(
                blk_dev,
                fs_id,
                &sealed_key,
            ) {
                Ok(fs) => {
                    VFS.mount_root_fs(fs)
                        .await
                        .unwrap_or_else(|e| panic!("Failed to install encrypted root FS: {e}"));
                    root_disk = Some(RootDiskSource::Virtio(idx));
                    log::info!(
                        "Mounted encrypted ZFS root \"{target_dataset}\" from virtio-blk disk #{idx}"
                    );
                    break;
                }
                Err(e) => {
                    last_mount_err = Some(e);
                    idx += 1;
                }
            }
        }
        if root_disk.is_none() {
            for nvme_name in drivers::nvme::nvme_partition_names()
                .into_iter()
                .chain(drivers::nvme::nvme_device_names())
            {
                let Some(blk_dev) = drivers::nvme::nvme_block_device_by_name(&nvme_name) else {
                    continue;
                };
                let fs_id = VFS.alloc_fs_id();
                match drivers::fs::zfs::MossZfsFilesystem::mount_encrypted_root(
                    blk_dev,
                    fs_id,
                    &sealed_key,
                ) {
                    Ok(fs) => {
                        VFS.mount_root_fs(fs)
                            .await
                            .unwrap_or_else(|e| panic!("Failed to install encrypted root FS: {e}"));
                        log::info!(
                            "Mounted encrypted ZFS root \"{target_dataset}\" from NVMe device {nvme_name}"
                        );
                        root_disk = Some(RootDiskSource::Nvme(nvme_name));
                        break;
                    }
                    Err(e) => {
                        last_mount_err = Some(e);
                    }
                }
            }
        }
        drop(sealed_key);
        if root_disk.is_none() {
            panic!(
                "Refusing boot: failed to mount encrypted ZFS root \"{target_dataset}\" ({last_mount_err:?})"
            );
        }
    } else {
        let zfs_mount_opts = (root_fs == "zfs")
            .then_some(opts.zfs_root_dataset.as_deref())
            .flatten()
            .map(|ds| alloc::format!("dataset={ds}"));
        while let Some(blk_dev) = drivers::virtio::block_device(idx) {
            let mount_res = if let Some(ref mo) = zfs_mount_opts {
                VFS.mount_root_with_options(&root_fs, Some(blk_dev), Some(mo.as_str()))
                    .await
            } else {
                VFS.mount_root(&root_fs, Some(blk_dev)).await
            };
            match mount_res {
                Ok(()) => {
                    root_disk = Some(RootDiskSource::Virtio(idx));
                    if idx > 0 {
                        log::info!(
                            "Mounted x86_64 root FS ({root_fs}) from virtio-blk disk #{idx}"
                        );
                    }
                    break;
                }
                Err(e) => {
                    last_mount_err = Some(e);
                    idx += 1;
                }
            }
        }
    }

    let Some(mounted_root_disk) = root_disk else {
        if uefi_boot && !explicit_root_fs {
            log::info!(
                "UEFI boot: no {root_fs} rootfs on attached block device(s) (ESP-only); launching embedded Ring-3 smoke"
            );
            arch::x86_64::boot::ring3_smoke::launch_ring3_smoke_init(ctx).await;
            return;
        }
        panic!("Failed to mount x86_64 root FS ({root_fs}): {last_mount_err:?}");
    };
    let skip_virtio_idx = match &mounted_root_disk {
        RootDiskSource::Virtio(i) => Some(*i),
        RootDiskSource::Nvme(_) => None,
    };
    let skip_nvme_name = match &mounted_root_disk {
        RootDiskSource::Nvme(name) => Some(name.as_str()),
        RootDiskSource::Virtio(_) => None,
    };

    if opts.automounts.is_empty() {
        for (path, fs_name) in [
            ("/dev", "devfs"),
            ("/tmp", "tmpfs"),
            ("/proc", "procfs"),
            ("/sys", "sysfs"),
        ] {
            if let Ok(mount_point) = VFS
                .resolve_path_absolute(Path::new(path), VFS.root_inode())
                .await
            {
                VFS.mount(mount_point, fs_name, None)
                    .await
                    .unwrap_or_else(|e| panic!("Default automount {path} ({fs_name}) failed: {e}"));
            }
        }
    } else {
        for (path, fs_name) in opts.automounts.iter() {
            let mount_point = VFS
                .resolve_path_absolute(path, VFS.root_inode())
                .await
                .unwrap_or_else(|e| {
                    panic!("Could not find automount path: {}. {e}", path.as_str())
                });

            if fs_name == "zfs" {
                let mounted = mount_first_zfs_block_device(
                    mount_point,
                    skip_virtio_idx,
                    skip_nvme_name,
                    path.as_str(),
                )
                .await;
                if !mounted {
                    panic!(
                        "Automount failed: no valid OpenZFS pool found for {}",
                        path.as_str()
                    );
                }
            } else {
                let blk = if fs_name == "squashfs" {
                    drivers::virtio::block_device(skip_virtio_idx.map_or(0, |i| i + 1))
                } else {
                    None
                };

                VFS.mount(mount_point, fs_name, blk)
                    .await
                    .unwrap_or_else(|e| panic!("Automount failed: {e}"));
            }
        }
    }

    // If another VirtIO block device carries a SquashFS 4.0 image (`hsqs`)
    // and `/nix/store` exists on the rootfs without an explicit squashfs
    // automount, mount it automatically so NixOS closures are immediately usable.
    if !opts.automounts.iter().any(|(_, fs)| fs == "squashfs")
        && let Ok(nix_store_mp) = VFS
            .resolve_path_absolute(Path::new("/nix/store"), VFS.root_inode())
            .await
    {
        let mut scan_idx = 0usize;
        while let Some(extra_blk) = drivers::virtio::block_device(scan_idx) {
            if skip_virtio_idx != Some(scan_idx) {
                let mut magic_buf = vec![0u8; extra_blk.block_size()];
                if extra_blk.read(0, &mut magic_buf).await.is_ok()
                    && magic_buf.len() >= 4
                    && u32::from_le_bytes([magic_buf[0], magic_buf[1], magic_buf[2], magic_buf[3]])
                        == libkernel::fs::filesystems::squashfs::SQUASHFS_MAGIC
                {
                    match VFS.mount(nix_store_mp, "squashfs", Some(extra_blk)).await {
                        Ok(()) => {
                            log::info!(
                                "Auto-mounted SquashFS /nix/store from virtio-blk disk #{scan_idx}"
                            );
                        }
                        Err(e) => {
                            log::warn!(
                                "Skipping SquashFS auto-mount on /nix/store (disk #{scan_idx}): {e}"
                            );
                        }
                    }
                    break;
                }
            }
            scan_idx += 1;
        }
    }

    // If `/zfs` exists on rootfs without an explicit `zfs` automount, scan extra
    // VirtIO/NVMe block devices and mount the first valid OpenZFS pool.
    if !opts.automounts.iter().any(|(_, fs)| fs == "zfs")
        && let Ok(zfs_mp) = VFS
            .resolve_path_absolute(Path::new("/zfs"), VFS.root_inode())
            .await
    {
        let _ = mount_first_zfs_block_device(zfs_mp, skip_virtio_idx, skip_nvme_name, "/zfs").await;
    }

    let inode = match VFS.resolve_path_absolute(&init, VFS.root_inode()).await {
        Ok(inode) => inode,
        Err(e) => {
            if !explicit_init {
                let fallback = PathBuf::from("/sbin/init");
                if let Ok(fb) = VFS.resolve_path_absolute(&fallback, VFS.root_inode()).await {
                    init = fallback;
                    fb
                } else {
                    panic!("Unable to find init {}: {e}", init.as_str());
                }
            } else {
                panic!("Unable to find init {}: {e}", init.as_str());
            }
        }
    };

    let task = ctx.shared().clone();
    assert!(task.process.tgid.is_init());

    *task.cwd.lock_save_irq() = (VFS.root_inode(), PathBuf::from("/"));
    *task.root.lock_save_irq() = (VFS.root_inode(), PathBuf::from("/"));

    let console = VFS
        .open(
            Path::new("/dev/console"),
            OpenFlags::O_RDWR,
            VFS.root_inode(),
            FilePermissions::empty(),
            &task,
        )
        .await
        .expect("Could not open /dev/console for x86_64 init process");

    {
        let mut fd_table = task.fd_table.lock_save_irq();
        fd_table.insert(console.clone()).expect("stdin fd");
        fd_table.insert(console.clone()).expect("stdout fd");
        fd_table.insert(console).expect("stderr fd");
    }

    drop(task);

    let mut init_args = vec![init.as_str().to_string()];
    init_args.append(&mut opts.init_args);

    process::exec::kernel_exec(&mut ctx, init.as_path(), inode, init_args, vec![])
        .await
        .expect("Could not launch x86_64 init process");
}

#[cfg(target_arch = "x86_64")]
async fn run_x86_64_nvme_gpu_smoke() {
    use libkernel::fs::BlockDevice;

    let acpi_tables = arch::x86_64::acpi::tables();
    let pci_devs = drivers::pci::devices();
    let has_nvme = pci_devs
        .iter()
        .any(|d| d.class_code == 0x01 && d.subclass == 0x08 && d.prog_if == 0x02);
    let has_virtio_gpu = pci_devs
        .iter()
        .any(|d| d.vendor_id == 0x1AF4 && (d.device_id == 0x1050 || d.class_code == 0x03));
    let has_xhci = pci_devs
        .iter()
        .any(|d| d.class_code == 0x0C && d.subclass == 0x03 && d.prog_if == 0x30);

    let pat_msr = unsafe { arch::x86_64::cpu_ops::rdmsr(arch::x86_64::cpu_ops::IA32_PAT) };
    assert_eq!(
        pat_msr,
        libkernel::arch::x86_64::memory::pg_descriptors::IA32_PAT_DEFAULT_WITH_WC,
        "IA32_PAT MSR did not configure WC at index 4"
    );

    if let Some(gpu) = pci_devs
        .iter()
        .find(|d| d.vendor_id == 0x1AF4 && d.device_id == 0x1050)
    {
        for (i, bar_opt) in gpu.bars.iter().enumerate() {
            if let Some(bar @ libkernel::pci::PciBar::Memory { prefetchable, .. }) = *bar_opt {
                let (va, sz) = drivers::pci::map_bar(bar).expect("virtio-gpu BAR map failed");
                log::info!(
                    "nvme-gpu-smoke: virtio-gpu BAR{i} mapped va=0x{:x} size=0x{sz:x} wc={prefetchable}",
                    va.value()
                );
            }
        }
    }

    assert!(
        !acpi_tables.ecam_segments().is_empty(),
        "ACPI MCFG ECAM missing"
    );
    assert!(acpi_tables.fadt.present, "ACPI FADT missing");
    assert!(has_nvme, "PCIe NVMe controller not enumerated");
    assert!(has_virtio_gpu, "PCIe virtio-gpu-pci not enumerated");
    assert!(has_xhci, "PCIe qemu-xhci not enumerated");

    let nvme = drivers::nvme::primary_nvme_device().expect("NVMe device not attached");
    assert!(nvme.block_count() >= 1024, "NVMe capacity too small");

    // Test 1: 4 KiB (PRP1 + optional PRP2) write + flush + read-back verification.
    let lba_sz = nvme.block_size();
    let io_blocks = 4096 / lba_sz;
    let mut tx_4k = vec![0u8; 4096];
    for (i, b) in tx_4k.iter_mut().enumerate() {
        *b = ((i * 37) ^ 0xA5) as u8;
    }
    nvme.write(8, &tx_4k).await.expect("NVMe 4KiB write failed");
    nvme.sync().await.expect("NVMe sync failed");
    let mut rx_4k = vec![0u8; 4096];
    nvme.read(8, &mut rx_4k)
        .await
        .expect("NVMe 4KiB read failed");
    assert_eq!(rx_4k, tx_4k, "NVMe 4KiB readback mismatch");

    // Test 2: 16 KiB multi-page (PRP1 + PRP-list) write + read-back verification.
    let mut tx_16k = vec![0u8; 16 * 1024];
    for (i, b) in tx_16k.iter_mut().enumerate() {
        *b = ((i * 13) ^ 0x5C) as u8;
    }
    nvme.write((8 + io_blocks * 4) as u64, &tx_16k)
        .await
        .expect("NVMe 16KiB PRP-list write failed");
    let mut rx_16k = vec![0u8; 16 * 1024];
    nvme.read((8 + io_blocks * 4) as u64, &mut rx_16k)
        .await
        .expect("NVMe 16KiB PRP-list read failed");
    assert_eq!(rx_16k, tx_16k, "NVMe 16KiB PRP-list readback mismatch");
    assert!(
        nvme.irq_count() > 0,
        "Expected hardware MSI-X/MSI interrupts from NVMe completions"
    );

    if acpi_tables.ivrs.is_some() {
        let iommu_summary = drivers::iommu::amd_vi::summary()
            .expect("ACPI IVRS present but AMD-Vi IOMMU failed to initialize");
        assert!(iommu_summary.unit_count >= 1);
        assert!(iommu_summary.cmd_completions >= 1);
        assert_eq!(
            iommu_summary.config_errors, 0,
            "AMD-Vi reported IOMMU configuration errors during NVMe PRP DMA"
        );
        assert_eq!(
            iommu_summary.total_events, 0,
            "AMD-Vi reported unexpected fault events during NVMe PRP DMA"
        );
        // Moss has no xHCI driver, so the qemu-xhci function issues no DMA and
        // can be bound to a scratch domain without disturbing a live device.
        let idle_xhci = pci_devs
            .iter()
            .find(|d| d.class_code == 0x0C && d.subclass == 0x03 && d.prog_if == 0x30)
            .map(|d| d.bdf);
        drivers::iommu::amd_vi::run_domain_command_selftest(idle_xhci)
            .expect("AMD-Vi domain page table, bind and teardown selftest failed");
        let after = drivers::iommu::amd_vi::summary().expect("AMD-Vi summary");
        assert_eq!(
            (after.total_events, after.config_errors),
            (0, 0),
            "AMD-Vi reported events during the domain bind selftest"
        );
    }

    let amd_vi_units = drivers::iommu::amd_vi::summary().map_or(0, |s| s.unit_count);
    let nvidia_gpus = drivers::gpu::nvidia::chardev::attached_gpus().len();
    arch::x86_64::serial::write_fmt(format_args!(
        "[nvme-gpu-smoke] PASS: ecam_segs={}, pcie_devs={}, fadt={}, ivrs={}, amd_vi_units={}, nvidia_gpus={}, pat=0x{:x}, nvme=\"{}\" ({}x{}B), irq_mode={:?}, msi_irqs={}\n",
        acpi_tables.ecam_segments().len(),
        pci_devs.len(),
        acpi_tables.fadt.present,
        acpi_tables.ivrs.is_some(),
        amd_vi_units,
        nvidia_gpus,
        pat_msr,
        nvme.model(),
        nvme.block_count(),
        nvme.block_size(),
        nvme.interrupt_mode(),
        nvme.irq_count(),
    ));
    arch::x86_64::serial::write_fmt(format_args!("MOSS_NVME_GPU_SMOKE_PASS\n"));
    arch::x86_64::serial::write_fmt(format_args!("CURIE_FC_EXIT=0\n"));
    ArchImpl::power_off();
}

struct KOptions {
    init: Option<PathBuf>,
    root_fs: Option<String>,
    automounts: Vec<(PathBuf, String)>,
    init_args: Vec<String>,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    trace_syscalls: bool,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    debug_faults: bool,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    nvme_gpu_smoke: bool,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    zfs_root_dataset: Option<String>,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    zfs_tpm_handle: Option<u32>,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    zfs_tpm_require: bool,
}

fn normalize_rootfs_name(name: &str) -> String {
    match name {
        "ext4" => "ext4fs".to_string(),
        other => other.to_string(),
    }
}

fn push_automount(automounts: &mut Vec<(PathBuf, String)>, spec: &str) {
    if let Some((path, fs)) = spec.split_once(',') {
        automounts.push((PathBuf::from(path), fs.to_string()));
    } else {
        error!("Ignoring malformed automount spec: {spec}");
    }
}

fn parse_args(args: &str) -> KOptions {
    let mut kopts = KOptions {
        init: None,
        root_fs: None,
        automounts: Vec::new(),
        init_args: Vec::new(),
        trace_syscalls: false,
        debug_faults: false,
        nvme_gpu_smoke: false,
        zfs_root_dataset: None,
        zfs_tpm_handle: None,
        zfs_tpm_require: false,
    };

    // Separate Moss `--option` arguments from standard Linux/Firecracker
    // positional key=value tokens (`console=ttyS0`, `virtio_mmio.device=...`,
    // `root=/dev/vda`, `init=/bin/usertest`) so `getargs` does not stop early
    // on non-option tokens.
    let mut moss_tokens: Vec<&str> = Vec::new();
    let mut iter = args.split_whitespace();
    while let Some(tok) = iter.next() {
        if tok.starts_with('-') {
            moss_tokens.push(tok);
            if !tok.contains('=')
                && matches!(
                    tok,
                    "--init"
                        | "--init-arg"
                        | "--rootfs"
                        | "--automount"
                        | "--zfs-root-dataset"
                        | "--zfs-tpm-handle"
                        | "--zfs-tpm-pcrs"
                )
                && let Some(val) = iter.next()
            {
                moss_tokens.push(val);
            }
        } else if let Some(val) = tok.strip_prefix("init=") {
            kopts.init = Some(PathBuf::from(val));
        } else if let Some(val) = tok.strip_prefix("root=")
            && val.starts_with("/dev/vd")
            && kopts.root_fs.is_none()
        {
            kopts.root_fs = Some("ext4fs".to_string());
        }
    }

    let mut opts = Options::new(moss_tokens.into_iter());
    loop {
        match opts.next_opt() {
            Ok(Some(arg)) => match arg {
                Opt::Long("init") => kopts.init = Some(PathBuf::from(opts.value().unwrap())),
                Opt::Long("init-arg") => kopts.init_args.push(opts.value().unwrap().to_string()),
                Opt::Long("rootfs") => {
                    kopts.root_fs = Some(normalize_rootfs_name(opts.value().unwrap()));
                }
                Opt::Long("automount") => {
                    push_automount(&mut kopts.automounts, opts.value().unwrap());
                }
                Opt::Long("trace-syscalls") => kopts.trace_syscalls = true,
                Opt::Long("debug-faults") => kopts.debug_faults = true,
                Opt::Long("nvme-gpu-smoke") | Opt::Long("pcie-smoke") => {
                    kopts.nvme_gpu_smoke = true;
                }
                Opt::Long("drm-uinput-smoke") => {
                    if kopts.init.is_none() {
                        kopts.init = Some(PathBuf::from("/sbin/init"));
                    }
                }
                Opt::Long("zfs-root-dataset") => {
                    let val = opts.value().unwrap();
                    if let Err(err) = moss_zfs::validate_root_dataset_name(val) {
                        panic!("Refusing boot: {err}");
                    }
                    kopts.zfs_root_dataset = Some(val.to_string());
                }
                Opt::Long("zfs-tpm-handle") => {
                    let val = opts.value().unwrap();
                    let handle = moss_zfs::parse_tpm_handle(val)
                        .unwrap_or_else(|err| panic!("Refusing boot: {err}"));
                    kopts.zfs_tpm_handle = Some(handle);
                }
                Opt::Long("zfs-tpm-pcrs") => {
                    // Consumed by `moss-uefi` before `ExitBootServices`.
                    let _ = opts.value();
                }
                Opt::Long("zfs-tpm-require") => kopts.zfs_tpm_require = true,
                Opt::Long(x) => warn!("Unknown option {x}"),
                Opt::Short(x) => warn!("Unknown option {x}"),
            },
            Ok(None) => return kopts,
            Err(e) => error!("Could not parse option: {e}, ignoring."),
        }
    }
}

pub fn kmain(args: String, ctx_frame: *mut UserCtx) {
    #[cfg(target_arch = "x86_64")]
    {
        if let Err(err) = moss_zfs::reject_cmdline_key_material(&args) {
            panic!("Refusing boot: {err}");
        }
        register_fs_drivers();
        let kopts = parse_args(&args);
        arch::x86_64::debug::set_trace_syscalls(kopts.trace_syscalls);
        arch::x86_64::debug::set_debug_faults(kopts.debug_faults);
        log::info!(
            "Moss kmain online on {} ({}), cmdline=\"{}\", init={:?}, rootfs={:?}",
            ArchImpl::name(),
            env!("MOSS_VERSION"),
            args,
            kopts.init.as_ref().map(|p| p.as_str()),
            kopts.root_fs.as_deref(),
        );
        arch::x86_64::boot::smp::run_elymalloc_smp_stress_test();
        drivers::pci::probe_all(&args);
        drivers::iommu::probe_x86_64(&args);
        drivers::nvme::probe_pci_nvme();
        drivers::virtio::probe_x86_64(&args);
        net::rtl8126::probe_pci_rtl8126();
        drivers::gpu::nvidia::probe_pci_nvidia();

        // Transition all CPUs into Moss's EEVDF scheduler and launch init from the
        // attached VirtIO block rootfs (or fall back to the embedded Ring-3 smoke
        // ELF64 on tmpfs when booted with `--no-rootfs`).
        ArchImpl::disable_interrupts();
        sched_init();
        arch::x86_64::boot::smp::enter_scheduler_on_aps();

        {
            let mut ctx = unsafe { ProcessCtx::from_current() };
            let ctx2 = unsafe { ctx.clone() };
            if kopts.nvme_gpu_smoke {
                spawn_kernel_work(&mut ctx, run_x86_64_nvme_gpu_smoke());
            } else if drivers::virtio::primary_block_device().is_some() {
                spawn_kernel_work(&mut ctx, launch_x86_64_init(ctx2, kopts));
            } else {
                spawn_kernel_work(
                    &mut ctx,
                    arch::x86_64::boot::ring3_smoke::launch_ring3_smoke_init(ctx2),
                );
            }
        }

        dispatch_userspace_task(ctx_frame);
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        sched_init();

        register_fs_drivers();

        let kopts = parse_args(&args);

        {
            // SAFETY: kmain is called prior to init being launched. Thefore, we
            // will be the only access to `ctx` at this point.
            let mut ctx = unsafe { ProcessCtx::from_current() };
            let ctx2 = unsafe { ctx.clone() };

            spawn_kernel_work(&mut ctx, launch_init(ctx2, kopts));
        }

        dispatch_userspace_task(ctx_frame);
    }
}
