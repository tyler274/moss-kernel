# moss

![Miss Pink Elf mark](etc/elysia-miss-pink-elf.svg)

![Architecture](https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64%20%7C%20riscv64-blue)
![Language](https://img.shields.io/badge/language-Rust%202024-orange)
![License](https://img.shields.io/badge/license-MIT-yellow)

![Moss Boot Demo](etc/moss_demo.gif)

This kernel is part of the Elysia-branded stack, named with Miss Pink Elf.

**moss** is an asynchronous, Unix-like, Linux-compatible kernel written in Rust.
Originally created by Matthew Leach for AArch64, this fork expands `moss` toward
full `x86_64` workstation and microVM bring-up, a pure-Rust OpenZFS core, hard
real-time and INTEGRITY-style safety isolation, hardware virtualization, and
continuous formal verification.

## Current Status — What Works Today

### Architectures & Boot

* **`x86_64`**
  * SMP APIC and TSC-Deadline timers, PVH Firecracker microVMs, and a UEFI
    PE32+ UKI stub (`uefi-stub`) for Sprout Secure Boot.
  * **223 Linux `x86_64` syscalls** dispatched via `SYSCALL`/`SYSRET`.
  * Zen 5 CPU feature enablement behind `CPUID` with fallbacks (`SMAP`,
    `ERMS`/`FSRM` `copy_user`, `FSGSBASE`, `RDSEED`, `CLZERO`, `MOVDIR*`,
    `XSAVE`).
  * `ElyMalloc` kernel heap integration and native `ElyLD` linking support.
* **`AArch64`**
  * Boots QEMU `virt` from EL2 with SMP, GICv2/v3, PL011 UART, and firmware
    PSCI poweroff.
  * **200 Linux `aarch64` syscalls**.
  * Runs dynamically linked Arch/Alpine Linux userspace (`bash`, BusyBox,
    coreutils, `ps`, `top`, `strace`).
* **`RISC-V64`** (early bring-up)
  * `crates/libkernel-riscv64` and `crates/moss-riscv64-virt` boot S-mode on
    QEMU `virt` with Sv39 `W^X` paging, OpenSBI HSM SMP, and U-mode PID 1.

### Async Core & Multi-Crate Workspace

* Non-trivial syscalls are written as Rust `async` functions; spinlocks cannot
  be held across `.await` points, and `.interruptable()` lets signals cleanly
  interrupt pending waits.
* **30 modular crates** under `crates/`, including:
  * `libkernel-core`, `libkernel-cpu`, `libkernel-pci`, `libkernel-proc`,
    `libkernel-sync`, `libkernel-memory`, `libkernel-arch`, `libkernel-vfs`,
    `libkernel-fs-{ext4,fat32,squashfs,tmpfs}`, `libkernel-proc-vm`,
    `libkernel-riscv64`, `libkernel-rt`, `libkernel-ftmr`, `libkernel-ntsync`,
    `libkernel-security`, `libkernel-ttd`, `libkernel-vmm`, `libkernel-perf`,
    and `libkernel-rdma`.
  * `moss-ostd`: audited unsafe TCB primitives (`MmioRegion`, `DmaBuffer`, and
    the `x86_64` `.__moss_ex_table` exception-fixup table).
  * `moss-zfs`, `moss-zfs-simd`, `moss-zfs-ioctl`, `moss-zfs-cli`.
  * `moss-bhyve`, `moss-ttd`, `moss-riscv64-virt`.
* Thin `libkernel` facade crate synced with upstream **`v0.2.3`** (including
  `PerCpu` `UnsafeCell` ownership).

### Memory, Virtualization & Security

* Full MMU, VMA tree, Copy-on-Write (`CoW`), shared anonymous `mmap`,
  `mseal(2)` permanent VMA sealing, and `ElyMalloc` `ArenaQuota` partition caps.
* `AMD-V SVM` + `NPT` + nested SVM (`/dev/kvm`), `AMD-Vi` IOMMU per-VM DMA
  domain binding with revoke-before-free teardown, and Capsicum-sandboxed
  one-process-per-VM `moss-bhyve`.
* `Landlock` v1 rename-safe filesystem enforcement, Capsicum capability mode
  and FD rights, and a `seccomp-bpf` model.

### Real-Time, Safety Isolation & Opt-In Segfault Recovery

* Multi-class scheduler supporting `SCHED_DEADLINE` (EDF/CBS),
  `SCHED_FIFO`/`SCHED_RR`, and EEVDF, paired with Priority-Inheritance locks
  (`PiMutex` / `FUTEX_LOCK_PI`).
* INTEGRITY-style separation partitions with capability ACLs, Health Monitor
  telemetry (`/proc/kdebug`), and L3 CAT mask tracking (fail-closed on
  unenforceable masks).
* **Opt-in, fail-closed-by-default segfault recovery**:
  * Ring-0 `.__moss_ex_table` (`fixup_exception`, `copy_user`, MMIO probes,
    `kdebug_peek`).
  * Ring-3 `prctl(PR_MOSS_SET_FAULT_POLICY)` supporting `FailClosed` (default),
    `PosixSigsegv`, `SafeResumeCheckpoint`, and warm/cold `RestartPartition`,
    bounded by an anti-livelock `RecoveryBudget` and monotone quarantine latch.
* Pure-safe `crates/libkernel-ftmr` implementing 2oo3/TMR, 2oo2 COM/MON,
  Mid-Value Select, Byzantine `OM(1)`, fault-tolerant midpoint clock sync, and
  an ingress Bus Guardian policer.

### Filesystems & Pure-Rust ZFS (`Moss-ZFS`)

* VFS with `ext4`, `fat32`, `squashfs`, `tmpfs`, `overlayfs`, `procfs`,
  `sysfs`, `cgroup2`, `devfs`, `pidfs`, `nvme`, and `virtio-blk`.
* Pure-Rust `moss-zfs` stack (`moss-zfs-simd`, `moss-zfs-ioctl`,
  `moss-zfs-cli`) supporting read-write encrypted datasets (`/dev/zfs` key
  delivery with OpenZFS round-trip interop) and read-write `RAIDZ1`/`RAIDZ2`
  pools.

### Graphics, RDMA, Compatibility & Debugging

* `virtio-gpu` / DRM GEM with PRIME `dma-buf` export and import.
* NVIDIA `AD102` GSP-RM message-queue framing and typed post-`INIT_DONE` RPC
  layer (validated against host fake GSP).
* `/dev/infiniband/uverbs0` legacy write ABI backed by the verified RDMA
  resource DAG and DMA-pin model in `crates/libkernel-rdma`.
* `/dev/ntsync` NT synchronization primitives in `crates/libkernel-ntsync`.
* `crates/libkernel-perf` / `/proc/moss_trace` and `crates/libkernel-ttd` /
  `moss-ttd` time-travel debugging core.

### Formal Verification & Proof-Carrying CI

A monotonic CI ratchet (`formal/proof-ratchet.json`) tracks verification
coverage and enforces zero unjustified escapes:

* **153 Verus SMT proof functions** across 31 files in `formal/verus/`
* **191 Kani CBMC harnesses**
* **39 Loom DPOR concurrency tests**
* **693 Miri Tree Borrows tests** (+ **21 doctests**)
* Automated whole-statement TCB `unsafe`-share ratcheting

## Planned Roadmap (Remaining Goals)

### Bare-Metal Workstation Bring-Up & Hardware Drivers

* Full Cyrene NixOS desktop boot via Sprout UEFI Secure Boot.
* Multi-level PCIe switch fabric (AMD 600/800 + ASMedia ASM4242), ACPI fTPM,
  PSP/CCP, SMBus, and hwmon sensors.
* Realtek `RTL8126` 5GbE Ethernet plus daily virtual/VPN networking
  (`tun`/`tap`, WireGuard, `bridge`/`veth`, `nftables`).
* Full 6x xHCI (AMD Zen 5, Promontory21, ASM4242), USB4/Thunderbolt 3 router,
  HID/gamepads/`hidraw`/`usbfs`/`uinput`.
* Storage stack: NVMe Host Memory Buffer (HMB), USB Attached SCSI (`uas`),
  AHCI SATA, `dm-crypt`, `xfs`, and `btrfs`.
* Audio & video: isochronous USB audio (Focusrite Scarlett 4i4 Gen 4, ALC408x),
  PCIe HDA, UVC webcams, and `v4l2loopback`.
* NVIDIA RTX 4090 GSP-RM to full display, seamless closed-source Linux NVIDIA
  driver support via `moss-linuxkpi` / `moss-nv-shim`, secondary AMD Radeon
  610M iGPU, and MediaTek MT7925 Wi-Fi 7 & Bluetooth (with kill-switch parity).

### Compressed RAM & Zen 5 Acceleration

* Safe in-kernel `AVX-512` `KernelFpuGuard` and SIMD compression backends.
* Pure-Rust `libkernel-zswap` (`zsmalloc`-style pool, virtual swap slots,
  large anonymous folios, `LZ4`/`ZSTD`), `/dev/zram*`, `MGLRU` reclaim,
  ephemeral `VAES` swap encryption, and cooperative `Moss-ZFS` ARC watermark
  coordination.

### Networking & High-Assurance RDMA

* Full TCP/IP, UDP, and QUIC networking stack.
* SoftRoCE (`rxe`), RoCEv2 (ECN/DCQCN), Ultra Ethernet Transport (`UET`),
  `mlx5`-class hardware NIC drivers, and GPUDirect RDMA.

### Deep Exploit Mitigations & Hypervisor Core Isolation

* Randomized 64-bit KVA & direct-map removal, `ElyLD` KARL / FG-KASLR,
  `pinsyscalls` / `XOM`, Rust `kcfi` + Zen 5 `CET SHSTK`, `ASI`, and
  `memfd_secret(2)`.
* Hypervisor-enforced Core Isolation built on `Moss-VMM`: `VBS`/`VSM`
  (`VTL0`/`VTL1`), `HVCI` accelerated by Zen 5 `AMD GMET`, `VTL1` Credential /
  Key Guard (keeping `Moss-ZFS`/TPM2/swap keys outside `VTL0` NPT), Kernel DMA
  Protection, SBAT-style Vulnerable Driver Blocklist (BYOVD), and optional
  `AMD SKINIT` DRTM Secure Launch.
* Configurable profiles (`strict` / `balanced` / `performance` /
  `rt-deterministic`) with mandatory ON-vs-OFF throughput, gaming, RDMA, and
  hard-RT WCET benchmarking.

### Userspace Compatibility, Cross-OS & Browser Oracles

* Multi-distro drop-in matrix: NixOS, Debian, Ubuntu, Fedora, Bazzite, and
  CachyOS.
* Windows PE/COFF + Wine/Proton/DXVK acceleration (`SUD`, `futex_waitv`,
  `casefold`, `WoW64`/`ARM64EC`).
* macOS Mach-O / Darwin ABI + Metal-over-Vulkan bridge and bidirectional
  `x86_64 <-> ARM64` binary translation.
* `.#curie-browser-oracle`: automated usability tests for unmodified Linux (and
  later Windows and macOS) Chromium, Firefox, and Electron apps with full
  sandboxing, JIT/Wasm, WebGL2/WebGPU, IPC, and CDP/input verification.

### Real-Time, Segfault Recovery UX & Safety-Critical Voting

* `userfaultfd(2)` (`UFFD_USER_MODE_ONLY`) and x86_64 `MPK`/`PKRU`.
* Scoped CoW memory checkpointing (`VMA_CHECKPOINT_COW`), true cold partition
  reset (golden CoW address space, FD watermark, `FUTEX_OWNER_DIED` wakeup),
  `moss_fault_info` diagnostics, and audited stack-safe trampolines.
* Developer SDKs: `moss-recover` Rust crate (`guard` / `#[ffi_sandbox]`),
  `<moss/recover.h>` C/C++ library, and `moss-guard` NixOS/systemd integration.
* Visual 4-D `moss-studio` reversible debugging workbench (TimeMachine +
  EventAnalyzer) over serial/`vsock`/TCP.
* AMC 20-193 multi-core isolation and multi-VM 2oo3/TMR/Byzantine voting with
  online replica reintegration.

### Multi-Arch Expansion & Capstone

* Complete `AArch64` and `RISC-V64` bare-metal parity.
* Future ports to `LoongArch64`, `PowerPC64LE`, and `s390x`.
* Final capstone rename to **Elysia Kernel**.

## Building, Running & Verifying

Use the reproducible Nix dev shell (`nix develop`) and `just` recipes from
`Justfile`:

```bash
# Enter the dev shell (provides pinned Rust, QEMU, tools)
nix develop

# Bare-metal kernel builds
just build-x86_64            # x86_64 kernel (rust-lld)
just build-x86_64-elyld      # x86_64 kernel linked with ElyLD
just build-uefi-x86_64       # Self-contained PE32+ UKI (build/moss-x86_64.efi)
just build-arm64             # AArch64 kernel

# Fast edit-check & tests
just check-fast              # Workspace check using parallel frontend
just test-unit               # Host unit tests for libkernel workspace crates
just verify-kani             # Tier 2 Kani formal verification proofs
just ci-tier0                # fmt, clippy (all targets), unit tests & links

# Create rootfs image and boot AArch64 in QEMU
just create-image
just run
```

## Contributing

Contributions are welcome across drivers, syscalls, formal proofs, testing
oracles, and multi-arch ports. Pull requests are checked for Linear ticket
traceability (`## Traceability` + `Refs`/`Closes TYL-<n>`).

## License

Distributed under the MIT License. See [LICENSE](LICENSE) for details:
Copyright 2025 Matthew Leach, Copyright 2026 Tyler Port.
