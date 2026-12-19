//! UEFI PE32+ EFI-stub / UKI entrypoint (`moss.efi`) for Moss `x86_64`.
//!
//! Boot flow:
//! 1. Log startup banner to UEFI `ConOut` and COM1 (`0x3F8`).
//! 2. Read UTF-16LE `LoadOptions` from `EFI_LOADED_IMAGE_PROTOCOL` (passed by Sprout).
//! 3. Discover ACPI 2.0/1.0 RSDP from `EFI_SYSTEM_TABLE::ConfigurationTable` and
//!    optionally log UEFI GOP framebuffer geometry.
//! 4. Validate the embedded Moss `x86_64` ELF64 (`PT_LOAD` + `.note.Moss` `_start64`).
//! 5. Allocate a `< 1 GiB` Handoff Block (`HvmStartInfo`, `HvmMemmapEntry[128]`,
//!    `cmdline[512]`, 4-level bootstrap page tables mapping `[0, 4 GiB)` identity +
//!    `0xffff_ffff_8000_0000..+1 GiB` higher-half, and 64-bit GDT).
//! 6. Obtain the UEFI memory map, coalesce E820 entries, and call `ExitBootServices`.
//! 7. Copy Moss `PT_LOAD` segments to physical LMA (`0x0010_0000+`), zero `.bss`,
//!    enable `IA32_EFER.NXE` + `CR0.WP`, switch GDT + `CR3`, and jump to `_start64`.

#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]

#[cfg(not(target_os = "uefi"))]
fn main() {}

#[cfg(target_os = "uefi")]
mod efi_entry {
    use core::arch::asm;
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::panic::PanicInfo;
    use core::ptr;

    use moss_uefi::{
        BOOT_KEY_FLAG_ERROR, BOOT_KEY_FLAG_SEALED_TPM, BOOT_KEY_MAGIC, BOOT_KEY_RAW_LEN,
        BOOT_KEY_VERSION, BootTpmConfig, HvmMemmapEntry, HvmModlistEntry, HvmStartInfo,
        MAX_CMDLINE_LEN, MAX_MEMMAP_ENTRIES, MOSS_BOOT_FLAG_BOOT_KEY, MOSS_BOOT_FLAG_UEFI,
        MossBootKeyHandoff, PAGE_SIZE, TPM2_RS_PW, XEN_HVM_START_MAGIC_VALUE,
        build_coalesced_memmap, copy_ascii_cmdline, decode_tpm2_header_rc,
        decode_tpm2_start_policy_session, decode_tpm2_unseal, decode_utf16le_cmdline,
        encode_tpm2_flush_context, encode_tpm2_policy_pcr, encode_tpm2_start_policy_session,
        encode_tpm2_unseal, parse_moss_elf, parse_tpm_cmdline, ranges_overlap,
        uefi_abi::{
            ACPI_10_TABLE_GUID, ACPI_20_TABLE_GUID, ALLOCATE_ANY_PAGES, ALLOCATE_MAX_ADDRESS,
            BootServices, EFI_BUFFER_TOO_SMALL, EFI_INVALID_PARAMETER, EFI_LOAD_ERROR,
            EFI_LOADER_DATA, EFI_OUT_OF_RESOURCES, EFI_SUCCESS, GRAPHICS_OUTPUT_PROTOCOL_GUID,
            GraphicsOutputProtocol, Handle, LOADED_IMAGE_PROTOCOL_GUID, LoadedImageProtocol,
            MemoryDescriptor, SimpleTextOutputProtocol, Status, SystemTable, TCG2_PROTOCOL_GUID,
            Tcg2Protocol,
        },
        zeroize_bytes,
    };

    include!(concat!(env!("OUT_DIR"), "/embedded_kernel.rs"));

    const COM1_DATA: u16 = 0x3F8;
    const COM1_LSR: u16 = 0x3FD;
    const MAX_LOW_ALLOC_ADDR: u64 = 0x3FFF_F000;
    const IA32_EFER: u32 = 0xC000_0080;
    const EFER_LME: u64 = 1 << 8;
    const EFER_NXE: u64 = 1 << 11;
    const CR0_WP: u64 = 1 << 16;

    /// 8-page (32 KiB) handoff region allocated below 1 GiB outside the kernel image.
    #[repr(C, align(4096))]
    struct BootHandoffBlock {
        // Page 0 (0x0000..0x1000): PVH handoff struct + memmap + cmdline + modlist + boot key + GDT
        start_info: HvmStartInfo,
        gdt: [u64; 3],
        memmap: [HvmMemmapEntry; MAX_MEMMAP_ENTRIES],
        cmdline: [u8; MAX_CMDLINE_LEN],
        modlist: HvmModlistEntry,
        boot_key: MossBootKeyHandoff,
        _pad0: [u8; 4096 - 56 - 24 - (MAX_MEMMAP_ENTRIES * 24) - MAX_CMDLINE_LEN - 32 - 64],

        // Pages 1..8 (0x1000..0x8000): 4-level bootstrap page tables
        pml4: [u64; 512],
        pdpt_low: [u64; 512],
        pdpt_high: [u64; 512],
        pd_low: [[u64; 512]; 4],
    }

    const _: () = {
        assert!(size_of::<BootHandoffBlock>() == 8 * 4096);
        assert!(core::mem::offset_of!(BootHandoffBlock, pml4) == 4096);
        assert!(core::mem::offset_of!(BootHandoffBlock, pd_low) == 4 * 4096);
    };

    #[repr(C, packed)]
    struct Gdtr {
        limit: u16,
        base: u64,
    }

    #[inline]
    unsafe fn outb(port: u16, val: u8) {
        unsafe {
            asm!(
                "out dx, al",
                in("dx") port,
                in("al") val,
                options(nomem, nostack, preserves_flags),
            );
        }
    }

    #[inline]
    unsafe fn inb(port: u16) -> u8 {
        let val: u8;
        unsafe {
            asm!(
                "in al, dx",
                in("dx") port,
                out("al") val,
                options(nomem, nostack, preserves_flags),
            );
        }
        val
    }

    fn com1_init() {
        unsafe {
            outb(COM1_DATA + 1, 0x00); // disable interrupts
            outb(COM1_DATA + 3, 0x80); // DLAB on
            outb(COM1_DATA, 0x01); // 115200 baud divisor low
            outb(COM1_DATA + 1, 0x00); // divisor high
            outb(COM1_DATA + 3, 0x03); // 8N1
            outb(COM1_DATA + 2, 0xC7); // FIFO enable/clear
            outb(COM1_DATA + 4, 0x0B); // DTR + RTS + OUT2
        }
    }

    fn com1_write_byte(b: u8) {
        unsafe {
            for _ in 0..10_000 {
                if (inb(COM1_LSR) & 0x20) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            outb(COM1_DATA, b);
        }
    }

    fn com1_write_str(s: &str) {
        for b in s.bytes() {
            if b == b'\n' {
                com1_write_byte(b'\r');
            }
            com1_write_byte(b);
        }
    }

    fn com1_write_hex(val: u64) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        com1_write_str("0x");
        let mut started = false;
        for shift in (0..16).rev() {
            let nibble = ((val >> (shift * 4)) & 0xf) as usize;
            if nibble != 0 || started || shift == 0 {
                started = true;
                com1_write_byte(HEX[nibble]);
            }
        }
    }

    fn com1_write_dec(mut val: u64) {
        let mut buf = [0u8; 20];
        let mut idx = buf.len();
        if val == 0 {
            com1_write_byte(b'0');
            return;
        }
        while val > 0 {
            idx -= 1;
            buf[idx] = b'0' + (val % 10) as u8;
            val /= 10;
        }
        for &b in &buf[idx..] {
            com1_write_byte(b);
        }
    }

    fn con_out_write(con_out: *mut SimpleTextOutputProtocol, s: &str) {
        if con_out.is_null() {
            return;
        }
        let mut buf = [0u16; 128];
        let mut idx = 0usize;
        for b in s.bytes() {
            if b == b'\n' {
                if idx + 2 >= buf.len() {
                    buf[idx] = 0;
                    unsafe {
                        let _ = ((*con_out).output_string)(con_out, buf.as_ptr());
                    }
                    idx = 0;
                }
                buf[idx] = b'\r' as u16;
                idx += 1;
            }
            if idx + 1 >= buf.len() {
                buf[idx] = 0;
                unsafe {
                    let _ = ((*con_out).output_string)(con_out, buf.as_ptr());
                }
                idx = 0;
            }
            buf[idx] = b as u16;
            idx += 1;
        }
        if idx > 0 {
            buf[idx] = 0;
            unsafe {
                let _ = ((*con_out).output_string)(con_out, buf.as_ptr());
            }
        }
    }

    fn log_line(con_out: *mut SimpleTextOutputProtocol, msg: &str) {
        com1_write_str(msg);
        com1_write_str("\n");
        con_out_write(con_out, msg);
        con_out_write(con_out, "\n");
    }

    fn find_acpi_rsdp(st: &SystemTable) -> u64 {
        if st.configuration_table.is_null() || st.number_of_table_entries == 0 {
            return 0;
        }
        let mut acpi10 = 0u64;
        for i in 0..st.number_of_table_entries {
            let entry = unsafe { *st.configuration_table.add(i) };
            if entry.vendor_guid == ACPI_20_TABLE_GUID {
                return entry.vendor_table as u64;
            }
            if entry.vendor_guid == ACPI_10_TABLE_GUID && acpi10 == 0 {
                acpi10 = entry.vendor_table as u64;
            }
        }
        acpi10
    }

    fn fill_nonce(out: &mut [u8; 32]) {
        for chunk in out.as_chunks_mut::<8>().0 {
            let mut val: u64 = 0;
            let mut ok: u8;
            unsafe {
                asm!(
                    "rdrand {v}",
                    "setc {ok}",
                    v = out(reg) val,
                    ok = out(reg_byte) ok,
                    options(nomem, nostack),
                );
            }
            if ok == 0 {
                let lo: u32;
                let hi: u32;
                unsafe {
                    asm!(
                        "rdtsc",
                        out("eax") lo,
                        out("edx") hi,
                        options(nomem, nostack, preserves_flags),
                    );
                }
                let mut x = (((hi as u64) << 32) | (lo as u64)).wrapping_add(0x9e37_79b9_7f4a_7c15);
                x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                val = x ^ (x >> 31);
            }
            *chunk = val.to_le_bytes();
        }
    }

    fn tpm2_submit(tcg2: *mut Tcg2Protocol, cmd: &[u8], resp: &mut [u8]) -> Result<(), u32> {
        let status = unsafe {
            ((*tcg2).submit_command)(
                tcg2,
                cmd.len() as u32,
                cmd.as_ptr(),
                resp.len() as u32,
                resp.as_mut_ptr(),
            )
        };
        if status != EFI_SUCCESS {
            return Err(0xFFFF_1000 | (status as u32 & 0x0FFF));
        }
        Ok(())
    }

    /// Unseal a 32-byte OpenZFS wrapping key from TPM 2.0 via `EFI_TCG2_PROTOCOL::SubmitCommand`
    /// before `ExitBootServices`. Never logs key bytes and zeroizes all temporary buffers.
    fn unseal_tpm2_key(bs: &BootServices, cfg: BootTpmConfig, out: &mut MossBootKeyHandoff) {
        *out = MossBootKeyHandoff::empty();
        out.magic = BOOT_KEY_MAGIC;
        out.version = BOOT_KEY_VERSION;
        out.tpm_handle = cfg.handle;

        let mut tcg2_ptr: *mut c_void = ptr::null_mut();
        let tcg2_guid = TCG2_PROTOCOL_GUID;
        let status =
            unsafe { (bs.locate_protocol)(&raw const tcg2_guid, ptr::null(), &raw mut tcg2_ptr) };
        if status != EFI_SUCCESS || tcg2_ptr.is_null() {
            out.flags = BOOT_KEY_FLAG_ERROR;
            out.tpm_rc = 0xFFFF_2001;
            com1_write_str("[moss-uefi] TPM2 unseal failed: EFI_TCG2_PROTOCOL unavailable\n");
            return;
        }
        let tcg2 = tcg2_ptr as *mut Tcg2Protocol;

        let mut cmd = [0u8; 64];
        let mut resp = [0u8; 128];
        let mut session_handle = TPM2_RS_PW;
        let mut active_policy_session: Option<u32> = None;

        let result: Result<(), u32> = (|| {
            if let Some(pcr_mask) = cfg.pcr_mask {
                let mut nonce = [0u8; 32];
                fill_nonce(&mut nonce);
                let len =
                    encode_tpm2_start_policy_session(&nonce, &mut cmd).ok_or(0xFFFF_3001u32)?;
                zeroize_bytes(&mut nonce);
                tpm2_submit(tcg2, &cmd[..len], &mut resp)?;
                let sess = decode_tpm2_start_policy_session(&resp)?;
                active_policy_session = Some(sess);

                let len = encode_tpm2_policy_pcr(sess, pcr_mask, &mut cmd).ok_or(0xFFFF_3002u32)?;
                tpm2_submit(tcg2, &cmd[..len], &mut resp)?;
                decode_tpm2_header_rc(&resp)?;
                session_handle = sess;
            }

            let len =
                encode_tpm2_unseal(cfg.handle, session_handle, &mut cmd).ok_or(0xFFFF_3003u32)?;
            tpm2_submit(tcg2, &cmd[..len], &mut resp)?;
            // `TPM2_Unseal` with sessionAttributes=0 auto-flushes the policy session on success.
            let unseal_res = decode_tpm2_unseal(&resp, &mut out.key);
            if unseal_res.is_ok() {
                active_policy_session = None;
            }
            unseal_res
        })();

        if let Some(sess) = active_policy_session
            && let Some(len) = encode_tpm2_flush_context(sess, &mut cmd)
        {
            let _ = tpm2_submit(tcg2, &cmd[..len], &mut resp);
        }

        // Unconditionally wipe TPM command and response buffers (which held the key plaintext).
        zeroize_bytes(&mut cmd);
        zeroize_bytes(&mut resp);

        match result {
            Ok(()) => {
                out.flags = BOOT_KEY_FLAG_SEALED_TPM;
                out.key_len = BOOT_KEY_RAW_LEN as u32;
                out.tpm_rc = 0;
                com1_write_str("[moss-uefi] TPM2 unseal OK (handle=");
                com1_write_hex(cfg.handle as u64);
                com1_write_str(")\n");
            }
            Err(rc) => {
                out.zeroize_key();
                out.flags = BOOT_KEY_FLAG_ERROR;
                out.tpm_rc = rc;
                com1_write_str("[moss-uefi] TPM2 unseal FAILED (handle=");
                com1_write_hex(cfg.handle as u64);
                com1_write_str(", rc=");
                com1_write_hex(rc as u64);
                com1_write_str(")\n");
            }
        }
    }

    fn log_gop_info(bs: &BootServices) {
        let mut gop_ptr: *mut c_void = ptr::null_mut();
        let gop_guid = GRAPHICS_OUTPUT_PROTOCOL_GUID;
        let status =
            unsafe { (bs.locate_protocol)(&raw const gop_guid, ptr::null(), &raw mut gop_ptr) };
        if status != EFI_SUCCESS || gop_ptr.is_null() {
            return;
        }
        let gop = unsafe { &*(gop_ptr as *const GraphicsOutputProtocol) };
        if gop.mode.is_null() {
            return;
        }
        let mode = unsafe { &*gop.mode };
        if mode.info.is_null() {
            return;
        }
        let info = unsafe { &*mode.info };
        com1_write_str("[moss-uefi] GOP framebuffer=");
        com1_write_hex(mode.frame_buffer_base);
        com1_write_str(" ");
        com1_write_dec(info.horizontal_resolution as u64);
        com1_write_str("x");
        com1_write_dec(info.vertical_resolution as u64);
        com1_write_str(" stride=");
        com1_write_dec(info.pixels_per_scan_line as u64);
        com1_write_str("\n");
    }

    fn allocate_handoff_block(
        bs: &BootServices,
        kernel_min: u64,
        kernel_max: u64,
    ) -> Result<*mut BootHandoffBlock, Status> {
        let pages = size_of::<BootHandoffBlock>() / (PAGE_SIZE as usize);
        let mut addr = MAX_LOW_ALLOC_ADDR;
        let status = unsafe {
            (bs.allocate_pages)(ALLOCATE_MAX_ADDRESS, EFI_LOADER_DATA, pages, &raw mut addr)
        };
        if status != EFI_SUCCESS {
            return Err(status);
        }
        let end = addr + (size_of::<BootHandoffBlock>() as u64);
        if ranges_overlap(addr, end, kernel_min, kernel_max) {
            // Try a second allocation if the first overlapped the kernel's low physical window.
            let mut retry_addr = MAX_LOW_ALLOC_ADDR;
            let status2 = unsafe {
                (bs.allocate_pages)(
                    ALLOCATE_MAX_ADDRESS,
                    EFI_LOADER_DATA,
                    pages,
                    &raw mut retry_addr,
                )
            };
            if status2 != EFI_SUCCESS {
                return Err(status2);
            }
            let retry_end = retry_addr + (size_of::<BootHandoffBlock>() as u64);
            if ranges_overlap(retry_addr, retry_end, kernel_min, kernel_max) {
                return Err(EFI_OUT_OF_RESOURCES);
            }
            addr = retry_addr;
        }
        let ptr = addr as *mut BootHandoffBlock;
        unsafe {
            ptr::write_bytes(ptr as *mut u8, 0, size_of::<BootHandoffBlock>());
        }
        Ok(ptr)
    }

    fn stage_elf_if_overlapping(
        bs: &BootServices,
        elf: &[u8],
        kernel_min: u64,
        kernel_max: u64,
    ) -> Result<(*const u8, usize), Status> {
        let src_start = elf.as_ptr() as u64;
        let src_end = src_start.saturating_add(elf.len() as u64);
        // Copy out of the PE image if it overlaps the kernel LMA destination or sits above 4 GiB.
        if !ranges_overlap(src_start, src_end, kernel_min, kernel_max) && src_end <= 0x1_0000_0000 {
            return Ok((elf.as_ptr(), elf.len()));
        }
        let pages = elf.len().div_ceil(PAGE_SIZE as usize);
        let mut staging_pa = MAX_LOW_ALLOC_ADDR;
        let mut status = unsafe {
            (bs.allocate_pages)(
                ALLOCATE_MAX_ADDRESS,
                EFI_LOADER_DATA,
                pages,
                &raw mut staging_pa,
            )
        };
        if status != EFI_SUCCESS
            || ranges_overlap(
                staging_pa,
                staging_pa + (pages as u64) * PAGE_SIZE,
                kernel_min,
                kernel_max,
            )
        {
            staging_pa = 0;
            status = unsafe {
                (bs.allocate_pages)(
                    ALLOCATE_ANY_PAGES,
                    EFI_LOADER_DATA,
                    pages,
                    &raw mut staging_pa,
                )
            };
            if status != EFI_SUCCESS {
                return Err(status);
            }
        }
        unsafe {
            ptr::copy_nonoverlapping(elf.as_ptr(), staging_pa as *mut u8, elf.len());
        }
        Ok((staging_pa as *const u8, elf.len()))
    }

    fn populate_bootstrap_tables(handoff: &mut BootHandoffBlock) {
        const PTE_PRESENT_RW: u64 = 0x003;
        const PTE_HUGE_2M_RW: u64 = 0x083;

        let pdpt_low_pa = (&raw const handoff.pdpt_low).addr() as u64;
        let pdpt_high_pa = (&raw const handoff.pdpt_high).addr() as u64;

        handoff.pml4[0] = pdpt_low_pa | PTE_PRESENT_RW;
        handoff.pml4[511] = pdpt_high_pa | PTE_PRESENT_RW;

        for pd_idx in 0..4usize {
            let pd_pa = (&raw const handoff.pd_low[pd_idx]).addr() as u64;
            handoff.pdpt_low[pd_idx] = pd_pa | PTE_PRESENT_RW;
            for (entry_idx, slot) in handoff.pd_low[pd_idx].iter_mut().enumerate() {
                let phys = ((pd_idx as u64) * 512 + (entry_idx as u64)) * 0x0020_0000;
                *slot = phys | PTE_HUGE_2M_RW;
            }
        }

        // Higher-half -2 GiB..-1 GiB (0xffff_ffff_8000_0000..+1 GiB) -> physical [0, 1 GiB).
        let pd0_pa = (&raw const handoff.pd_low[0]).addr() as u64;
        handoff.pdpt_high[510] = pd0_pa | PTE_PRESENT_RW;

        // Clean 64-bit GDT matching Moss's `start.S`.
        handoff.gdt = [
            0x0000_0000_0000_0000, // 0x00: null
            0x00af_9a00_0000_ffff, // 0x08: 64-bit kernel CS (L=1, P=1, DPL=0, RX)
            0x00cf_9200_0000_ffff, // 0x10: 64-bit kernel DS (P=1, DPL=0, RW)
        ];
    }

    unsafe fn enter_moss_kernel(
        pml4_pa: u64,
        gdt_pa: u64,
        hvm_start_info_pa: u64,
        entry64_vma: u64,
    ) -> ! {
        let gdtr = Gdtr {
            limit: (3 * size_of::<u64>() - 1) as u16,
            base: gdt_pa,
        };

        unsafe {
            // Enable IA32_EFER.LME | NXE so Moss's higher-half W^X NX PTEs are legal.
            let efer_lo: u32;
            let efer_hi: u32;
            asm!(
                "rdmsr",
                in("ecx") IA32_EFER,
                out("eax") efer_lo,
                out("edx") efer_hi,
                options(nomem, nostack, preserves_flags),
            );
            let efer = (((efer_hi as u64) << 32) | (efer_lo as u64)) | EFER_LME | EFER_NXE;
            asm!(
                "wrmsr",
                in("ecx") IA32_EFER,
                in("eax") efer as u32,
                in("edx") (efer >> 32) as u32,
                options(nomem, nostack, preserves_flags),
            );

            // Ensure CR0.WP is enabled.
            let mut cr0: u64;
            asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
            cr0 |= CR0_WP;
            asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));

            // Load 64-bit GDT, switch CR3 to Moss's 4 GiB identity + higher-half tables,
            // reload CS/DS/ES/SS/FS/GS, pass `hvm_start_info_pa` in RDI, and jump to `_start64`.
            // Registers are pinned explicitly so `ax` segment reloads cannot clobber inputs.
            asm!(
                "cli",
                "cld",
                "lgdt [rcx]",
                "mov cr3, rdx",
                "mov ax, 0x10",
                "mov ds, ax",
                "mov es, ax",
                "mov ss, ax",
                "xor ax, ax",
                "mov fs, ax",
                "mov gs, ax",
                "push 0x08",
                "push rsi",
                "retfq",
                in("rcx") &raw const gdtr,
                in("rdx") pml4_pa,
                in("rsi") entry64_vma,
                in("rdi") hvm_start_info_pa,
                options(noreturn),
            );
        }
    }

    #[unsafe(no_mangle)]
    pub extern "efiapi" fn efi_main(
        image_handle: Handle,
        system_table: *mut SystemTable,
    ) -> Status {
        com1_init();
        if system_table.is_null() {
            return EFI_INVALID_PARAMETER;
        }
        let st = unsafe { &*system_table };
        let con_out = st.con_out;
        if st.boot_services.is_null() {
            return EFI_INVALID_PARAMETER;
        }
        let bs = unsafe { &*st.boot_services };

        // Disable the 5-minute UEFI watchdog timer so firmware won't reset during boot.
        unsafe {
            let _ = (bs.set_watchdog_timer)(0, 0, 0, ptr::null());
        }

        log_line(con_out, "[moss-uefi] Moss x86_64 UEFI EFI-stub starting");
        log_line(con_out, "[moss-uefi] Elysia stack · Miss Pink Elf");

        if EMBEDDED_KERNEL_ELF.is_empty() {
            log_line(
                con_out,
                "[moss-uefi] ERROR: no embedded Moss kernel ELF (set MOSS_KERNEL_ELF at build time)",
            );
            return EFI_LOAD_ERROR;
        }

        let parsed = match parse_moss_elf(EMBEDDED_KERNEL_ELF) {
            Ok(p) => p,
            Err(_) => {
                log_line(
                    con_out,
                    "[moss-uefi] ERROR: invalid embedded Moss ELF64 image",
                );
                return EFI_LOAD_ERROR;
            }
        };

        com1_write_str("[moss-uefi] ELF64 parsed: _start64=");
        com1_write_hex(parsed.entry64_vma);
        com1_write_str(" phys=");
        com1_write_hex(parsed.min_paddr);
        com1_write_str("..");
        com1_write_hex(parsed.max_paddr);
        com1_write_str(" segs=");
        com1_write_dec(parsed.segment_count as u64);
        com1_write_str("\n");

        let rsdp_paddr = find_acpi_rsdp(st);
        com1_write_str("[moss-uefi] ACPI RSDP=");
        com1_write_hex(rsdp_paddr);
        com1_write_str("\n");

        log_gop_info(bs);

        let handoff_ptr = match allocate_handoff_block(bs, parsed.min_paddr, parsed.max_paddr) {
            Ok(p) => p,
            Err(status) => {
                log_line(
                    con_out,
                    "[moss-uefi] ERROR: failed to allocate handoff block",
                );
                return status;
            }
        };
        let handoff = unsafe { &mut *handoff_ptr };

        // Decode kernel command line from UEFI LoadedImage::LoadOptions (passed by Sprout).
        let mut loaded_image_ptr: *mut c_void = ptr::null_mut();
        let mut cmdline_len = 0usize;
        let li_guid = LOADED_IMAGE_PROTOCOL_GUID;
        let li_status = unsafe {
            (bs.handle_protocol)(image_handle, &raw const li_guid, &raw mut loaded_image_ptr)
        };
        if li_status == EFI_SUCCESS && !loaded_image_ptr.is_null() {
            let li = unsafe { &*(loaded_image_ptr as *const LoadedImageProtocol) };
            if !li.load_options.is_null() && li.load_options_size >= 2 {
                let raw = unsafe {
                    core::slice::from_raw_parts(
                        li.load_options as *const u8,
                        li.load_options_size as usize,
                    )
                };
                cmdline_len = decode_utf16le_cmdline(raw, &mut handoff.cmdline);
            }
        }
        if cmdline_len == 0 && !DEFAULT_CMDLINE.is_empty() {
            cmdline_len = copy_ascii_cmdline(DEFAULT_CMDLINE, &mut handoff.cmdline);
        }

        let tpm_cfg = match core::str::from_utf8(&handoff.cmdline[..cmdline_len])
            .map_err(|_| ())
            .and_then(|s| parse_tpm_cmdline(s).map_err(|_| ()))
        {
            Ok(cfg) => cfg,
            Err(()) => {
                log_line(
                    con_out,
                    "[moss-uefi] ERROR: refused invalid or secret-bearing cmdline",
                );
                return EFI_INVALID_PARAMETER;
            }
        };

        com1_write_str("[moss-uefi] cmdline=\"");
        if let Ok(s) = core::str::from_utf8(&handoff.cmdline[..cmdline_len]) {
            com1_write_str(s);
        }
        com1_write_str("\"\n");

        let has_boot_key = if let Some(cfg) = tpm_cfg {
            unseal_tpm2_key(bs, cfg, &mut handoff.boot_key);
            true
        } else {
            false
        };

        let (elf_src_ptr, elf_src_len) = match stage_elf_if_overlapping(
            bs,
            EMBEDDED_KERNEL_ELF,
            parsed.min_paddr,
            parsed.max_paddr,
        ) {
            Ok(v) => v,
            Err(status) => {
                log_line(con_out, "[moss-uefi] ERROR: failed to stage Moss ELF");
                return status;
            }
        };

        // Pre-allocate memory-map buffer BEFORE entering the ExitBootServices loop.
        let mut probe_size = 0usize;
        let mut map_key = 0usize;
        let mut desc_size = 0usize;
        let mut desc_ver = 0u32;
        let probe_status = unsafe {
            (bs.get_memory_map)(
                &raw mut probe_size,
                ptr::null_mut(),
                &raw mut map_key,
                &raw mut desc_size,
                &raw mut desc_ver,
            )
        };
        if probe_status != EFI_BUFFER_TOO_SMALL && probe_status != EFI_SUCCESS {
            log_line(con_out, "[moss-uefi] ERROR: GetMemoryMap probe failed");
            return probe_status;
        }
        let map_buf_bytes = probe_size.saturating_add(8192);
        let map_buf_pages = map_buf_bytes.div_ceil(PAGE_SIZE as usize);
        let mut map_buf_pa = MAX_LOW_ALLOC_ADDR;
        let alloc_status = unsafe {
            (bs.allocate_pages)(
                ALLOCATE_MAX_ADDRESS,
                EFI_LOADER_DATA,
                map_buf_pages,
                &raw mut map_buf_pa,
            )
        };
        if alloc_status != EFI_SUCCESS {
            log_line(
                con_out,
                "[moss-uefi] ERROR: failed to allocate memmap buffer",
            );
            return alloc_status;
        }
        let map_buf_cap = map_buf_pages * (PAGE_SIZE as usize);

        log_line(
            con_out,
            "[moss-uefi] Calling ExitBootServices and handing off to Moss _start64",
        );

        // Standard UEFI GetMemoryMap + ExitBootServices retry loop (zero allocations inside).
        let mut exited = false;
        let mut memmap_entries = 0usize;
        for _ in 0..8 {
            let mut cur_size = map_buf_cap;
            let status = unsafe {
                (bs.get_memory_map)(
                    &raw mut cur_size,
                    map_buf_pa as *mut MemoryDescriptor,
                    &raw mut map_key,
                    &raw mut desc_size,
                    &raw mut desc_ver,
                )
            };
            if status != EFI_SUCCESS {
                return status;
            }

            let raw_map = unsafe { core::slice::from_raw_parts(map_buf_pa as *const u8, cur_size) };
            memmap_entries = build_coalesced_memmap(raw_map, desc_size, &mut handoff.memmap);

            let exit_status = unsafe { (bs.exit_boot_services)(image_handle, map_key) };
            if exit_status == EFI_SUCCESS {
                exited = true;
                break;
            }
            if exit_status != EFI_INVALID_PARAMETER {
                return exit_status;
            }
        }

        if !exited {
            return EFI_LOAD_ERROR;
        }

        // UEFI Boot Services are now terminated — no further firmware calls allowed.
        // Disable interrupts before touching low physical RAM at 0x10_0000+.
        unsafe {
            asm!("cli", "cld", options(nomem, nostack, preserves_flags));
        }

        // Copy Moss PT_LOAD segments to their exact physical LMAs and zero `.bss`.
        let elf_src = unsafe { core::slice::from_raw_parts(elf_src_ptr, elf_src_len) };
        for seg in parsed.load_segments() {
            let dst = seg.phys_addr as *mut u8;
            if seg.file_size > 0 {
                unsafe {
                    ptr::copy_nonoverlapping(
                        elf_src.as_ptr().add(seg.file_offset),
                        dst,
                        seg.file_size,
                    );
                }
            }
            if seg.mem_size > seg.file_size {
                unsafe {
                    ptr::write_bytes(dst.add(seg.file_size), 0, seg.mem_size - seg.file_size);
                }
            }
        }

        // Populate bootstrap page tables (4 GiB identity + higher-half -2 GiB) and GDT.
        populate_bootstrap_tables(handoff);

        let cmdline_pa = (&raw const handoff.cmdline).addr() as u64;
        let memmap_pa = (&raw const handoff.memmap).addr() as u64;
        let pml4_pa = (&raw const handoff.pml4).addr() as u64;
        let gdt_pa = (&raw const handoff.gdt).addr() as u64;
        let start_info_pa = (&raw const handoff.start_info).addr() as u64;

        let (flags, nr_modules, modlist_paddr) = if has_boot_key {
            let key_pa = (&raw const handoff.boot_key).addr() as u64;
            let modlist_pa = (&raw const handoff.modlist).addr() as u64;
            handoff.modlist = HvmModlistEntry {
                paddr: key_pa,
                size: size_of::<MossBootKeyHandoff>() as u64,
                cmdline_paddr: 0,
                reserved: 0,
            };
            (MOSS_BOOT_FLAG_UEFI | MOSS_BOOT_FLAG_BOOT_KEY, 1, modlist_pa)
        } else {
            (MOSS_BOOT_FLAG_UEFI, 0, 0)
        };

        handoff.start_info = HvmStartInfo {
            magic: XEN_HVM_START_MAGIC_VALUE,
            version: 1,
            flags,
            nr_modules,
            modlist_paddr,
            cmdline_paddr: cmdline_pa,
            rsdp_paddr,
            memmap_paddr: memmap_pa,
            memmap_entries: memmap_entries as u32,
            reserved: 0,
        };

        com1_write_str("[moss-uefi] ExitBootServices OK (");
        com1_write_dec(memmap_entries as u64);
        com1_write_str(" E820 regions); jumping to _start64 @ ");
        com1_write_hex(parsed.entry64_vma);
        com1_write_str("\n");

        unsafe { enter_moss_kernel(pml4_pa, gdt_pa, start_info_pa, parsed.entry64_vma) }
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        com1_write_str("[moss-uefi] PANIC in UEFI EFI-stub!\n");
        loop {
            unsafe {
                asm!("cli", "hlt", options(nomem, nostack, preserves_flags));
            }
        }
    }
}
