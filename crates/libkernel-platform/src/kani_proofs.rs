//! Bounded Kani CBMC verification harnesses for `libkernel-platform`.
//!
//! Written with zero `kani::assume` / `kani::any_where` proof escapes so the
//! repository proof ratchet remains escape-free for this crate.

use crate::ftpm_crb::{
    CrbBufferLayout, CrbState, FtpmCrbMachine, TPM2_CC_UNSEAL, TPM2_HEADER_LEN,
    TPM2_MAX_CRB_BUFFER_SIZE, TPM2_RC_SUCCESS, TPM2_RS_PW, TPM2_ST_NO_SESSIONS, TPM2_ST_SESSIONS,
    TPM2_UNSEAL_CMD_LEN, TPM2_UNSEAL_MAX_SECRET_LEN, Tpm2Header, decode_tpm2_unseal_rsp,
    encode_tpm2_unseal_cmd,
};
use crate::hwmon::{
    decode_k10temp_tccd_mc, decode_k10temp_tctl_mc, decode_spd5118_temp_mc, k10temp_tccd_smn_addr,
};
use crate::philia_handoff::{
    PHILIA_ACPI_IVRS_PRESENT, PHILIA_ACPI_RSDP_FOUND, PHILIA_HANDOFF_BINARY_LEN,
    PHILIA_HANDOFF_GUID_BYTES, ParsedPhiliaHandoff, PhiliaBootPoolKind, PhiliaBootStage,
    PhiliaDmaPolicy, PhiliaDrtmPolicy, PhiliaSecureBootMode, parse_philia_handoff_v1,
    validate_slb_range,
};
use crate::psp_ccp::{
    PSP_CMD_ID_MASK, PspCmdHeader, PspMailbox, decode_mailbox_resp, encode_mailbox_cmd,
};
use crate::smbus_tco::{
    SP5100_MAX_TIMEOUT_SECS, SP5100_MIN_TIMEOUT_SECS, SmbusTransaction, Sp5100Watchdog,
    smbus_pec_crc8,
};

#[kani::proof]
fn ftpm_crb_layout_and_header_sound() {
    let cmd_lo: u32 = kani::any();
    let cmd_hi: u32 = kani::any();
    let cmd_sz: u32 = kani::any();
    let rsp_addr: u64 = kani::any();
    let rsp_sz: u32 = kani::any();
    if let Ok(layout) = CrbBufferLayout::new(cmd_lo, cmd_hi, cmd_sz, rsp_addr, rsp_sz) {
        assert!(layout.cmd_phys != 0 && layout.rsp_phys != 0);
        assert!(layout.cmd_size >= TPM2_HEADER_LEN as u32);
        assert!(layout.cmd_size <= TPM2_MAX_CRB_BUFFER_SIZE);
        assert!(
            layout
                .cmd_phys
                .checked_add(layout.cmd_size as u64)
                .is_some()
        );
        assert!(
            layout
                .rsp_phys
                .checked_add(layout.rsp_size as u64)
                .is_some()
        );
    }

    let buf: [u8; 12] = kani::any();
    let max_sz: u32 = kani::any();
    if let Ok(hdr) = Tpm2Header::decode_be(&buf, max_sz) {
        assert!(hdr.tag == TPM2_ST_NO_SESSIONS || hdr.tag == TPM2_ST_SESSIONS);
        assert!(hdr.size >= TPM2_HEADER_LEN as u32);
        assert!(hdr.size <= max_sz && (hdr.size as usize) <= buf.len());
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn ftpm_crb_state_conservation() {
    let layout = CrbBufferLayout::new(0xFED4_0080, 0, 1024, 0xFED4_0080, 1024).unwrap();
    let mut crb = FtpmCrbMachine::new(0);
    let hdr = Tpm2Header {
        tag: TPM2_ST_NO_SESSIONS,
        size: 10,
        code: 0x143,
    };
    let steps = (kani::any::<u8>() as usize) % 4;
    let mut i = 0;
    while i < steps {
        match kani::any::<u8>() % 5 {
            0 => {
                let _ = crb.mark_ready(kani::any(), kani::any());
            }
            1 => {
                let _ = crb.submit_command(&hdr, &layout);
            }
            2 => {
                let _ = crb.poll_completion(kani::any(), kani::any());
            }
            3 => {
                let _ = crb.request_cancel();
            }
            _ => crb.go_idle(),
        }
        let in_flight = matches!(crb.state(), CrbState::Executing | CrbState::Cancelling) as u64;
        assert!(
            crb.commands_submitted()
                >= crb.commands_completed() + crb.commands_cancelled() + in_flight
        );
        i += 1;
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn psp_mailbox_accounting_and_codec() {
    let cmd_id = kani::any::<u16>() & (PSP_CMD_ID_MASK as u16);
    let encoded = encode_mailbox_cmd(cmd_id).unwrap();
    let (ready, dec_id, _status) = decode_mailbox_resp(encoded);
    assert!(!ready && dec_id == cmd_id);

    let buf: [u8; 8] = kani::any();
    if let Ok(hdr) = PspCmdHeader::decode_le(&buf) {
        assert!(PspCmdHeader::decode_le(&hdr.encode_le().unwrap()) == Ok(hdr));
    }

    let mut mbox = PspMailbox::new();
    let steps = (kani::any::<u8>() as usize) % 4;
    let mut i = 0;
    while i < steps {
        match kani::any::<u8>() % 3 {
            0 => {
                let _ = mbox.submit(kani::any(), kani::any(), kani::any());
            }
            1 => {
                let _ = mbox.poll(kani::any());
            }
            _ => {
                let _ = mbox.abort();
            }
        }
        let active = mbox.in_flight().is_some() as u64;
        assert!(mbox.submitted() == mbox.completed() + mbox.errors() + mbox.aborted() + active);
        i += 1;
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn smbus_and_sp5100_watchdog_bounds() {
    let addr = kani::any::<u8>();
    if let Ok(tx) =
        SmbusTransaction::byte_data(addr, kani::any(), kani::any(), kani::any(), kani::any())
    {
        assert!(addr <= 0x7F);
        assert!((tx.host_add >> 1) == addr);
    }
    let data: [u8; 4] = kani::any();
    let _ = smbus_pec_crc8(&data);

    let mut wdt = Sp5100Watchdog::from_boot_control(kani::any(), kani::any());
    if let Ok(t) = wdt.set_timeout(kani::any()) {
        assert!(t >= SP5100_MIN_TIMEOUT_SECS && t <= SP5100_MAX_TIMEOUT_SECS);
    }
    let _ = wdt.start();
    let _ = wdt.tick(kani::any());
    assert!(wdt.remaining_secs() <= SP5100_MAX_TIMEOUT_SECS);
}

#[kani::proof]
fn hwmon_decoders_bounded_and_no_panic() {
    let raw_tctl: u32 = kani::any();
    let tctl = decode_k10temp_tctl_mc(raw_tctl);
    assert!(tctl >= -49_000 && tctl <= 255_875);

    let raw_tccd: u32 = kani::any();
    if let Some(tccd) = decode_k10temp_tccd_mc(raw_tccd) {
        assert!(tccd >= -49_000 && tccd <= 206_875);
    }
    let ccd: u8 = kani::any();
    if let Some(addr) = k10temp_tccd_smn_addr(ccd) {
        assert!(ccd < 12);
        assert!(addr >= 0x0005_9954 && addr <= 0x0005_9980);
    }

    let temp = decode_spd5118_temp_mc(kani::any(), kani::any());
    assert!(temp >= -256_000 && temp <= 255_750);
}

#[kani::proof]
fn philia_handoff_validate_fail_closed() {
    assert!(PHILIA_HANDOFF_GUID_BYTES.len() == 16);
    let stage = match kani::any::<u8>() % 6 {
        0 => PhiliaBootStage::EarlyInit,
        1 => PhiliaBootStage::CoreIsolation,
        2 => PhiliaBootStage::DriverLoad,
        3 => PhiliaBootStage::PoolResolve,
        4 => PhiliaBootStage::EntrySelect,
        _ => PhiliaBootStage::Handoff,
    };
    let dma_policy = match kani::any::<u8>() % 3 {
        0 => PhiliaDmaPolicy::Disabled,
        1 => PhiliaDmaPolicy::BestEffort,
        _ => PhiliaDmaPolicy::Required,
    };
    let drtm_policy = match kani::any::<u8>() % 3 {
        0 => PhiliaDrtmPolicy::Disabled,
        1 => PhiliaDrtmPolicy::BestEffort,
        _ => PhiliaDrtmPolicy::Required,
    };
    let h = ParsedPhiliaHandoff {
        version_major: kani::any(),
        version_minor: kani::any(),
        version_patch: kani::any(),
        stage,
        secure_boot: if kani::any() {
            PhiliaSecureBootMode::UserEnforcing
        } else {
            PhiliaSecureBootMode::Disabled
        },
        dma_policy,
        dma_locked: kani::any(),
        drtm_policy,
        drtm_active: kani::any(),
        boot_pool: if kani::any() {
            PhiliaBootPoolKind::ZfsBootPool
        } else {
            PhiliaBootPoolKind::Fat32Esp
        },
        tpm2_pcr_banks: kani::any(),
        driver_blocklist_required: kani::any(),
        driver_blocklist_loaded: kani::any(),
        driver_blocklist_epoch: kani::any(),
        slb_base_phys: kani::any(),
        slb_size_bytes: kani::any(),
        acpi_table_flags: PHILIA_ACPI_IVRS_PRESENT | PHILIA_ACPI_RSDP_FOUND,
    };

    if h.validate().is_ok() {
        assert!(matches!(h.stage, PhiliaBootStage::Handoff));
        if matches!(h.dma_policy, PhiliaDmaPolicy::Required) {
            assert!(h.dma_locked);
        }
        if matches!(h.drtm_policy, PhiliaDrtmPolicy::Required) {
            assert!(h.drtm_active);
        }
        if h.drtm_active || h.slb_base_phys != 0 || h.slb_size_bytes != 0 {
            assert!(validate_slb_range(h.slb_base_phys, h.slb_size_bytes));
        }
        if h.driver_blocklist_required {
            assert!(h.driver_blocklist_loaded);
        }
    }
}

#[kani::proof]
fn philia_handoff_parser_detects_single_bit_tamper() {
    let base = ParsedPhiliaHandoff {
        version_major: 0,
        version_minor: 1,
        version_patch: 0,
        stage: PhiliaBootStage::Handoff,
        secure_boot: PhiliaSecureBootMode::UserEnforcing,
        dma_policy: PhiliaDmaPolicy::Required,
        dma_locked: true,
        drtm_policy: PhiliaDrtmPolicy::Disabled,
        drtm_active: false,
        boot_pool: PhiliaBootPoolKind::ZfsBootPool,
        tpm2_pcr_banks: 0x03,
        driver_blocklist_required: true,
        driver_blocklist_loaded: true,
        driver_blocklist_epoch: 1,
        slb_base_phys: 0,
        slb_size_bytes: 0,
        acpi_table_flags: PHILIA_ACPI_IVRS_PRESENT | PHILIA_ACPI_RSDP_FOUND,
    };
    let mut raw = base.encode_v1();
    assert!(parse_philia_handoff_v1(&raw) == Ok(base));

    let byte_idx = usize::from(kani::any::<u8>()) % PHILIA_HANDOFF_BINARY_LEN;
    let bit_idx = kani::any::<u8>() & 7;
    raw[byte_idx] ^= 1u8 << bit_idx;
    assert!(parse_philia_handoff_v1(&raw).is_err());
}

#[kani::proof]
fn ftpm_unseal_cmd_encode_invariants() {
    let handle: u32 = kani::any();
    let mut cmd = [0u8; TPM2_UNSEAL_CMD_LEN];
    let len = encode_tpm2_unseal_cmd(handle, &mut cmd).unwrap();
    assert!(len == TPM2_UNSEAL_CMD_LEN);
    let hdr = Tpm2Header::decode_be(&cmd, TPM2_MAX_CRB_BUFFER_SIZE).unwrap();
    assert!(hdr.tag == TPM2_ST_SESSIONS);
    assert!(hdr.size == TPM2_UNSEAL_CMD_LEN as u32);
    assert!(hdr.code == TPM2_CC_UNSEAL);
    assert!(u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]) == handle);
    assert!(u32::from_be_bytes([cmd[18], cmd[19], cmd[20], cmd[21]]) == TPM2_RS_PW);
}

#[kani::proof]
fn ftpm_unseal_rsp_decode_bounded_and_fail_closed() {
    let rsp: [u8; 24] = kani::any();
    let mut out = [0u8; 16];
    if let Ok(secret_len) = decode_tpm2_unseal_rsp(&rsp, &mut out) {
        assert!(secret_len <= TPM2_UNSEAL_MAX_SECRET_LEN);
        assert!(secret_len <= out.len());
        let rc = u32::from_be_bytes([rsp[6], rsp[7], rsp[8], rsp[9]]);
        assert!(rc == TPM2_RC_SUCCESS);
        let tag = u16::from_be_bytes([rsp[0], rsp[1]]);
        assert!(tag == TPM2_ST_SESSIONS);
    }
}
