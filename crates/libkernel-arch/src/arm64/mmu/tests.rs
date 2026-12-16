use super::*;

const BOOT: MmuConfig = MmuConfig {
    pa: PaSize::Bits40,
    bti: false,
    pac: false,
    mte: false,
};
const HARDENED: MmuConfig = MmuConfig {
    pa: PaSize::Bits48,
    bti: true,
    pac: true,
    mte: true,
};

#[test]
fn bootstrap_and_hardened_registers() {
    assert_eq!(BOOT.tcr_el1(), 0x0042_b510_3510);
    assert_eq!(BOOT.mair_el1(), 0xff);
    assert_eq!(BOOT.sctlr_el1(0), 1 << 19);
    assert_eq!(HARDENED.tcr_el1(), 0x0018_0065_b510_3510);
    assert_eq!(HARDENED.mair_el1(), 0xf000ff);
    let controls = HARDENED.sctlr_el1(u64::MAX);
    assert_eq!((controls >> 38) & 0x3f, 0b11_01_01);
    assert_eq!(HARDENED.sctlr_el1(1), 0x0d40_c808_2001);
    assert_eq!(BOOT.sctlr_el1(controls), !0x0fc0_c800_2000);
}

#[test]
fn tagged_data_does_not_weaken_instruction_address_checks_with_pac() {
    let low = (1 << 48) - 1;
    assert!(!BOOT.walk(low, false).unwrap().upper);
    assert!(BOOT.walk(!low, false).unwrap().upper);
    assert!(HARDENED.walk(0x7fff_ffff_ffff_ffff, false).unwrap().upper);
    for hole in [low + 1, !low - 1, 1 << 55, 0x7ffe_ffff_ffff_ffff] {
        assert_eq!(HARDENED.walk(hole, false), None);
    }
    let user = 0xab00_0000_0000_1234;
    let kernel = 0xabff_0000_0000_1234;
    assert!(BOOT.walk(user, false).is_none());
    assert!(BOOT.walk(kernel, true).unwrap().upper);
    for tagged in [user, kernel] {
        let walk = HARDENED.walk(tagged, false).unwrap();
        assert_eq!(walk.upper, tagged == kernel);
        assert_eq!(walk.indices, [0, 0, 0, 1]);
        assert_eq!(HARDENED.walk(tagged, true), None);
        let no_pac = MmuConfig {
            pac: false,
            ..HARDENED
        };
        assert_eq!(no_pac.walk(tagged, true), Some(walk));
    }
}

#[test]
fn table_kinds_and_physical_limits() {
    for (pa, width) in [
        (PaSize::Bits32, 32),
        (PaSize::Bits36, 36),
        (PaSize::Bits40, 40),
        (PaSize::Bits42, 42),
        (PaSize::Bits44, 44),
        (PaSize::Bits48, 48),
    ] {
        let cfg = MmuConfig { pa, ..BOOT };
        let limit = 1u64 << width;
        let table = Descriptor::Table(limit - 4096);
        for level in [Level::L0, Level::L1, Level::L2] {
            let raw = table.encode(level, cfg).unwrap();
            assert_eq!(raw, limit - 4096 + 3);
            assert_eq!(Descriptor::decode(raw, level, cfg), Some(table));
            for bad in [0, 1, 2, raw | AF, limit | 3, raw | (1 << 59)] {
                assert_eq!(Descriptor::decode(bad, level, cfg), None);
            }
            assert_eq!(Descriptor::Table(limit).encode(level, cfg), None);
            assert_eq!(Descriptor::Table(1).encode(level, cfg), None);
        }
        assert_eq!(table.encode(Level::L3, cfg), None);
    }
}

#[test]
fn block_and_page_boundaries() {
    let leaf = |pa| Descriptor::Leaf {
        pa,
        memory: Memory::Normal,
        user: false,
        access: Access::Read,
    };
    assert_eq!(leaf(0).encode(Level::L0, BOOT), None);
    for (level, size) in [
        (Level::L1, 1 << 30),
        (Level::L2, 1 << 21),
        (Level::L3, 4096),
    ] {
        let last = BOOT.pa.limit() - size;
        let raw = leaf(last).encode(level, BOOT).unwrap();
        assert_eq!(raw & 3, if level == Level::L3 { 3 } else { 1 });
        assert_eq!(Descriptor::decode(raw, level, BOOT), Some(leaf(last)));
        assert_eq!(leaf(last + 1).encode(level, BOOT), None);
        assert_eq!(leaf(last + size).encode(level, BOOT), None);
        if level != Level::L3 {
            assert_eq!(Descriptor::decode(raw | 4096, level, BOOT), None);
        }
        for bad in [
            raw ^ 1,
            raw ^ 2,
            raw ^ AF,
            raw | (1 << 51),
            raw | (1 << 48),
            raw | (7 << 2),
        ] {
            assert_eq!(Descriptor::decode(bad, level, BOOT), None);
        }
    }
}

#[test]
fn every_ap_xn_and_guard_combination_obeys_wx_and_privilege() {
    for bti in [true, false] {
        let cfg = MmuConfig { bti, ..BOOT };
        for ap in 0..4 {
            for xn in 0..4 {
                for gp in [false, true] {
                    let raw = 0x703 | (ap << 6) | (xn << 53) | ((gp as u64) << 50);
                    let user = ap & 1 != 0;
                    let ro = ap & 2 != 0;
                    let execute = xn == if user { 1 } else { 2 };
                    let valid = (xn == 3 && !gp) || (ro && execute && gp == bti);
                    let decoded = Descriptor::decode(raw, Level::L3, cfg);
                    assert_eq!(decoded.is_some(), valid, "{raw:#x} bti={bti}");
                    if let Some(desc) = decoded {
                        assert_eq!(desc.encode(Level::L3, cfg), Some(raw));
                    }
                }
            }
        }
    }
}

#[test]
fn tagged_and_device_data_are_not_code() {
    for memory in [Memory::Tagged, Memory::Device] {
        let leaf = |access| Descriptor::Leaf {
            pa: 4096,
            memory,
            user: true,
            access,
        };
        let data = leaf(Access::ReadWrite);
        let raw = data.encode(Level::L3, HARDENED).unwrap();
        assert_eq!(Descriptor::decode(raw, Level::L3, HARDENED), Some(data));
        assert_eq!(
            Descriptor::decode(raw, Level::L3, BOOT).is_some(),
            memory == Memory::Device
        );
        assert_eq!(leaf(Access::ReadExecute).encode(Level::L3, HARDENED), None);
        assert_eq!(
            Descriptor::decode((raw | RO | GP) & !UXN, Level::L3, HARDENED),
            None
        );
    }
}

#[cfg(all(not(miri), not(loom), not(target_os = "none")))]
proptest::proptest! {
    #[test]
    fn indices_reconstruct_the_untagged_va(va in 0u64..(1 << 48), tag: u8, upper: bool) {
        let tagged = va | ((tag as u64) << 56) | if upper { 0xff << 48 } else { 0 };
        let walk = HARDENED.walk(tagged, false).unwrap();
        assert_eq!(walk.upper, upper);
        let mut page = 0;
        for index in walk.indices {
            assert!(index < 512);
            page = (page << 9) | index as u64;
        }
        assert_eq!(page, va >> 12);
    }
}
