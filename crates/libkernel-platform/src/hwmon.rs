//! Pure-safe hardware-monitoring decoders for AMD Zen 5 `k10temp` (`1022:14e3`)
//! and JEDEC JESD300-5 `spd5118` DDR5 thermal sensors.

/// AMD Zen 5 NB/DF Function 3 PCI device ID (`k10temp`).
pub const AMD_K10TEMP_ZEN5_DEVICE_ID: u16 = 0x14e3;
/// SMN offset for `THM_TCON_CUR_TMP` (Family 17h/19h/1Ah).
pub const K10TEMP_SMN_CUR_TMP: u32 = 0x0005_9800;
/// `THM_TCON_CUR_TMP`: `-49°C` range selector bit (bit 19).
pub const K10TEMP_RANGE_SEL_BIT: u32 = 1 << 19;
/// Base SMN offset for Zen `Tccd` temperature registers (`+ 4 * idx`).
pub const K10TEMP_SMN_TCCD_BASE: u32 = 0x0005_9954;
/// `Tccd` validity flag (bit 11).
pub const K10TEMP_TCCD_VALID_BIT: u32 = 1 << 11;

/// `spd5118` DDR5 hub/sensor JEDEC device type ID (`MR0`/`MR1` big-endian).
pub const SPD5118_DEVICE_TYPE_ID: u16 = 0x5118;
/// `spd5118` MR0 device type MSB register.
pub const SPD5118_REG_TYPE_MSB: u8 = 0x00;
/// `spd5118` MR1 device type LSB register.
pub const SPD5118_REG_TYPE_LSB: u8 = 0x01;
/// `spd5118` MR11 paging register.
pub const SPD5118_REG_MR11: u8 = 0x0B;
/// `spd5118` MR49 temperature LSB register.
pub const SPD5118_REG_TEMP_LSB: u8 = 0x31;
/// `spd5118` MR50 temperature MSB register.
pub const SPD5118_REG_TEMP_MSB: u8 = 0x32;
/// `spd5118` MR51 thermal status register.
pub const SPD5118_REG_TEMP_STATUS: u8 = 0x33;

/// `spd5118` `TEMP_STATUS`: above high limit.
pub const SPD5118_STS_HIGH: u8 = 1 << 0;
/// `spd5118` `TEMP_STATUS`: below low limit.
pub const SPD5118_STS_LOW: u8 = 1 << 1;
/// `spd5118` `TEMP_STATUS`: above critical high limit.
pub const SPD5118_STS_CRIT_HIGH: u8 = 1 << 2;
/// `spd5118` `TEMP_STATUS`: below critical low limit.
pub const SPD5118_STS_CRIT_LOW: u8 = 1 << 3;

/// Decodes `THM_TCON_CUR_TMP` (`Tctl`) into millidegrees Celsius (`m°C`).
///
/// Matches Linux `drivers/hwmon/k10temp.c`:
/// `((raw >> 21) * 125) - (range_sel ? 49_000 : 0)`.
#[inline]
pub const fn decode_k10temp_tctl_mc(raw: u32) -> i32 {
    let raw_steps = (raw >> 21) as i32;
    let base_mc = raw_steps * 125;
    if (raw & K10TEMP_RANGE_SEL_BIT) != 0 {
        base_mc - 49_000
    } else {
        base_mc
    }
}

/// Computes `Tdie` (m°C) from `Tctl` (m°C) and SKU offset (`offset_mc`).
#[inline]
pub const fn k10temp_tdie_mc(tctl_mc: i32, offset_mc: i32) -> i32 {
    tctl_mc.saturating_sub(offset_mc)
}

/// Returns the SMN register address for CCD index `ccd_idx` (`0..=11`).
#[inline]
pub const fn k10temp_tccd_smn_addr(ccd_idx: u8) -> Option<u32> {
    if ccd_idx >= 12 {
        return None;
    }
    Some(K10TEMP_SMN_TCCD_BASE + (ccd_idx as u32) * 4)
}

/// Decodes a `Tccd` register value into millidegrees Celsius (`m°C`), returning
/// `None` if the validity bit (bit 11) is clear.
#[inline]
pub const fn decode_k10temp_tccd_mc(raw: u32) -> Option<i32> {
    if (raw & K10TEMP_TCCD_VALID_BIT) == 0 {
        return None;
    }
    let steps = (raw & 0x07FF) as i32;
    Some(steps * 125 - 49_000)
}

/// Decoded `spd5118` thermal status alarm flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spd5118Status {
    /// Above configured high limit.
    pub high: bool,
    /// Below configured low limit.
    pub low: bool,
    /// Above critical high limit.
    pub crit_high: bool,
    /// Below critical low limit.
    pub crit_low: bool,
}

impl Spd5118Status {
    /// Decodes MR51 `TEMP_STATUS`.
    #[inline]
    pub const fn decode(mr51: u8) -> Self {
        Self {
            high: (mr51 & SPD5118_STS_HIGH) != 0,
            low: (mr51 & SPD5118_STS_LOW) != 0,
            crit_high: (mr51 & SPD5118_STS_CRIT_HIGH) != 0,
            crit_low: (mr51 & SPD5118_STS_CRIT_LOW) != 0,
        }
    }

    /// Returns `true` if any thermal limit alarm is active.
    #[inline]
    pub const fn any_alarm(self) -> bool {
        self.high || self.low || self.crit_high || self.crit_low
    }
}

/// Checks whether `(mr0, mr1)` identifies a JEDEC `SPD5118` DDR5 hub.
#[inline]
pub const fn is_spd5118_id(mr0: u8, mr1: u8) -> bool {
    u16::from_be_bytes([mr0, mr1]) == SPD5118_DEVICE_TYPE_ID
}

/// Validates an SMBus 7-bit address for an `SPD5118` DIMM slot (`0x50..=0x57`).
#[inline]
pub const fn is_spd5118_smbus_addr(addr7: u8) -> bool {
    addr7 >= 0x50 && addr7 <= 0x57
}

/// Decodes a `spd5118` 13-bit signed temperature register pair `(MR49 LSB, MR50 MSB)`
/// into millidegrees Celsius (`m°C`, 0.25°C = 250 m°C resolution).
///
/// Matches Linux `drivers/hwmon/spd5118.c`: sign-extend `(raw >> 2)` from 11 bits
/// and multiply by `250`.
#[inline]
pub const fn decode_spd5118_temp_mc(lsb: u8, msb: u8) -> i32 {
    let raw = ((msb as u16) << 8) | (lsb as u16);
    // Bits [12:2] form an 11-bit signed two's-complement value.
    let val = (raw >> 2) & 0x07FF;
    let signed = if (val & 0x0400) != 0 {
        (val as i32) - 0x0800
    } else {
        val as i32
    };
    signed * 250
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn k10temp_decodes_tctl_tdie_and_tccd() {
        // 65.0°C = 520 * 125 m°C (no offset)
        let raw_65 = 520u32 << 21;
        assert_eq!(decode_k10temp_tctl_mc(raw_65), 65_000);
        assert_eq!(k10temp_tdie_mc(65_000, 10_000), 55_000);

        // With -49°C range select: (800 * 125) - 49_000 = 51_000 m°C
        let raw_51 = (800u32 << 21) | K10TEMP_RANGE_SEL_BIT;
        assert_eq!(decode_k10temp_tctl_mc(raw_51), 51_000);

        assert_eq!(decode_k10temp_tccd_mc(0x0100), None); // valid bit clear
        // 70.0°C => (70_000 + 49_000) / 125 = 952
        assert_eq!(
            decode_k10temp_tccd_mc(K10TEMP_TCCD_VALID_BIT | 952),
            Some(70_000)
        );
        assert_eq!(k10temp_tccd_smn_addr(0), Some(0x0005_9954));
        assert_eq!(k10temp_tccd_smn_addr(12), None);
    }

    #[test]
    fn spd5118_decodes_positive_negative_and_status() {
        assert!(is_spd5118_id(0x51, 0x18));
        assert!(!is_spd5118_id(0x50, 0x18));
        assert!(is_spd5118_smbus_addr(0x50));
        assert!(!is_spd5118_smbus_addr(0x4F));

        // +42.25°C => 169 quarters => 169 << 2 = 676 = 0x02A4
        assert_eq!(decode_spd5118_temp_mc(0xA4, 0x02), 42_250);
        // -5.50°C => -22 quarters => 0x0800 - 22 = 0x07EA => << 2 = 0x1FA8
        assert_eq!(decode_spd5118_temp_mc(0xA8, 0x1F), -5_500);

        let st = Spd5118Status::decode(SPD5118_STS_HIGH | SPD5118_STS_CRIT_HIGH);
        assert!(st.high && st.crit_high && !st.low && st.any_alarm());
    }
}
