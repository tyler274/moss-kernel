//! The minimal guest: real-mode code that writes a banner to COM1 and halts.

/// Guest-physical address of guest RAM and of the first instruction.
pub const RAM_BASE: u64 = 0x1000;
/// Size of guest RAM.
pub const RAM_SIZE: usize = 16 * 4096;
/// COM1 data port.
pub const COM1: u16 = 0x3f8;
/// Banner the guest writes to COM1.
pub const BANNER: &[u8] = b"moss-bhyve guest: hello from the sandboxed VM\n";

/// Length of the code before the banner.
const CODE_LEN: usize = 15;

/// Builds the guest image, loaded at [`RAM_BASE`] and entered there in real
/// mode with `CS.base = 0` and `DF = 0`:
///
/// ```text
///         mov  si, banner
///         mov  dx, 0x3f8
/// next:   lodsb
///         test al, al
///         jz   done
///         out  dx, al
///         jmp  next
/// done:   hlt
/// banner: db   "...", 0
/// ```
pub fn image() -> Vec<u8> {
    let banner = (RAM_BASE as usize + CODE_LEN) as u16;
    let [lo, hi] = banner.to_le_bytes();
    let [plo, phi] = COM1.to_le_bytes();
    let mut img = vec![
        0xbe, lo, hi, // mov si, banner
        0xba, plo, phi,  // mov dx, COM1
        0xac, // next: lodsb
        0x84, 0xc0, // test al, al
        0x74, 0x03, // jz done
        0xee, // out dx, al
        0xeb, 0xf8, // jmp next
        0xf4, // done: hlt
    ];
    debug_assert_eq!(img.len(), CODE_LEN);
    img.extend_from_slice(BANNER);
    img.push(0);
    img
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_follows_code_and_is_terminated() {
        let img = image();
        assert!(img.len() <= RAM_SIZE);
        let at = usize::from(u16::from_le_bytes([img[1], img[2]])) - RAM_BASE as usize;
        assert_eq!(at, CODE_LEN);
        assert_eq!(&img[at..at + BANNER.len()], BANNER);
        assert_eq!(img.last(), Some(&0));
        assert!(!BANNER.contains(&0));
    }

    #[test]
    fn branches_land_on_instruction_boundaries() {
        let img = image();
        // `jz` at 9 skips `out` and `jmp` to reach `hlt`.
        assert_eq!(11 + usize::from(img[10]), 14);
        assert_eq!(img[14], 0xf4);
        // `jmp` at 12 goes back to `lodsb`.
        assert_eq!(14 + i64::from(img[13] as i8), 6);
        assert_eq!(img[6], 0xac);
    }
}
