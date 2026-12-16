#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    moss_zfs_fuzz::fuzz_spacemap_sm1_sm2(data);
});
