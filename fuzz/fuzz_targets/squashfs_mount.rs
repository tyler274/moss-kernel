#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    libkernel_fuzz::squashfs_mount(data);
});
