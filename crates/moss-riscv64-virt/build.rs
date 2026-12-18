use std::{env, path::PathBuf, process::Command};

fn main() {
    let dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-search={dir}");
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=user/init.rs");
    println!("cargo:rerun-if-changed=user/init.ld");

    // Build PID 1 as a standalone static U-mode executable; the kernel embeds
    // it with `include_bytes!` and loads it through `libkernel_riscv64::elf`.
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("init");
    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let status = Command::new(rustc)
        .args([
            "--edition=2024",
            "--crate-type=bin",
            "--crate-name=init",
            "--target=riscv64gc-unknown-none-elf",
            "-Cpanic=abort",
            "-Copt-level=s",
            "-Crelocation-model=static",
            "-Cdebuginfo=0",
            "-Cstrip=symbols",
        ])
        .arg(format!("-Clink-arg=-T{dir}/user/init.ld"))
        .arg("-o")
        .arg(&out)
        .arg(format!("{dir}/user/init.rs"))
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .status()
        .expect("failed to run rustc for user/init.rs");
    assert!(status.success(), "building user/init.rs failed");
}
