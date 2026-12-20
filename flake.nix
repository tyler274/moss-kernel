{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    fenix.url = "github:nix-community/fenix";
    fenix.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { self, nixpkgs, fenix, flake-utils }:
    flake-utils.lib.eachDefaultSystem(system:
      let
        pkgs = import nixpkgs { inherit system; };
        toolchain = fenix.packages.${system}.fromToolchainFile {
          file = ./rust-toolchain.toml;
          sha256 = "sha256-9Alz7xA0ix2/fkXdzESZrX4Vuf44OkzfXAM89Tp8xvA=";
        };
        shell = pkgs.mkShell ({
          buildInputs = with pkgs; [
            binutils
            dosfstools
            e2fsprogs
            just
            jq
            lld
            mtools
            parted
            pkg-config
            python3
            python3Packages.virt-firmware
            pkgsCross.aarch64-embedded.stdenv.cc
            pkgsCross.aarch64-embedded.stdenv.cc.bintools
            qemu
            sbsigntool
            swtpm
            tpm2-tools
            toolchain
            minicom
            wget
          ];
        }
        # scripts/verify_uefi_secureboot.sh boots x86_64 q35 with this Secure Boot firmware.
        // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
          OVMF_CODE_PATH = "${pkgs.OVMFFull.fd}/FV/OVMF_CODE.fd";
          OVMF_VARS_PATH = "${pkgs.OVMFFull.fd}/FV/OVMF_VARS.fd";
        });
      in
      {
        devShells.default = shell;
      });
}
