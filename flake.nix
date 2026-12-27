{
  description = "huginn-net development environment";

  inputs = {
    crane.url = "github:ipetkov/crane";
    flake-utils.url = "github:numtide/flake-utils";
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay.url = "github:oxalica/rust-overlay";
  };

  outputs =
    {
      crane,
      flake-utils,
      nixpkgs,
      rust-overlay,
      ...
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };

        toolchain = pkgs.rust-bin.stable.latest.default.override {
          extensions = [
            "rustfmt"
            "clippy"
          ];
        };

        craneLib = (crane.mkLib pkgs).overrideToolchain toolchain;

        commonArgs = {
          pname = "huginn-net-examples";
          src = ./.;
          strictDeps = true;
        };

        cargoArtifacts = craneLib.buildDepsOnly commonArgs;
      in
      {
        packages.default = craneLib.buildPackage (
          commonArgs
          // {
            doCheck = false;
            inherit cargoArtifacts;
            cargoBuildExtraArgs = "--examples --all-features";
            installPhase = ''
              runHook preInstall
              mkdir -p $out/bin
              install -m755 target/release/examples/cli{,-http,-tcp,-tls} $out/bin/
              runHook postInstall
            '';
          }
        );

        devShells.default = pkgs.mkShell {
          packages = [
            toolchain
          ]
          ++ (with pkgs; [
            cargo-audit
            cargo-deny
            cargo-sort
            jq
          ]);
        };

        formatter = pkgs.nixfmt;
      }
    );
}
