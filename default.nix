{
  pkgs ? import <nixpkgs> { },
}:

let
  manifest = pkgs.lib.importTOML ./Cargo.toml;
in
pkgs.rustPlatform.buildRustPackage {
  pname = manifest.package.name;
  inherit (manifest.package) version;

  src = pkgs.lib.cleanSource ./.;

  cargoLock.lockFile = ./Cargo.lock;

  meta = {
    inherit (manifest.package) description homepage;
    license = pkgs.lib.licenses.gpl3Only;
    mainProgram = "verifpal";
  };
}
