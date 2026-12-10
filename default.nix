{
  pkgs ? import <nixpkgs> { },
}:

let
  inherit (pkgs) lib;
  manifest = lib.importTOML ./Cargo.toml;
in
pkgs.rustPlatform.buildRustPackage {
  pname = manifest.package.name;
  inherit (manifest.package) version;

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.toml
      ./Cargo.lock
      (lib.fileset.fromSource (lib.cleanSource ./src))
      (lib.fileset.fromSource (lib.cleanSource ./examples))
    ];
  };

  cargoLock.lockFile = ./Cargo.lock;
  cargoBuildFlags = [
    "--bin"
    "verifpal"
  ];

  nativeBuildInputs = [ pkgs.installShellFiles ];

  postInstall = lib.optionalString (pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform) ''
    installShellCompletion --cmd verifpal \
      --bash <("$out/bin/verifpal" completion bash) \
      --fish <("$out/bin/verifpal" completion fish) \
      --zsh <("$out/bin/verifpal" completion zsh)

    manDir=$(mktemp -d)
    "$out/bin/verifpal" man --output "$manDir"
    installManPage "$manDir"/*.1
    rm -rf "$manDir"
  '';

  meta = {
    inherit (manifest.package) description homepage;
    license = lib.licenses.gpl3Only;
    mainProgram = "verifpal";
  };
}
