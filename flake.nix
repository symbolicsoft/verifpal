{
  description = "Verifpal - cryptographic protocol analysis";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { self, nixpkgs }:
    let
      forEachSystem = nixpkgs.lib.genAttrs [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
    in
    {
      packages = forEachSystem (system: {
        default = self.packages.${system}.verifpal;
        verifpal = (import ./default.nix { pkgs = nixpkgs.legacyPackages.${system}; }).overrideAttrs {
          doCheck = false;
        };
      });

      devShells = forEachSystem (system: {
        default =
          let
            pkgs = nixpkgs.legacyPackages.${system};
          in
          pkgs.mkShell {
            packages = with pkgs; [
              cargo
              clippy
              rustc
              rustfmt
            ];
          };
      });
    };
}
