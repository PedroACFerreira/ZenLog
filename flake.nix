{
  description = "ZenLog (zlog) - Turns a huge log into a 30-line root-cause digest";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in {
          default = pkgs.rustPlatform.buildRustPackage {
            pname = "zenlog";
            version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
            src = pkgs.lib.cleanSource ./.;
            cargoLock.lockFile = ./Cargo.lock;
            doCheck = false; # CI runs the test suite
            meta = with pkgs.lib; {
              description = "Turns a huge log into a 30-line digest with the first failure on top";
              homepage = "https://github.com/PedroACFerreira/ZenLog";
              license = with licenses; [ mit unlicense ];
              mainProgram = "zlog";
            };
          };
        });
    };
}
