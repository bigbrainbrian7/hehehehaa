{
  description = "mcpeval: MCP scanner evaluation harness (Python 3.12, uv, pytest, ruff, mypy)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAllSystems (pkgs: {
        default =
          let
            python = pkgs.python312.withPackages (ps: [
              ps.pytest
              ps.pyyaml
              ps.types-pyyaml
              ps.ruff
              ps.mypy
            ]);
          in
          pkgs.mkShell {
            packages = [
              python
              pkgs.uv
              pkgs.sqlite # inspect runs.db runs without leaving the shell
            ];

            env = {
              # uv must use the interpreter from this shell, never fetch its own.
              UV_PYTHON = "${python.interpreter}";
              UV_PYTHON_DOWNLOADS = "never";
            };
          };
      });
    };
}
