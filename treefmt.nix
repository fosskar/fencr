{
  lib,
  pkgs,
  ...
}:
let
  statix-fix = pkgs.writeShellScriptBin "statix-fix" ''
    for file in "$@"; do
      ${lib.getExe pkgs.statix} fix "$file"
    done
  '';
in
{
  runtimeInputs = [
    pkgs.deadnix
    pkgs.go
    pkgs.mdformat
    pkgs.nixfmt-rs
    statix-fix
  ];

  settings.formatter = {
    nixfmt = {
      command = "nixfmt";
      includes = [ "*.nix" ];
    };
    deadnix = {
      command = "deadnix";
      options = [ "--edit" ];
      includes = [ "*.nix" ];
    };
    statix = {
      command = "statix-fix";
      includes = [ "*.nix" ];
    };
    mdformat = {
      command = "mdformat";
      includes = [ "*.md" ];
    };
    gofmt = {
      command = "gofmt";
      options = [ "-w" ];
      includes = [ "*.go" ];
      excludes = [ "vendor/*" ];
    };
  };
}
