{ buildGoModule, runCommand }:
buildGoModule {
  pname = "fencr-egress";
  version = "0";
  # domain.go is shared with the command, so the wildcard rule has one
  # definition rather than a twin per language
  src = runCommand "fencr-egress-src" { } ''
    cp -r ${./.} "$out"
    chmod -R u+w "$out"
    rm -f "$out/default.nix"
    cp ${../domain.go} "$out/domain.go"
  '';
  # the standard library is the whole dependency tree
  vendorHash = null;
  # no cgo: the closure is the binary, and go's own resolver reads
  # resolv.conf for an https upstream
  env.CGO_ENABLED = 0;
  meta.mainProgram = "fencr-egress";
}
