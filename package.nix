{
  lib,
  buildGoModule,
  go_1_26,
}:

# zeropaste in one derivation: single Go binary, embedded web/, stdlib only.
# rec: the -X main.version stamp interpolates the version attr in this set.
# go_1_26, not the default go: the shipped toolchain stays on the 1.26 line
# with go.mod and the docker builder, and nixpkgs' default 1.27 line trails
# the Go security releases (1.27.4 still carries GO-2026-7052, fixed in
# 1.26.12 / 1.27.5). CI's daily govulncheck flags the next one.
(buildGoModule.override { go = go_1_26; }) rec {
  pname = "zeropaste";
  version = "0.12.10";
  # explicit fileset, not ./.: a non-flake build (callPackage from a working
  # tree) would otherwise copy data/ - incl. the HMAC key in .session.key -
  # into the world-readable nix store. main_test.go: the check phase runs it.
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [ ./go.mod ./go.sum ./main.go ./main_test.go ./web ];
  };
  vendorHash = "sha256-/sckFq+bXreF8uR4Y2KC3Q/I6mQ5LPUMrALo01NXVO8=";

  env.CGO_ENABLED = "0";
  # the footer shows the installed version; nix checkouts have no .git either
  ldflags = [ "-s" "-w" "-X main.version=${version}" ];

  # go installs the binary after the module path ("paste"), which collides
  # with coreutils paste(1) in PATH - rename it.
  postInstall = ''
    if [ -f "$out/bin/paste" ]; then
      mv "$out/bin/paste" "$out/bin/zeropaste"
    fi
  '';

  meta = {
    mainProgram = "zeropaste";
    description = "Zero-knowledge paste sharing in a single Go binary";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
  };
}
