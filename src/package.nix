# The sandbox package: compiles the seccomp BPF filters from seccomp-gen.c and
# the Landlock helper landlock-exec.c, and installs sandbox.sh with the paths
# of both substituted in.
#
# Both filters deny rarely-needed kernel-attack-surface syscalls (keyring, bpf,
# userfaultfd, io_uring, perf, module load, kexec, ptrace, ...), sockets of the
# families AF_ALG and AF_VSOCK, and the TIOCSTI/TIOCLINUX terminal-injection
# ioctls. Rules return EPERM (not SIGKILL) so a blocked call
# is debuggable. The C is built natively for the host arch (nix picks the
# builder's arch), and programs of its 32-bit ABIs are killed (SIGSYS) at their
# first call. The build emits two blobs, selected by the `seccomp` config
# var in .sandbox.cfg (the blob is "$seccomp.bpf"):
#   default.bpf      - additionally blocks creation of new user namespaces
#                      (via a CLONE_NEWUSER flag filter, so ordinary
#                      fork/threads are unaffected) and the mount syscalls.
#   allow-userns.bpf - omits the user-namespace/mount rules, for projects that
#                      run rootless podman or nested nix/bubblewrap
#                      (seccomp=allow-userns).
#
# sandboxSrc is overridable so a consumer can build a fetched release of this
# repo with this same recipe (see the README's consuming section). It cannot
# be named plain `src`: callPackage would silently fill that argument from the
# nixpkgs top-level `src` alias attribute instead of using the `./.` default.
# The `./.` default resolves relative to this file, i.e. to the src/ directory
# itself — so the phases below reference sandbox.sh and seccomp-gen.c without
# a src/ prefix, and consumers must not pass the repo root as sandboxSrc.
{
  lib,
  stdenv,
  buildEnv,
  libseccomp,
  makeWrapper,
  shellcheck,
  bubblewrap,
  coreutils,
  zsh,
  gnused,
  gawk,
  gnugrep,
  findutils,
  gnutar,
  gzip,
  unzip,
  zip,
  curl,
  jq,
  file,
  diffutils,
  gnupatch,
  ripgrep,
  openssh,
  nix,
  devenv,
  git,
  sandboxSrc ? ./.,
  # More packages for the toolset below, for what a host wants in all its
  # sandboxes but this repo cannot name, such as a private tool.
  extraTools ? [ ],
}:

let
  # Pinned fallback toolset, mounted by default.cfg at
  # /run/current-system/sw/bin (already last on PATH on NixOS hosts). Common
  # POSIX/data tools plus nix and devenv, and zsh so a NixOS $SHELL resolves
  # at its usual path without a separate bind (bash/sh come from devenv
  # profiles). Nothing whose version drift matters — formatters, linters,
  # runtimes belong in each project's devenv, which shadows this set.
  # Versions move only with this package's nixpkgs pin, unlike the host's
  # rolling system profile.
  sw = buildEnv {
    name = "sandbox-sw";
    paths = [
      zsh
      coreutils
      gnused
      gawk
      gnugrep
      findutils
      gnutar
      gzip
      unzip
      zip
      curl
      jq
      file
      diffutils
      gnupatch
      ripgrep
      openssh
      nix
      devenv
      git
    ]
    ++ extraTools;
  };
in
stdenv.mkDerivation {
  pname = "sandbox";
  version = "0.8.0";
  src = sandboxSrc;

  nativeBuildInputs = [ makeWrapper ];
  buildInputs = [ libseccomp ];
  nativeCheckInputs = [ shellcheck ];
  doCheck = true;

  buildPhase = ''
    runHook preBuild
    cc seccomp-gen.c -lseccomp -o gen
    ./gen default > default.bpf
    ./gen allow-userns > allow-userns.bpf
    cc -Wall -Wextra -Werror landlock-exec.c -o landlock-exec
    runHook postBuild
  '';

  checkPhase = ''
    runHook preCheck
    shellcheck sandbox.sh default.cfg
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -Dm444 -t $out/share/sandbox default.bpf allow-userns.bpf default.cfg
    substituteInPlace $out/share/sandbox/default.cfg \
      --replace-fail '@sandboxSw@' ${sw}
    install -Dm755 -t $out/libexec landlock-exec
    install -Dm755 sandbox.sh $out/bin/sandbox
    substituteInPlace $out/bin/sandbox \
      --replace-fail '@sandboxSeccompDir@' "$out/share/sandbox" \
      --replace-fail '@sandboxLandlockExec@' "$out/libexec/landlock-exec" \
      --replace-fail '@sandboxDefaultCfg@' "$out/share/sandbox/default.cfg" \
      --replace-fail '@sandboxVersion@' "$version"
    wrapProgram $out/bin/sandbox \
      --prefix PATH : ${
        lib.makeBinPath [
          bubblewrap
          coreutils
          gawk
          gnused
          zsh
        ]
      }
    runHook postInstall
  '';

  meta = {
    description = "Bubblewrap sandbox wrapper";
    homepage = "https://github.com/C6S/sandbox";
    platforms = lib.platforms.linux;
    mainProgram = "sandbox";
  };
}
