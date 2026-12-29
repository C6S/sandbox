#!/usr/bin/env bash
# Cfg matrix tests: generate dummy project dirs with various .sandbox.cfg
# files, launch a sandbox on each, and validate the resulting policy — via
# test/inside.sh within the sandbox, plus driver-side checks it cannot do
# (env clearing, rw write-through to the host, pre/post hooks, refusal paths).
#
# Must run OUTSIDE any sandbox: the default seccomp profile blocks the user
# namespaces bwrap needs, so nested launches fail by design.
#
#   bash test/outside.sh
#
# SANDBOX_BIN overrides the wrapper under test (default: ./result/bin/sandbox,
# falling back to `sandbox` on PATH).
#
# Exit: 0 all fixtures pass, 1 any failure, 2 cannot run (sandboxed, no bin,
# or ./result is older than the sources it was built from).
set -uo pipefail

pass=0
fail=0
pass() { printf 'ok:   %s\n' "$1"; pass=$((pass + 1)); }
fail() { printf 'FAIL: %s\n' "$1"; fail=$((fail + 1)); }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSIDE="$REPO/test/inside.sh"

if [[ -n "${SANDBOX:-}" ]]; then
  echo "already inside a sandbox - nested launches are blocked by seccomp; run from an unsandboxed shell" >&2
  exit 2
fi

SANDBOX_BIN="${SANDBOX_BIN:-$REPO/result/bin/sandbox}"
if [[ ! -x "$SANDBOX_BIN" ]]; then
  SANDBOX_BIN="$(command -v sandbox || true)"
fi
if [[ -z "$SANDBOX_BIN" || ! -x "$SANDBOX_BIN" ]]; then
  echo "no sandbox binary: build the package (nix build) or set SANDBOX_BIN" >&2
  exit 2
fi

# Refuse a stale ./result: a wrapper built from older sources fails these
# tests in misleading ways. Store contents have epoch mtimes, so compare the
# result symlink's own mtime (stat lstats by default) against the files that
# feed the build.
if [[ "$SANDBOX_BIN" == "$REPO/result/bin/sandbox" ]]; then
  built="$(stat -c %Y "$REPO/result")"
  for file in "$REPO"/src/sandbox.sh "$REPO"/src/default.cfg "$REPO"/src/seccomp-gen.c "$REPO"/src/landlock-exec.c "$REPO"/src/package.nix; do
    if [[ "$(stat -c %Y "$file")" -gt "$built" ]]; then
      echo "stale build: ${file#"$REPO"/} is newer than ./result - run nix build first (or set SANDBOX_BIN)" >&2
      exit 2
    fi
  done
fi

# The checks inside run bash, which on NixOS the sandbox has only by its store
# path: outside a devenv shell PATH finds it in the system profile alone, and
# the sandbox has its own toolset there, without one.
if [[ "$(readlink -f "$BASH")" == /nix/store/* ]]; then
  PATH="$(dirname "$(readlink -f "$BASH")"):$PATH"
fi

root="$(mktemp -d "${TMPDIR:-/tmp}/sandbox-cfgs.XXXXXX")"
trap 'rm -rf "$root"' EXIT

# Keep the run hermetic: pin the default layer to the repo's stock policy
# (instead of whatever /etc/sandbox.cfg the host has) and point XDG at a
# test-owned dir so no per-user default.cfg leaks in.
# The built copy, beside the wrapper under test: src/default.cfg still holds
# the @sandboxSw@ placeholder package.nix substitutes, and a launch with it
# fails on a relative "@sandboxSw@/bin" source.
SANDBOX_CFG_DEFAULT="$(dirname "$(readlink -f "$SANDBOX_BIN")")/../share/sandbox/default.cfg"
if [[ ! -f "$SANDBOX_CFG_DEFAULT" ]]; then
  echo "no built default.cfg beside $SANDBOX_BIN" >&2
  exit 2
fi
export SANDBOX_CFG_DEFAULT
export XDG_CONFIG_HOME="$root/xdg"
# The allow list too: fixtures are allowed into a test-owned list, never the
# user's.
export XDG_DATA_HOME="$root/xdg-data"
# And the names --allow and launches claim
export XDG_STATE_HOME="$root/state"

# fixture <name> reads the cfg body from stdin and creates $root/<name>
# containing it plus a copy of inside.sh. Heredocs are unquoted on purpose
# where a driver path must be baked in literally; $DIR/$HOME stay escaped so
# the cfg resolves them itself (both at launch and when inside.sh re-sources).
fixture() {
  local dir="$root/$1"
  mkdir -p "$dir"
  cat >"$dir/.sandbox.cfg"
  "$SANDBOX_BIN" "$dir" --allow >/dev/null
  cp "$INSIDE" "$dir/inside.sh"
  # Bake the fully-resolved policy (all layers applied) beside the cfg;
  # inside.sh prefers it over re-sourcing the project cfg, so its checks
  # see default-layer mounts too and pull nothing from $HOME or /etc.
  "$SANDBOX_BIN" "$dir" --show-config >"$dir/resolved.cfg"
}

# in_sandbox <name> [cmd...]: launch the fixture's sandbox and run cmd inside
# (default: inside.sh). Output is kept and shown only on failure.
in_sandbox() {
  local dir="$root/$1"
  shift
  [[ $# -ge 1 ]] || set -- bash "$dir/inside.sh"
  "$SANDBOX_BIN" "$dir" -- "$@"
}

# check <label> <name> [cmd...]: in_sandbox must succeed
check() {
  local label="$1" out
  shift
  if out="$(in_sandbox "$@" 2>&1)"; then
    pass "$label"
  else
    fail "$label"
    printf '%s\n' "$out" | sed 's/^/      /'
  fi
}

# check_fails <label> <name> [cmd...]: in_sandbox must fail
check_fails() {
  local label="$1" out
  shift
  if out="$(in_sandbox "$@" 2>&1)"; then
    fail "$label"
    printf '%s\n' "$out" | sed 's/^/      /'
  else
    pass "$label"
  fi
}

export SANDBOX_CFGTEST_CANARY=yes

## defaults: rw project, inherited env, net on, default seccomp
fixture defaults <<'EOF'
rw+=( "$DIR" )
EOF
check "defaults: inside.sh passes" defaults
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check "defaults: env inherited (canary visible)" defaults \
  bash -c '[[ "${SANDBOX_CFGTEST_CANARY:-}" == yes ]]'

## ro project: $DIR bound read-only instead of rw
fixture ro-project <<'EOF'
ro+=( "$DIR" )
EOF
check "ro-project: inside.sh passes" ro-project

## isolated network
fixture net-isolated <<'EOF'
rw+=( "$DIR" )
net=0
EOF
check "net-isolated: inside.sh passes" net-isolated
if [[ "$("$SANDBOX_BIN" --show-command "$root/net-isolated" -- true)" != *landlock-exec* ]]; then
  pass "net-isolated: no landlock helper"
else
  fail "net-isolated: landlock helper though there is nothing to keep out"
fi

## the host's abstract unix sockets are out of reach, though net=1 shares them
if command -v python3 >/dev/null; then
  abstract="sandbox-test-$$"
  python3 -c '
import socket, sys, time
s = socket.socket(socket.AF_UNIX)
s.bind("\0" + sys.argv[1])
s.listen()
print("ready", flush=True)
time.sleep(60)
' "$abstract" >"$root/abstract-ready" &
  listener=$!
  until [[ -s "$root/abstract-ready" ]] || ! kill -0 "$listener" 2>/dev/null; do sleep 0.1; done
  # Exits with the errno of connect(), 0 when it got through
  connect='
import socket, sys
s = socket.socket(socket.AF_UNIX)
sys.exit(s.connect_ex("\0" + sys.argv[1]))
'
  python3 -c "$connect" "$abstract"
  rc_host=$?
  in_sandbox defaults python3 -c "$connect" "$abstract" 2>/dev/null
  rc=$?
  kill "$listener"
  wait "$listener" 2>/dev/null
  if [[ "$rc_host" -eq 0 && "$rc" -eq 1 ]]; then
    pass "defaults: host's abstract socket denied (EPERM)"
  else
    fail "defaults: host's abstract socket: errno $rc inside (want 1), $rc_host on the host (want 0)"
  fi
else
  echo "skip: abstract socket check (no python3)"
fi

## seccomp variants
fixture allow-userns <<'EOF'
rw+=( "$DIR" )
seccomp=allow-userns
EOF
check "allow-userns: inside.sh passes" allow-userns

fixture seccomp-none <<'EOF'
rw+=( "$DIR" )
seccomp=none
EOF
check "seccomp-none: inside.sh passes" seccomp-none

## env pairs appended over inherit
fixture env-pairs <<'EOF'
rw+=( "$DIR" )
env+=(
  CFGTEST_A "alpha"
  CFGTEST_B "$DIR/state"
)
EOF
check "env-pairs: inside.sh passes" env-pairs

## env replaced: environment cleared, declared pairs win
fixture env-replace <<'EOF'
rw+=( "$DIR" )
env=( CFGTEST_ONLY "solo" )
EOF
check "env-replace: inside.sh passes" env-replace
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check "env-replace: host env cleared (canary absent)" env-replace \
  bash -c '[[ -z "${SANDBOX_CFGTEST_CANARY:-}" ]]'

## symlinks created inside
fixture links <<'EOF'
rw+=( "$DIR" )
link+=(
  "$DIR:$HOME/dir"
  "/nix/store:$HOME/store"
)
EOF
check "links: inside.sh passes" links

## extra host binds: ro stays read-only, rw writes reach the host
mkdir -p "$root/shared-ro" "$root/shared-rw"
echo data >"$root/shared-ro/file"
fixture binds <<EOF
rw+=(
  "\$DIR"
  "$root/shared-rw"
)
ro+=( "$root/shared-ro" )
EOF
check "binds: inside.sh passes" binds
check "binds: rw write reaches the host" binds \
  bash -c "echo from-inside >$root/shared-rw/probe"
if [[ "$(cat "$root/shared-rw/probe" 2>/dev/null)" == from-inside ]]; then
  pass "binds: rw write visible outside"
else
  fail "binds: rw write not visible outside"
fi

## rw pairs: host src mounted read-write at a different path inside,
## writes reach the host
mkdir -p "$root/bind-src"
echo bind-data >"$root/bind-src/file"
fixture rw-pairs <<EOF
rw+=( "\$DIR" "$root/bind-src:/var/bind-dest" )
EOF
check "rw-pairs: inside.sh passes" rw-pairs
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check "rw-pairs: src content visible at dest" rw-pairs \
  bash -c '[[ "$(cat /var/bind-dest/file)" == bind-data ]]'
check "rw-pairs: dest is writable" rw-pairs \
  bash -c 'echo from-inside >/var/bind-dest/probe'
if [[ "$(cat "$root/bind-src/probe" 2>/dev/null)" == from-inside ]]; then
  pass "rw-pairs: dest write visible at host src"
else
  fail "rw-pairs: dest write not visible at host src"
fi

## missing parent dirs: a file bound under a directory that exists nowhere in
## the namespace (bwrap creates the mountpoint but not its parents; the
## wrapper emits --dir for them). Not /bin, which the stock
## policy binds read-only.
mkdir -p "$root/parent-src"
echo parent-ok >"$root/parent-src/tool"
fixture missing-parent <<EOF
rw+=( "\$DIR" )
ro+=( "$root/parent-src/tool:/absent/probe-tool" "$root/parent-src/tool:/opt/deep/nested/tool" )
EOF
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check "missing-parent: file bind under absent dir" missing-parent \
  bash -c '[[ "$(cat /absent/probe-tool)" == parent-ok ]]'
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check "missing-parent: file bind under absent nested dir" missing-parent \
  bash -c '[[ "$(cat /opt/deep/nested/tool)" == parent-ok ]]'

## ro pairs: same relocation, but writes at the dest are refused
mkdir -p "$root/ro-pair-src"
echo ro-data >"$root/ro-pair-src/file"
fixture ro-pairs <<EOF
rw+=( "\$DIR" )
ro+=( "$root/ro-pair-src:/var/ro-dest" )
EOF
check "ro-pairs: inside.sh passes" ro-pairs
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check "ro-pairs: src content visible at dest" ro-pairs \
  bash -c '[[ "$(cat /var/ro-dest/file)" == ro-data ]]'
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check "ro-pairs: dest refuses writes" ro-pairs \
  bash -c '! echo from-inside >/var/ro-dest/probe 2>/dev/null'
if [[ ! -e "$root/ro-pair-src/probe" ]]; then
  pass "ro-pairs: host src untouched"
else
  fail "ro-pairs: write leaked into the host src"
fi

## nested binds: the deeper dest wins whatever order the cfg lists them in,
## so a ro file stays read-only inside the rw project and a rw dir stays
## writable inside a ro tree (both listed child-first on purpose)
mkdir -p "$root/nested-tree/cache"
fixture nested <<EOF
ro+=( "\$DIR/locked.nix" )
rw+=( "\$DIR" "$root/nested-tree/cache:/opt/tree/cache" )
ro+=( "$root/nested-tree:/opt/tree" )
EOF
echo locked >"$root/nested/locked.nix"
check "nested: inside.sh passes" nested
check "nested: ro file inside rw dir refuses writes" nested \
  bash -c "! echo from-inside >$root/nested/locked.nix 2>/dev/null"
check "nested: rw dir inside ro tree is writable" nested \
  bash -c 'echo from-inside >/opt/tree/cache/probe'
check "nested: ro tree around it refuses writes" nested \
  bash -c '! echo from-inside >/opt/tree/probe 2>/dev/null'
if [[ "$(cat "$root/nested/locked.nix")" == locked && \
      "$(cat "$root/nested-tree/cache/probe" 2>/dev/null)" == from-inside && \
      ! -e "$root/nested-tree/probe" ]]; then
  pass "nested: host sees only the rw write"
else
  fail "nested: host copies wrong"
fi

## pins: the directories between a ro file and its rw root are mountpoints,
## so renaming one away (to put a fresh copy at the original path) fails
fixture pins <<'EOF'
rw+=( "$DIR" )
ro+=( "$DIR/sub/deeper/locked" )
EOF
mkdir -p "$root/pins/sub/deeper"
echo locked >"$root/pins/sub/deeper/locked"
check "pins: inside.sh passes" pins
check "pins: parent of ro file can't be renamed" pins \
  bash -c "! mv $root/pins/sub/deeper $root/pins/sub/moved 2>/dev/null"
check "pins: grandparent can't be renamed" pins \
  bash -c "! mv $root/pins/sub $root/pins/moved 2>/dev/null"
check "pins: pinned dirs stay writable" pins \
  bash -c "echo from-inside >$root/pins/sub/deeper/probe"
if [[ "$(cat "$root/pins/sub/deeper/locked")" == locked && ! -e "$root/pins/moved" && \
      "$(cat "$root/pins/sub/deeper/probe" 2>/dev/null)" == from-inside ]]; then
  pass "pins: host tree in place"
else
  fail "pins: host tree changed"
fi

## late hooks: a per-user layer sees the project's rw roots and protects a
## file under each, though it is sourced before the project cfg
mkdir -p "$XDG_CONFIG_HOME/sandbox"
cat >"$XDG_CONFIG_HOME/sandbox/default.cfg" <<'EOF'
late+=( 'for r in "${rw[@]}"; do [[ ! -e "$r/protected" ]] || ro+=( "$r/protected" ); done' )
EOF
fixture late <<'EOF'
rw+=( "$DIR" )
EOF
echo keep >"$root/late/protected"
check "late: hook-derived ro refuses writes" late \
  bash -c "! echo from-inside >$root/late/protected 2>/dev/null"
if [[ "$(cat "$root/late/protected")" == keep ]]; then
  pass "late: host copy intact"
else
  fail "late: host copy changed"
fi
rm "$XDG_CONFIG_HOME/sandbox/default.cfg"

## devices: a dev entry passes a usable device node through, where the same
## node behind a plain rw bind is mounted nodev and refuses to open. /dev/zero
## stands in for /dev/kvm — always present, world-readable, and its content is
## self-evident. Both land at fresh dests so bwrap's own /dev/zero can't be
## what answers.
fixture devices <<'EOF'
rw+=( "$DIR" /dev/zero:/var/rw-zero )
dev+=( /dev/zero:/var/dev-zero )
EOF
check "devices: inside.sh passes" devices
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check "devices: dev dest is a char device" devices \
  bash -c '[[ -c /var/dev-zero ]]'
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check "devices: dev dest reads as the real device" devices \
  bash -c '[[ "$(head -c3 /var/dev-zero | tr -d "\0" | wc -c)" == 0 ]]'
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check_fails "devices: same node via rw bind is unopenable (nodev)" devices \
  bash -c ': </var/rw-zero'

## escaped colons: \: is a literal colon in a path, not a pair separator
mkdir -p "$root/co:lon"
echo colon-data >"$root/co:lon/file"
fixture colon-escape <<EOF
rw+=( "\$DIR" )
ro+=( "$root/co\:lon:/var/colon-dest" )
EOF
check "colon-escape: inside.sh passes" colon-escape
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check "colon-escape: escaped src visible at dest" colon-escape \
  bash -c '[[ "$(cat /var/colon-dest/file)" == colon-data ]]'

## overlays: reads come from the host path, writes divert to the store dir
mkdir -p "$root/overlay-lower"
echo lower-data >"$root/overlay-lower/file"
fixture overlays <<EOF
rw+=( "\$DIR" )
overlay+=( "$root/overlay-lower:$root/overlay-store" )
EOF
check "overlays: inside.sh passes" overlays
check "overlays: lower content visible" overlays \
  bash -c "[[ \"\$(cat $root/overlay-lower/file)\" == lower-data ]]"
check "overlays: dest accepts writes" overlays \
  bash -c "echo from-inside >$root/overlay-lower/probe && echo modified >$root/overlay-lower/file"
if [[ ! -e "$root/overlay-lower/probe" && \
      "$(cat "$root/overlay-lower/file" 2>/dev/null)" == lower-data ]]; then
  pass "overlays: host lower untouched"
else
  fail "overlays: writes leaked into the lower dir"
fi
if [[ "$(cat "$root/overlay-store/probe" 2>/dev/null)" == from-inside && \
      "$(cat "$root/overlay-store/file" 2>/dev/null)" == modified ]]; then
  pass "overlays: writes landed in the store"
else
  fail "overlays: writes missing from the store"
fi
check "overlays: store persists across launches" overlays \
  bash -c "[[ \"\$(cat $root/overlay-lower/file)\" == modified && \"\$(cat $root/overlay-lower/probe)\" == from-inside ]]"

## masks: secrets under an rw bind are hidden, host copies stay intact
fixture masks <<'EOF'
rw+=( "$DIR" )
mask+=(
  "$DIR/secret-dir"
  "$DIR/secret-file"
  "$DIR/never-existed"
)
EOF
mkdir -p "$root/masks/secret-dir"
echo top-secret >"$root/masks/secret-dir/inner"
echo top-secret >"$root/masks/secret-file"
check "masks: inside.sh passes" masks
check "masks: dir content hidden" masks \
  bash -c "[[ ! -e $root/masks/secret-dir/inner ]]"
check "masks: file reads empty" masks \
  bash -c "[[ -z \$(cat $root/masks/secret-file) ]]"
check "masks: absent path masked as /dev/null" masks \
  bash -c "[[ -c $root/masks/never-existed ]]"
# file masks are writable like the tmpfs dir masks: redirects are swallowed
# by the device instead of failing with EROFS
check "masks: file swallows writes" masks \
  bash -c "echo discard >$root/masks/secret-file"
if [[ "$(cat "$root/masks/secret-dir/inner" 2>/dev/null)" == top-secret && \
      "$(cat "$root/masks/secret-file" 2>/dev/null)" == top-secret ]]; then
  pass "masks: host copies intact"
else
  fail "masks: host copies damaged"
fi
# bwrap creates the mountpoint for an absent mask through the rw bind: an
# empty regular file must remain on the host afterwards.
if [[ -f "$root/masks/never-existed" && ! -s "$root/masks/never-existed" ]]; then
  pass "masks: placeholder left on host"
else
  fail "masks: placeholder missing on host"
fi

## masks under a pair dest: dir-vs-file resolved against the pair source
mkdir -p "$root/bind-mask-src/secret-dir"
echo top-secret >"$root/bind-mask-src/secret-dir/inner"
echo top-secret >"$root/bind-mask-src/secret-file"
fixture bind-mask <<EOF
rw+=( "\$DIR" "$root/bind-mask-src:/var/bind-mask" )
mask+=(
  /var/bind-mask/secret-dir
  /var/bind-mask/secret-file
)
EOF
check "bind-mask: inside.sh passes" bind-mask
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check "bind-mask: dir masked as tmpfs at dest" bind-mask \
  bash -c '[[ -d /var/bind-mask/secret-dir && ! -e /var/bind-mask/secret-dir/inner ]]'
# shellcheck disable=SC2016 # expansion happens inside the sandbox
check "bind-mask: file reads empty at dest" bind-mask \
  bash -c '[[ -c /var/bind-mask/secret-file && -z "$(cat /var/bind-mask/secret-file)" ]]'

## pre/post hooks run outside, exit code passes through
fixture hooks <<'EOF'
rw+=( "$DIR" )
pre+=(  'touch "$DIR/.pre-ran"' )
post+=( 'touch "$DIR/.post-ran"' )
EOF
in_sandbox hooks bash -c 'exit 7' 2>/dev/null
rc=$?
if [[ "$rc" -eq 7 ]]; then pass "hooks: exit code passed through"; else fail "hooks: exit code $rc (want 7)"; fi
if [[ -f "$root/hooks/.pre-ran"  ]]; then pass "hooks: pre ran";  else fail "hooks: pre did not run";  fi
if [[ -f "$root/hooks/.post-ran" ]]; then pass "hooks: post ran"; else fail "hooks: post did not run"; fi

## failing pre aborts the launch before anything runs inside
fixture pre-fails <<'EOF'
rw+=( "$DIR" )
pre+=( 'false' )
EOF
check_fails "pre-fails: launch aborted" pre-fails touch "$root/pre-fails/.ran"
if [[ ! -e "$root/pre-fails/.ran" ]]; then
  pass "pre-fails: command never ran"
else
  fail "pre-fails: command ran despite failing pre"
fi

## show modes: print without launching; --show-config output re-sources
if out="$("$SANDBOX_BIN" --show-config "$root/defaults")" \
   && grep -q '^tmpfs=(' <<<"$out" && bash -c "source <(printf '%s' \"\$1\")" _ "$out"; then
  pass "show-config: prints sourceable policy"
else
  fail "show-config: broken output"
fi
if "$SANDBOX_BIN" --show-config-'#' "$root/defaults" | grep -q '^# net='; then
  pass "show-config-#: output commented"
else
  fail "show-config-#: output not commented"
fi
if out="$("$SANDBOX_BIN" --show-command "$root/defaults" -- true)" \
   && grep -q -- '--unshare-all' <<<"$out" \
   && [[ "$out" == "bwrap "*" --seccomp 10 "*" -- /"*"/landlock-exec true 10<"* ]]; then
  pass "show-command: prints bwrap invocation incl. seccomp fd and landlock"
else
  fail "show-command: broken output"
fi

## allow list: a project cfg is sourced only as last allowed, so new, edited
## and subdir-shadowing cfgs are refused until `--allow`
mkdir -p "$root/unallowed"
# shellcheck disable=SC2016 # the cfg expands $DIR itself
echo 'rw+=( "$DIR" )' >"$root/unallowed/.sandbox.cfg"
check_fails "allow: new cfg refused" unallowed true
if "$SANDBOX_BIN" "$root/unallowed" --show-config >/dev/null 2>&1; then
  fail "allow: --show-config sourced a new cfg"
else
  pass "allow: --show-config refuses a new cfg"
fi
"$SANDBOX_BIN" "$root/unallowed" --allow >/dev/null
check "allow: allowed cfg launches" unallowed true
echo '# edited' >>"$root/unallowed/.sandbox.cfg"
check_fails "allow: edited cfg refused" unallowed true
"$SANDBOX_BIN" "$root/unallowed" --allow >/dev/null
if [[ "$(grep -c "  $root/unallowed/.sandbox.cfg\$" "$XDG_DATA_HOME/sandbox/allowed")" == 1 ]]; then
  pass "allow: re-allow replaces the path's line"
else
  fail "allow: re-allow left duplicate lines"
fi
if (cd "$XDG_DATA_HOME/sandbox" && sha256sum --quiet -c allowed); then
  pass "allow: list verifies with sha256sum -c"
else
  fail "allow: list does not match sha256sum"
fi
mkdir -p "$root/unallowed/sub"
echo 'rw+=( / )' >"$root/unallowed/sub/.sandbox.cfg"
check_fails "allow: shadowing subdir cfg refused" unallowed/sub true

# Inside, --allow must refuse on its own account (not because the list is
# unreachable): $SANDBOX is set there.
sandbox_store="$(readlink -f "$SANDBOX_BIN")"
if out="$(in_sandbox defaults "$sandbox_store" "$root/defaults" --allow 2>&1)"; then
  fail "allow: --allow ran inside a sandbox"
elif [[ "$out" == *"inside a sandbox"* ]]; then
  pass "allow: --allow refused inside a sandbox"
else
  fail "allow: --allow failed inside for another reason"
  printf '%s\n' "$out" | sed 's/^/      /'
fi

# A cfg exposing the list's directory rw still gets the list read-only.
fixture allow-dir-rw <<EOF
rw+=( "\$DIR" "$XDG_DATA_HOME" )
EOF
before="$(cat "$XDG_DATA_HOME/sandbox/allowed")"
check "allow-dir-rw: rest of XDG_DATA_HOME writable" allow-dir-rw \
  bash -c "echo from-inside >$XDG_DATA_HOME/probe"
check "allow-dir-rw: allow list refuses writes" allow-dir-rw \
  bash -c "! echo forged >>$XDG_DATA_HOME/sandbox/allowed 2>/dev/null && ! touch $XDG_DATA_HOME/sandbox/new 2>/dev/null"
if [[ "$(cat "$XDG_DATA_HOME/sandbox/allowed")" == "$before" ]]; then
  pass "allow-dir-rw: host list intact"
else
  fail "allow-dir-rw: host list changed"
fi

## limit: systemd-run passes the command on as it is
if [[ -d "${XDG_RUNTIME_DIR:-}/systemd" ]] && systemd-run --user --scope --quiet --collect true 2>/dev/null; then
  fixture limit <<'EOF'
rw+=( "$DIR" )
limit=( TasksMax 4096 )
EOF
  # shellcheck disable=SC2016 # must arrive unexpanded
  if out="$(in_sandbox limit printf '%s|' '$HOME plays' '$HOME' 'a ${HOME}' '$$' 2>&1)" \
    && [[ "$out" == '$HOME plays|$HOME|a ${HOME}|$$|' ]]; then
    pass "limit: \$ in the command arrives unchanged"
  else
    fail "limit: \$ in the command was changed"
    printf '%s\n' "$out" | sed 's/^/      /'
  fi
else
  echo "skip: limit check (no systemd user session)"
fi

## unknown seccomp filter name refuses to launch
fixture bad-seccomp <<'EOF'
rw+=( "$DIR" )
seccomp=no-such-filter
EOF
check_fails "bad-seccomp: launch refused" bad-seccomp true

## enabled instances: --enable, --disable and --list, with a stand-in systemctl
mkdir -p "$root/bin" "$root/units/My Project/sub" "$root/units/other" "$root/state"
cat >"$root/bin/systemctl" <<EOF
#!$BASH
echo "\$*" >>"$root/systemctl.log"
[[ "\$*" != *is-active* ]] || exec test -e "$root/systemctl.active"
[[ ! -e "$root/systemctl.fail" ]]
EOF
chmod +x "$root/bin/systemctl"
touch "$root/units/My Project/.sandbox.cfg" "$root/units/other/.sandbox.cfg"
units() { # EXPECTED_STATUS ARGS...: output in $out, systemctl calls in $calls
  local want="$1" status=0
  shift
  : >"$root/systemctl.log"
  out="$(PATH="$root/bin:$PATH" XDG_CONFIG_HOME="$root/config" "$SANDBOX_BIN" "$@" 2>&1)" || status=$?
  calls="$(<"$root/systemctl.log")"
  [[ "$status" == "$want" ]]
}
expect() { # LABEL CONDITION...
  local label="$1"
  shift
  if "$@"; then pass "units: $label"; else fail "units: $label (out: $out; calls: $calls)"; fi
}
instances="$root/state/sandbox/instances"
# Paths as systemd-escape has them; $root has none but plain characters
base="${root#/}"
base="${base//-/\\x2d}/units"
base="${base//\//-}"
mine="$base-My\\x20Project" other="$base-other"
expect "not before the cfg is allowed" units 1 "$root/units/other" --enable
"$SANDBOX_BIN" "$root/units/My Project" --allow >/dev/null
"$SANDBOX_BIN" "$root/units/other" --allow >/dev/null
units 0 "$root/units/My Project/sub" --enable
expect "instance from the cfg's dir" grep -qxF -- "--user restart sandbox@$mine.socket" <<<"$calls"
if command -v systemd-escape >/dev/null; then
  expect "as systemd-escape has it" test "$mine" == "$(systemd-escape --path "$root/units/My Project")"
fi
expect "says the name" test "$out" == "enabled my-project, $root/units/My Project"
wants="$root/config/systemd/user/sockets.target.wants"
expect "started at login" test "$(readlink "$wants/sandbox@$mine.socket")" == ../sandbox@.socket
expect "nothing extra by default" test ! -e "$root/config/systemd/user/sandbox@$mine.socket.d" -a ! -e "$instances/$mine/clients"
expect "enabling again is fine" units 0 "$root/units/My Project" --enable
expect "a dir after --enable is the dir" units 0 --enable "$root/units/other"
units 0 --list
expect "list" test "$out" == "my-project	$root/units/My Project
other	$root/units/other"
units 0 "$root/units/other" --disable
expect "disable by dir" test ! -L "$wants/sandbox@$other.socket"
expect "disable leaves the state dir" test -d "$instances/$other"
rm -r "$root/units/My Project"
units 0 --disable my-project
expect "disable by name, dir gone" test "$calls" == "--user stop sandbox@$mine.socket sandbox@$mine.service
--user daemon-reload" -a ! -L "$wants/sandbox@$mine.socket"
expect "disable what isn't enabled" units 1 --disable my-project
expect "disable a name nobody has" units 1 --disable nobody
dropin="$root/config/systemd/user/sandbox@$other.socket.d/listen.conf"
for bad in 2201 10.0.0.5 999.1.1.1:22 10.0.0.256:22 10.0.0.5:0 10.0.0.5:65536 10.0.0.5:99999999999999999999 "/a b" "/a%h" $'/a\nExecStartPre=/b' relative; do
  expect "bad address refused: ${bad@Q}" units 1 "$root/units/other" --enable --listen "$bad"
done
expect "too many addresses refused" units 1 "$root/units/other" --enable --listen /1 --listen /2 --listen /3 --listen /4 --listen /5 --listen /6 --listen /7
expect "unknown client refused" units 1 "$root/units/other" --enable --client laptop
expect "refusals record nothing" test ! -L "$wants/sandbox@$other.socket" -a ! -e "$dropin"
expect "--listen needs --enable" units 1 --list --listen 10.0.0.5:2201
mkdir -p "$root/state/sandbox/clients/laptop"
touch "$root/state/sandbox/clients/laptop/id.pub"
units 0 "$root/units/other" --enable --listen 10.0.0.5:2201 --listen '[fd00::1]:2201' --client laptop
expect "addresses in the drop-in" test "$(grep -v '^#' "$dropin")" == "[Socket]
ListenStream=10.0.0.5:2201
ListenStream=[fd00::1]:2201"
expect "default client stays in" test "$(<"$instances/$other/clients")" == "default
laptop"
units 0 "$root/units/other" --enable
expect "kept when not given again" test "$(grep -c ListenStream "$dropin")$(wc -l <"$instances/$other/clients")" == 22
touch "$root/systemctl.fail"
units 1 "$root/units/other" --enable --listen 10.0.0.255:65535
expect "a failed change is undone" test "$(grep -c '10.0.0.5:2201' "$dropin")$(grep -c 255 "$instances/$other/listen")" == 10
rm "$root/systemctl.fail"
touch "$root/systemctl.active"
units 0 "$root/units/other" --enable --client laptop
expect "clients reloaded while running" grep -qxF -- "--user reload sandbox@$other.service" <<<"$calls"
units 0 "$root/units/other" --enable --listen /run/x.sock
expect "a running one isn't restarted" test "$(grep -c 'restart' <<<"$calls")" == 0
expect "but says so" grep -q 'still listens where it did' <<<"$out"
units 0 "$root/units/other" --enable --client default
expect "says who is out" grep -q 'No new logins for: laptop' <<<"$out"
rm "$root/systemctl.active"
units 0 "$root/units/other" --disable
expect "disable takes addresses and clients" test ! -e "$dropin" -a ! -e "$instances/$other/clients" -a ! -e "$instances/$other/listen"
touch "$root/systemctl.fail"
units 1 "$root/units/other" --enable
expect "a failed enable records nothing" test ! -L "$wants/sandbox@$other.socket"
rm "$root/systemctl.fail"
# The inner shell expands $0
# shellcheck disable=SC2016
expect "refused inside a sandbox" env SANDBOX=1 "$BASH" -c '! "$0" --list 2>/dev/null' "$SANDBOX_BIN"

## names: one a directory, claimed by --allow and by launches
names="$root/state/sandbox/names"
named() { # DIR CFG_TEXT: writes the cfg and allows it, output in $out
  mkdir -p "$root/names/$1"
  # shellcheck disable=SC2016 # the cfg expands them itself
  printf '%s\n' "$2" 'rw+=( "$DIR" )' "late+=( 'echo \$name >name' )" >"$root/names/$1/.sandbox.cfg"
  out="$("$SANDBOX_BIN" "$root/names/$1" --allow 2>&1)"
}
calls=
named one 'name=mine'
expect "name: from the cfg" test "$out" == "allowed $root/names/one/.sandbox.cfg as mine" -a "$(<"$names/mine")" == "$root/names/one"
named Two ''
expect "name: else the dir's" grep -q 'as two$' <<<"$out"
named copy 'name=mine'
expect "name: taken, and by whom" grep -q "The name mine belongs to $root/names/one\\." <<<"$out"
expect "name: taken, not enabled" units 1 "$root/names/copy" --enable
expect "name: taken, still launches" "$SANDBOX_BIN" "$root/names/copy" -- true
expect "name: cfg layers see they have none" test -z "$(cat "$root/names/copy/name")"
expect "name: or which" test "$("$SANDBOX_BIN" "$root/names/one" -- true && cat "$root/names/one/name")" == mine
expect "name: the owner keeps it" test "$(<"$names/mine")" == "$root/names/one"
named one 'name=other-one'
expect "name: a new one frees the old" test ! -e "$names/mine" -a -e "$names/other-one"
expect "name: a launch claims it" "$SANDBOX_BIN" "$root/names/copy" -- true
expect "name: and has it" test "$(<"$names/mine")" == "$root/names/copy"
rm -r "$root/names/copy"
named one 'name=mine'
expect "name: free when its dir is gone" test "$(<"$names/mine")" == "$root/names/one"
# The bad one stays allowed, but can't be used
expect "name: a bad one is refused" grep -q "not 'Not/ok'" <<<"$(named bad 'name=Not/ok'; echo "$out")"

## the instances' state, with the key that opens them, is masked wherever a cfg
## exposes it
mkdir -p "$root/state/sandbox/clients/default"
echo secret >"$root/state/sandbox/clients/default/id"
for kind in ro rw; do
  fixture "state-$kind" <<EOF
$kind+=( "$root/state" "$root/state:/elsewhere" )
EOF
  check "state-$kind: key hidden" "state-$kind" \
    bash -c "! cat $root/state/sandbox/clients/default/id /elsewhere/sandbox/clients/default/id 2>/dev/null | grep -q secret"
done

## --cfg: the file named is the whole policy above the default one
mkdir -p "$root/cfg-given/sub" "$XDG_CONFIG_HOME/sandbox"
echo visible >"$root/cfg-given/sub/file"
# Neither may be sourced: not the project's, unallowed, nor the per-user one
echo "touch $root/cfg-project-ran" >"$root/cfg-given/.sandbox.cfg"
echo "touch $root/cfg-user-ran" >"$XDG_CONFIG_HOME/sandbox/default.cfg"
# shellcheck disable=SC2016 # the cfg expands $DIR itself
echo 'ro+=( "$DIR" )' >"$root/given.cfg"
if out="$("$SANDBOX_BIN" "$root/cfg-given/sub" --cfg "$root/given.cfg" -- \
  bash -c "cat file && ! touch new 2>/dev/null && ! test -e ../.sandbox.cfg && echo \$SANDBOX" 2>&1)" \
  && [[ "$out" == "visible
$root/given.cfg" ]]; then
  pass "cfg: launches with the given policy, for the dir itself"
else
  fail "cfg: launch with a given policy"
  printf '%s\n' "$out" | sed 's/^/      /'
fi
if [[ -e "$root/cfg-project-ran" || -e "$root/cfg-user-ran" ]]; then
  fail "cfg: another layer was sourced"
else
  pass "cfg: neither the project's nor the per-user cfg is sourced"
fi
if CFG="$root/given.cfg" "$SANDBOX_BIN" "$root/cfg-given/sub" -- true 2>/dev/null; then
  fail "cfg: taken from the environment"
else
  pass "cfg: not taken from the environment"
fi
for bad in given.cfg "$root/missing.cfg" "$root/cfg-given" ""; do
  if (cd "$root" && "$SANDBOX_BIN" "$root/cfg-given" --cfg "$bad" -- true 2>/dev/null); then
    fail "cfg: accepted ${bad@Q}"
  else
    pass "cfg: refused ${bad@Q}"
  fi
done
for mode in --allow --enable --disable --list; do
  if "$SANDBOX_BIN" "$root/cfg-given" --cfg "$root/given.cfg" "$mode" >/dev/null 2>&1; then
    fail "cfg: accepted with $mode"
  else
    pass "cfg: refused with $mode"
  fi
done
rm "$XDG_CONFIG_HOME/sandbox/default.cfg"

## no cfg anywhere up the tree refuses to launch
mkdir -p "$root/no-cfg"
found=
walk="$root/no-cfg"
while :; do
  [[ -f "$walk/.sandbox.cfg" ]] && { found=1; break; }
  [[ "$walk" == "/" || -z "$walk" ]] && break
  walk="${walk%/*}"
done
if [[ -n "$found" ]]; then
  printf 'skip: no-cfg check (an ancestor of %s has a .sandbox.cfg)\n' "$root"
else
  if "$SANDBOX_BIN" "$root/no-cfg" -- true 2>/dev/null; then
    fail "no-cfg: launched without a cfg"
  else
    pass "no-cfg: launch refused"
  fi
fi

echo
echo "passed: $pass  failed: $fail"
[[ "$fail" -eq 0 ]]
