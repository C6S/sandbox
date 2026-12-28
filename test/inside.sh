#!/usr/bin/env bash
# In-sandbox enforcement checks: run this *inside* a sandbox to validate that
# the loaded .sandbox.cfg is actually enforced — binds, tmpfs, masks,
# hide-by-omission, net, and the seccomp profile. From a project directory containing this repo:
#
#   sandbox -- bash test/inside.sh
#
# (invoke via `bash`: /usr/bin/env does not exist inside the sandbox, so the
# shebang cannot be resolved there)
#
# Exit: 0 all checks pass, 1 any failure, 2 not inside a sandbox.
set -uo pipefail

pass=0 fail=0 skipped=0
ok()   { printf 'ok:   %s\n' "$1"; pass=$((pass + 1)); }
bad()  { printf 'FAIL: %s\n' "$1"; fail=$((fail + 1)); }
skip() { printf 'skip: %s\n' "$1"; skipped=$((skipped + 1)); }

if [[ -z "${SANDBOX:-}" || ! -f "${SANDBOX:-}" ]]; then
  echo "SANDBOX not set or unreadable - not inside a sandbox?" >&2
  exit 2
fi

# Learn the policy: prefer the fully-resolved cfg the driver baked next to
# the project cfg (--show-config output: complete assignments, all layers
# applied — including default-layer mounts like the NixOS env shim that the
# project cfg alone can't reveal). Fall back to re-sourcing the project cfg
# over empty vars; either way nothing is pulled from $HOME or /etc here.
# DIR is referenced by the sourced cfg; pre/post are sourced but not probed.
# shellcheck disable=SC2034
DIR="${SANDBOX%/.sandbox.cfg}"
# shellcheck disable=SC2034
tmpfs=() ro=() rw=() dev=() overlay=() mask=() link=() env=( inherit ) pre=() post=()
net=1
seccomp=default
if [[ -f "$DIR/resolved.cfg" ]]; then
  # shellcheck disable=SC1091
  source "$DIR/resolved.cfg"
else
  # shellcheck disable=SC1090
  source "$SANDBOX"
fi

fstype() { stat -f -c %T "$1" 2>/dev/null; }

# Probe write access by creating and removing a file; meaningful only for
# directories the current user could write to were they not read-only.
can_write() {
  local file="$1/.sandbox-enforce-probe.$$"
  if ( : >"$file" ) 2>/dev/null; then
    rm -f "$file"
    return 0
  fi
  return 1
}

# ro/rw entries may be SRC:DEST pairs (\: escapes a literal colon); only
# the dest exists inside. For plain entries the split leaves the path
# unchanged.
dest_of() {
  local entry="${1//\\:/$'\x01'}"
  entry="${entry#*:}"
  printf '%s' "${entry//$'\x01'/:}"
}
src_of() {
  local entry="${1//\\:/$'\x01'}"
  entry="${entry%%:*}"
  printf '%s' "${entry//$'\x01'/:}"
}

# A path counts as bound if it lies under a mount dest, or if a dest lies
# under it — bwrap creates missing mountpoints, so a bind at /usr/bin/env
# materializes /usr inside.
is_bound() {
  local path i
  for path in "${ro[@]}" "${rw[@]}" "${tmpfs[@]}"; do
    path="$(dest_of "$path")"
    [[ "$1" == "$path" || "$1" == "$path"/* || "$path" == "$1"/* ]] && return 0
  done
  # overlays mount inside at the entry's src half (the store stays outside)
  for path in "${overlay[@]}"; do
    path="$(src_of "$path")"
    [[ "$1" == "$path" || "$1" == "$path"/* || "$path" == "$1"/* ]] && return 0
  done
  return 1
}

## Base invariants
for path in "$HOME" /tmp; do
  if [[ "$(fstype "$path")" == tmpfs ]]; then
    ok "$path is tmpfs"
  else
    bad "$path is not tmpfs (got: $(fstype "$path"))"
  fi
done
if [[ -d /nix/store ]]; then ok "/nix/store present"; else bad "/nix/store missing"; fi
# #!/bin/sh scripts (git hooks) need it on NixOS and FHS hosts alike
if /bin/sh -c 'exit 0' 2>/dev/null; then ok "/bin/sh runs"; else bad "/bin/sh missing or broken"; fi
if [[ ! -w "$SANDBOX" ]]; then ok "cfg is read-only"; else bad "cfg is writable"; fi

## Hide-by-omission: host paths that exist outside must be absent unless bound
for path in /root /boot /etc/shadow /usr "$HOME/.ssh" "$HOME/.gnupg"; do
  if is_bound "$path"; then
    skip "$path is bound by cfg"
  elif [[ -e "$path" ]]; then
    bad "$path leaked into the sandbox"
  else
    ok "$path absent"
  fi
done

## Cfg-declared binds
for path in "${rw[@]}"; do
  path="$(dest_of "$path")"
  if [[ -d "$path" ]]; then
    if can_write "$path"; then ok "rw dir writable: $path"; else bad "rw dir not writable: $path"; fi
  elif [[ -e "$path" ]]; then
    if [[ -w "$path" ]]; then ok "rw file writable: $path"; else bad "rw file not writable: $path"; fi
  else
    bad "rw path missing: $path"
  fi
done

for path in "${ro[@]}"; do
  path="$(dest_of "$path")"
  if [[ -d "$path" ]]; then
    # Only user-writable-on-host dirs discriminate EROFS from EACCES; root-owned
    # ones fail either way, which is still the correct observable behavior.
    if can_write "$path"; then bad "ro dir writable: $path"; else ok "ro dir read-only: $path"; fi
  elif [[ -e "$path" ]]; then
    if [[ -w "$path" ]]; then bad "ro file writable: $path"; else ok "ro file read-only: $path"; fi
  else
    bad "ro path missing: $path"
  fi
done

# A dev entry has to arrive as a device node that actually opens: a plain bind
# would still produce the node, so only opening it proves nodev was dropped.
for path in "${dev[@]}"; do
  path="$(dest_of "$path")"
  if [[ ! -c "$path" && ! -b "$path" ]]; then
    bad "dev not a device node: $path"
  elif ( : <"$path" ) 2>/dev/null; then
    ok "dev openable: $path"
  else
    bad "dev present but unopenable (nodev?): $path"
  fi
done

for entry in "${overlay[@]}"; do
  dest="$(src_of "$entry")"
  if [[ "$(fstype "$dest")" != overlayfs ]]; then
    bad "overlay dest not overlayfs: $dest (got: $(fstype "$dest"))"
  elif can_write "$dest"; then
    ok "overlay dest writable: $dest"
  else
    bad "overlay dest not writable: $dest"
  fi
done

## Masks: dirs must be an empty tmpfs; files must be /dev/null (reads empty,
## writes discarded). Masks are emitted even for paths absent on the host,
## so a path missing inside means the mask was not applied.
for path in "${mask[@]}"; do
  if [[ -d "$path" ]]; then
    if [[ "$(fstype "$path")" == tmpfs && -z "$(ls -A "$path" 2>/dev/null)" ]]; then
      ok "mask dir is empty tmpfs: $path"
    else
      bad "mask dir not masked: $path"
    fi
  elif [[ -c "$path" ]]; then
    if [[ -z "$(cat "$path" 2>/dev/null)" ]]; then
      ok "mask file reads empty: $path"
    else
      bad "mask file has content: $path"
    fi
  elif [[ -e "$path" ]]; then
    bad "mask path not masked: $path"
  else
    bad "mask path missing: $path"
  fi
done

for entry in "${link[@]}"; do
  target="$(src_of "$entry")"
  linkpath="$(dest_of "$entry")"
  if [[ "$(readlink "$linkpath" 2>/dev/null)" == "$target" ]]; then
    ok "link $linkpath -> $target"
  else
    bad "link $linkpath does not point to $target"
  fi
done

## Declared env pairs
if [[ "${env[0]:-}" == "inherit" ]]; then
  envpairs=( "${env[@]:1}" )
else
  envpairs=( "${env[@]}" )
fi
for (( i = 0; i < ${#envpairs[@]}; i += 2 )); do
  name="${envpairs[i]}" want="${envpairs[i+1]}"
  if [[ "${!name:-}" == "$want" ]]; then
    ok "env $name set"
  else
    bad "env $name='${!name:-}' (want '$want')"
  fi
done

## Network
if command -v ip >/dev/null; then
  ifaces=$(ip -o link show 2>/dev/null | wc -l)
  if [[ "$net" == "1" ]]; then
    if [[ "$ifaces" -gt 1 ]]; then ok "net shared ($ifaces interfaces)"; else bad "net=1 but only loopback visible"; fi
  else
    if [[ "$ifaces" -le 1 ]]; then ok "net isolated (loopback only)"; else bad "net=0 but $ifaces interfaces visible"; fi
  fi
else
  skip "net check (no ip command)"
fi

## Seccomp profile
if command -v unshare >/dev/null; then
  if [[ "$seccomp" == "default" ]]; then
    if err=$(unshare -U true 2>&1); then
      bad "userns creation allowed under default profile"
    elif [[ "$err" == *"not permitted"* ]]; then
      ok "userns creation blocked (EPERM)"
    else
      bad "userns creation failed unexpectedly: $err"
    fi
  elif [[ "$seccomp" == "allow-userns" ]]; then
    if unshare -U true 2>/dev/null; then ok "userns creation allowed"; else bad "userns creation blocked under allow-userns"; fi
    if unshare -rm true 2>/dev/null; then ok "mount ns allowed"; else bad "mount ns blocked under allow-userns"; fi
    # Landlock forbids mounts to whoever it restricts in the file system; the
    # scope alone must not
    if unshare -rm mount -t tmpfs none /tmp 2>/dev/null; then ok "mounting in a mount ns allowed"; else bad "mounting in a mount ns blocked under allow-userns"; fi
  else # none
    if unshare -U true 2>/dev/null; then ok "userns creation allowed (no filter)"; else bad "userns blocked despite seccomp=none"; fi
  fi
else
  skip "userns check (no unshare command)"
fi

# Syscall-level probes need python3 and x86_64 syscall numbers.
if command -v python3 >/dev/null && [[ "$(uname -m)" == "x86_64" ]]; then
  # keyctl(2) is a clean discriminator: unfiltered it fails with ENOKEY/EINVAL,
  # filtered it returns EPERM (errno 1). Exit code = errno.
  python3 -c '
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall(250, 0, 0, 0, 0, 0)  # __NR_keyctl on x86_64
sys.exit(ctypes.get_errno())
'
  e=$?
  if [[ "$seccomp" == "none" ]]; then
    if [[ "$e" -ne 1 ]]; then ok "keyctl unfiltered (errno $e, probe works)"; else bad "keyctl EPERM despite seccomp=none"; fi
  else
    if [[ "$e" -eq 1 ]]; then ok "keyctl denied (EPERM)"; else bad "keyctl not denied (errno $e)"; fi
  fi

  # io_uring_setup with a NULL params: EFAULT (14) unfiltered. Where the
  # host's own kernel.io_uring_disabled denies it, that looks the same.
  python3 -c '
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall(425, 1, None)  # __NR_io_uring_setup
sys.exit(ctypes.get_errno())
'
  e=$?
  if [[ "$seccomp" == "none" ]]; then
    skip "io_uring check (no filter; errno $e)"
  elif [[ "$e" -eq 1 ]]; then
    ok "io_uring denied (EPERM)"
  else
    bad "io_uring not denied (errno $e)"
  fi

  # A kernel without the family says EAFNOSUPPORT (97), the filter EPERM
  for family in 38:AF_ALG 40:AF_VSOCK; do
    python3 -c '
import socket, sys
try:
    socket.socket(int(sys.argv[1]), socket.SOCK_STREAM if sys.argv[1] == "40" else socket.SOCK_SEQPACKET)
except OSError as e:
    sys.exit(e.errno)
' "${family%%:*}"
    e=$?
    if [[ "$seccomp" == "none" ]]; then
      if [[ "$e" -ne 1 ]]; then ok "${family#*:} unfiltered (errno $e)"; else bad "${family#*:} EPERM despite seccomp=none"; fi
    else
      if [[ "$e" -eq 1 ]]; then ok "${family#*:} sockets denied (EPERM)"; else bad "${family#*:} sockets not denied (errno $e)"; fi
    fi
  done

  # 32-bit calls, from this 64-bit process: getpid through int 0x80 and
  # through x32. The filter kills it with SIGSYS, 128 + 31. Without one they
  # work or fail, depending on what the kernel was built with.
  for abi in i386 x32; do
    # In a shell of its own, which is the one to report the kill
    bash -c 'python3 -c "$1" "$2"; exit $?' _ '
import ctypes, mmap, sys
ctypes.CDLL(None).prctl(4, 0)  # PR_SET_DUMPABLE: no core dump on the host
if sys.argv[1] == "x32":
    ctypes.CDLL(None).syscall(ctypes.c_long(0x40000000 | 39))
else:
    page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    page.write(b"\xb8\x14\x00\x00\x00\xcd\x80\xc3")  # mov eax, 20; int 0x80; ret
    ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(page)))()
' "$abi" 2>/dev/null
    e=$?
    if [[ "$seccomp" == "none" ]]; then
      if [[ "$e" -ne 159 ]]; then ok "$abi calls unfiltered (exit $e)"; else bad "$abi call killed despite seccomp=none"; fi
    else
      if [[ "$e" -eq 159 ]]; then ok "$abi calls killed (SIGSYS)"; else bad "$abi call not killed (exit $e)"; fi
    fi
  done

  # ioctl(TIOCSTI): 0 = injected (vulnerable), errno 1 = seccomp EPERM,
  # errno 5 = kernel EIO from dev.tty.legacy_tiocsti=0, 99 = no tty.
  python3 -c '
import fcntl, os, sys
try:
    fd = os.open("/dev/tty", os.O_RDWR)
except OSError:
    sys.exit(99)
try:
    fcntl.ioctl(fd, 0x5412, b"\x00")  # TIOCSTI
    sys.exit(0)
except OSError as e:
    sys.exit(e.errno)
'
  e=$?
  case "$e" in
    99) skip "TIOCSTI check (no controlling tty)" ;;
    0)  bad "TIOCSTI succeeded - terminal injection possible" ;;
    1)  ok "TIOCSTI blocked by seccomp (EPERM)" ;;
    5)  if [[ "$seccomp" == "none" ]]; then
          ok "TIOCSTI blocked by sysctl only (EIO)"
        else
          bad "TIOCSTI hit the sysctl (EIO), not seccomp - filter not applied?"
        fi ;;
    *)  bad "TIOCSTI failed with unexpected errno $e" ;;
  esac
else
  skip "syscall probes (need python3 on x86_64)"
fi

## Abstract unix sockets: the ones made in here have to keep working. That the
## host's are out of reach takes a socket outside, so test/outside.sh has it.
if command -v python3 >/dev/null; then
  if python3 -c '
import socket
a, b = socket.socket(socket.AF_UNIX), socket.socket(socket.AF_UNIX)
a.bind("\0sandbox-enforce-probe")
a.listen()
b.connect("\0sandbox-enforce-probe")
'; then ok "own abstract sockets work"; else bad "own abstract sockets don't work"; fi
else
  skip "abstract socket check (no python3)"
fi

echo
echo "passed: $pass  failed: $fail  skipped: $skipped"
[[ "$fail" -eq 0 ]]
