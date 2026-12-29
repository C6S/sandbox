#!/usr/bin/env bash
set -euo pipefail

# Directory of precompiled seccomp BPF filters. The @sandboxSeccompDir@ placeholder
# is substituted with a nix store path at build time by package.nix.
# The `seccomp` config var names the filter to load ("$seccomp.bpf"); both
# filters deny rarely-needed kernel-attack-surface syscalls and the
# TIOCSTI/TIOCLINUX terminal-injection ioctls:
#   default      - also blocks new user namespaces + the mount syscalls
#   allow-userns - allows them, for projects running rootless podman or
#                  nested nix/bubblewrap builds
# seccomp=none (overridable in a .sandbox.cfg) disables filtering entirely.
SECCOMP_DIR="@sandboxSeccompDir@"

# Runs the command inside with the host's abstract unix sockets out of reach
# (landlock-exec.c). Also substituted at build time.
LANDLOCK_EXEC="@sandboxLandlockExec@"

# Substituted with the package version at build time. When running straight
# from a checkout the placeholder survives, and git describe reports the
# last tag, or tag-commits-ghash[-dirty] when the tree has moved past it.
VERSION="@sandboxVersion@"
version() {
  if [[ "$VERSION" == @sandbox*@ ]]; then
    VERSION="$(git -C "$(dirname "$(readlink -f "$0")")" \
                 describe --tags --dirty 2>/dev/null || echo unknown)"
  fi
  echo "sandbox $VERSION"
}

usage() {
  cat <<EOF
Usage: $(basename "$0") [option] [dir] [-- command [args...]]
       $(basename "$0") --help

  dir   Directory to sandbox into (default: current directory)
  --    Separator before the command to run inside the sandbox
        Without --, opens \$SHELL inside the sandbox

Options:
  --show-config    print the resolved config (all layers applied) and exit
  --show-config-#  same, but #-prefixed, e.g. to document the inherited
                   policy: $(basename "$0") --show-config-# >> .sandbox.cfg
  --show-command   print the bwrap command that would run, without running it
  --cfg file       use this cfg instead, for dir itself: no .sandbox.cfg, no
                   allow list and no per-user default.cfg. The file is run as
                   bash on the host, so never name one a sandbox can write
  --allow          allow the closest .sandbox.cfg as it is now; a new or
                   changed cfg is refused until allowed again. Also claims the
                   directory's name: \`name=\` in the cfg, or its own
  --enable         enable the user unit sandbox@path.socket for the directory
                   of the closest .sandbox.cfg, its path as systemd-escape has it
  --listen addr    with --enable: also listen on addr, an ip:port or a path;
                   repeatable, and replaces what an earlier --enable set
  --client name    with --enable: also let in that client, besides "default";
                   repeatable, and replaces what an earlier --enable set
  --disable [name] undo that, by name or by directory
  --list           list what is enabled
  --version       print the sandbox version and exit

Examples:
  $(basename "$0")                     open shell in current directory
  $(basename "$0") subdir/             open shell in subdir
  $(basename "$0") -- cmd args         run cmd in current directory
  $(basename "$0") subdir/ -- cmd args run cmd in subdir
EOF
}

# Syslog-style severities: 3=err 4=warn 6=info 7=debug. Messages at or below
# LOGLEVEL (default 3, errors only) are printed; call sites pass the level
# (default 6). LOGLEVEL=6 shows decisions, LOGLEVEL=7 every bind/env and the
# final bwrap command.
log() {
	if [[ ${LOGLEVEL:-3} -ge ${2:-6} ]]; then
	  echo "$1" >&2
	fi
}

# Parse leading args: an optional mode flag and an optional dir, in any
# order, up to the -- separator.
DIR="$PWD"
MODE=run
NAME=
NAME_RE='^[a-z0-9]([a-z0-9-]*[a-z0-9])?$'
# No bare port, which systemd would open on every address, and nothing that
# means something else in a unit file
LISTEN_RE='^([0-9]+(\.[0-9]+){3}:[0-9]+|\[[0-9a-fA-F:.]+\]:[0-9]+|/[^[:space:]%"'"'"'\\]+)$'
LISTEN=()
CLIENTS=()
# Set by --cfg alone, never by the environment
CFG=
while [[ $# -ge 1 && "$1" != "--" ]]; do
  case "$1" in
    --help)
      usage
      exit 0
      ;;
    --show-config)    MODE=show-config ;;
    --show-config-\#) MODE=show-config-commented ;;
    --show-command)   MODE=show-command ;;
    --cfg)
      # Absolute, as a dir argument before it changes the working directory
      if [[ "${2:-}" != /* || ! -f "${2:-}" ]]; then
        log "--cfg takes the absolute path of a file, not: ${2:-}" 3
        exit 1
      fi
      CFG="$(readlink -f "$2")"
      shift
      ;;
    --allow)          MODE=allow ;;
    --enable)         MODE=enable ;;
    --disable)
      MODE=disable
      # A name, unless it can't be one: `--disable ~/dir` is a dir
      if [[ "${2:-}" =~ $NAME_RE ]]; then
        NAME="$2"
        shift
      fi
      ;;
    --list)           MODE=list ;;
    --listen)
      if [[ ! "${2:-}" =~ $LISTEN_RE ]]; then
        log "--listen takes an ip:port or an absolute path, not: ${2:-}" 3
        exit 1
      fi
      port="${2##*:}"
      if [[ "$2" != /* ]] && { (( ${#port} > 5 || 10#$port < 1 || 10#$port > 65535 )) ||
        [[ "$2" =~ (^|\.)0*(2[6-9][0-9]|25[6-9]|[3-9][0-9]{2}|[0-9]{4,})(\.|:) && "$2" != \[* ]]; }; then
        log "Not an address: $2" 3
        exit 1
      fi
      LISTEN+=( "$2" )
      shift
      ;;
    --client)
      if [[ ! "${2:-}" =~ $NAME_RE ]]; then
        log "Not a client name: ${2:-}" 3
        exit 1
      fi
      CLIENTS+=( "$2" )
      shift
      ;;
    --version)
      version
      exit 0
      ;;
    -*)
      log "Unknown option: $1" 3
      exit 1
      ;;
    *)
      if [[ -d "$1" ]]; then
        DIR="$(readlink -f "$1")"
        cd "$DIR" || { echo "Cannot enter directory: $DIR" >&2; exit 1; }
      else
        log "Not a directory: $1" 3
        exit 1
      fi
      ;;
  esac
  shift
done

# Enabled instances of the sandbox@ user units, by the directory's path as
# systemd-escape writes it: %f in a unit is the directory again. The units
# themselves are the host's to provide; what they get from here is in
# $INSTANCES/<instance>, one per line: `listen` and `clients`.
# `listen` becomes a drop-in of the socket unit here, on top of the address the
# unit has itself. `clients` is for the units to enforce: names of directories
# in $CLIENTS_DIR, each with the client's id.pub; "default" is the units' own.
# The rest of an instance's directory is theirs.
#
# Names are for people and for what can't hold a path, such as an ssh host:
# $NAMES/<name> has the directory that a name belongs to. One name a directory,
# one directory a name; see claim_name.
STATE="$(realpath -sm -- "${XDG_STATE_HOME:-$HOME/.local/state}/sandbox")"
INSTANCES="$STATE/instances"
NAMES="$STATE/names"
CLIENTS_DIR="$STATE/clients"
UNITS="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"

# What `systemctl enable` would do, but it links to where the unit file really
# is, which for one in the Nix store goes away, and its disable may take the
# link to a template along that other instances still use.
WANTS="$UNITS/sockets.target.wants"

# escape_path PATH, unescape_path INSTANCE: systemd-escape --path, and back,
# which hosts without systemd don't have
escape_path() {
  local LC_ALL=C path="${1#/}" out='' char i
  if [[ -z "$path" ]]; then
    printf -- -
    return
  fi
  for (( i=0; i<${#path}; i++ )); do
    char="${path:i:1}"
    case "$char" in
      /) out+=- ;;
      [a-zA-Z0-9:_]) out+="$char" ;;
      .) if (( i )); then out+=.; else out+='\x2e'; fi ;;
      *) out+="$(printf '\\x%02x' "'$char")" ;;
    esac
  done
  printf %s "$out"
}
unescape_path() {
  local path="${1//-//}"
  printf '%b' "/${path#/}"
}

# owner_of NAME: the directory it belongs to, unless that is no longer there
owner_of() {
  local dir
  if [[ -f "$NAMES/$1" ]]; then
    dir="$(<"$NAMES/$1")"
    if [[ -f "$dir/.sandbox.cfg" ]]; then
      printf %s "$dir"
    fi
  fi
}

# name_of DIR: the other way round, for messages
name_of() {
  local file
  for file in "$NAMES"/*; do
    if [[ -f "$file" && "$(<"$file")" == "$1" ]]; then
      printf %s "${file##*/}"
      return
    fi
  done
}

# claim_name: makes $name this directory's, and any other name it had free. If
# another directory has it, that is in $taken and $name becomes empty.
taken=
claim_name() {
  local file
  taken="$(owner_of "$name")"
  if [[ "$taken" == "$DIR" ]]; then
    taken=
    return
  fi
  if [[ -z "$taken" && "$MODE" != show-* ]]; then
    mkdir -p "$NAMES"
    for file in "$NAMES"/*; do
      if [[ "$file" == "$NAMES/$name" ]] || [[ -f "$file" && "$(<"$file")" == "$DIR" ]]; then
        rm -f -- "$file"
      fi
    done
    # Not over one that another wrapper claimed just now
    if ! (set -C; printf '%s\n' "$DIR" >"$NAMES/$name") 2>/dev/null; then
      taken="$(owner_of "$name")"
    fi
  fi
  if [[ -n "$taken" ]]; then
    name=
  fi
}

# write_listen INSTANCE LINES: with no lines, nothing beyond the unit's own address
write_listen() {
  local dropin="$UNITS/sandbox@$1.socket.d"
  if [[ -n "$2" ]]; then
    mkdir -p "$dropin"
    printf '%s\n' "$2" >"$INSTANCES/$1/listen"
    printf '# Written by sandbox --enable\n[Socket]\n%s\n' \
      "$(sed 's/^/ListenStream=/' "$INSTANCES/$1/listen")" >"$dropin/listen.conf"
  else
    rm -f -- "$INSTANCES/$1/listen" "$dropin/listen.conf"
    rmdir -- "$dropin" 2>/dev/null || true
  fi
  # Where this fails so does starting the socket, which is what gets reported
  systemctl --user daemon-reload || true
}

disable() {
  if [[ ! -L "$WANTS/sandbox@$1.socket" ]]; then
    log "Not enabled: $(unescape_path "$1")" 3
    exit 1
  fi
  systemctl --user stop "sandbox@$1.socket" "sandbox@$1.service" || true
  rm -f -- "$INSTANCES/$1/clients" "$WANTS/sandbox@$1.socket"
  write_listen "$1" ""
  echo "disabled $(unescape_path "$1"); its state is still in $INSTANCES/$1"
}

if [[ "$MODE" != enable ]] && (( ${#LISTEN[@]} + ${#CLIENTS[@]} )); then
  log "--listen and --client go with --enable" 3
  exit 1
fi
if [[ -n "$CFG" && "$MODE" != run && "$MODE" != show-* ]]; then
  log "--cfg doesn't go with --$MODE" 3
  exit 1
fi
if (( ${#LISTEN[@]} > 6 )); then
  # They are passed on as fds from 3, and 10 is the seccomp filter's
  log "At most 6 addresses" 3
  exit 1
fi

case "$MODE" in
  enable|disable|list)
    if [[ -n "${SANDBOX:-}" ]]; then
      log "Refusing --$MODE inside a sandbox" 3
      exit 1
    fi
    ;;&
  list)
    for file in "$WANTS"/sandbox@*.socket; do
      [[ -L "$file" ]] || continue
      instance="${file##*/sandbox@}"
      instance="${instance%.socket}"
      dir="$(unescape_path "$instance")"
      printf '%s\t%s\n' "$(name_of "$dir")" "$dir"
      for key in listen clients; do
        file="$INSTANCES/$instance/$key"
        [[ ! -s "$file" ]] || sed "s/^/\t$key /" "$file"
      done
    done
    exit 0
    ;;
  disable)
    # By name it works for a directory that is gone, too
    if [[ -n "$NAME" ]]; then
      if [[ ! -f "$NAMES/$NAME" ]]; then
        log "No directory has the name $NAME" 3
        exit 1
      fi
      disable "$(escape_path "$(<"$NAMES/$NAME")")"
      exit 0
    fi
    ;;
esac

# --cfg is for host programs that run something in a sandbox of their own, with
# a policy the project has no say in. Whoever starts the wrapper outside chooses
# the file, as with SANDBOX_CFG_DEFAULT, so it needs no --allow.
CFG_GIVEN="$CFG"

# find config: walk up from PWD to the closest .sandbox.cfg
while [[ -z "$CFG_GIVEN" ]]; do
  if [[ -f "$DIR/.sandbox.cfg" ]]; then
    CFG="$DIR/.sandbox.cfg"
    break
  fi
  if [[ "$DIR" == "/" || -z "$DIR" ]]; then
    log "Unable to find sandbox config" 3
    exit 1
  fi
  DIR="${DIR%/*}"
done

log "DIR=$DIR"

# Allow list. The project cfg is bash sourced here, on the host, and agents
# write project trees: a sandbox sees its own cfg read-only, but not a
# sibling project's it has rw, nor a fresh .sandbox.cfg dropped in a subdir
# to shadow its parent's. So a project cfg is sourced only while its path
# and sha256 are on the list --allow writes, outside every project (bound
# read-only below wherever a cfg exposes it rw). An edited, moved or new cfg
# needs a fresh --allow, as an .envrc needs `direnv allow`. The default and
# per-user layers aren't checked: no project tree holds them.
#
# The cfg is read once and the same bytes are hashed and sourced, so a write
# racing the launch can't swap in text that wasn't checked. The x sentinel
# keeps trailing newlines, so the hash matches sha256sum of the file.
ALLOW_DIR="$(realpath -sm -- "${XDG_DATA_HOME:-$HOME/.local/share}/sandbox")"
ALLOWED="$ALLOW_DIR/allowed"
cfg_text="$(cat -- "$CFG"; echo x)"
cfg_text="${cfg_text%x}"
cfg_hash="$(printf '%s' "$cfg_text" | sha256sum)"
cfg_hash="${cfg_hash%% *}"

if [[ "$MODE" == allow ]]; then
  if [[ -n "${SANDBOX:-}" ]]; then
    log "Refusing --allow inside a sandbox; allow $CFG from an unsandboxed shell" 3
    exit 1
  fi
  # sha256sum's own line format: "<hash>  <path>", one line per path.
  mkdir -p "$ALLOW_DIR"
  tmp="$(mktemp "$ALLOWED.XXXXXX")"
  if [[ -f "$ALLOWED" ]]; then
    while IFS= read -r line; do
      if [[ "${line#*  }" != "$CFG" ]]; then
        printf '%s\n' "$line"
      fi
    done <"$ALLOWED" >"$tmp"
  fi
  printf '%s  %s\n' "$cfg_hash" "$CFG" >>"$tmp"
  mv -- "$tmp" "$ALLOWED"
fi

if [[ "$MODE" == disable ]]; then
  disable "$(escape_path "$DIR")"
  exit 0
fi

if [[ -z "$CFG_GIVEN" && "$MODE" != allow ]] && ! grep -qFx -- "$cfg_hash  $CFG" "$ALLOWED" 2>/dev/null; then
  log "Not allowed: $CFG is new or changed since it was last allowed." 3
  log "Review it, then run: $(basename "$0") $(printf '%q' "$DIR") --allow" 3
  exit 1
fi

# Config variables, sourced in layers, each appending to or overriding the
# previous: the default policy (/etc/sandbox.cfg when present, otherwise the
# stock default.cfg shipped with the package; SANDBOX_CFG_DEFAULT overrides
# the path outright), then the optional per-user default.cfg under XDG,
# then the project cfg. With --cfg that file takes the last place, and the
# per-user layer, which is made for the user's own sandboxes, is left out.
# Declared empty here only so set -u (and shellcheck)
# survive a default cfg that drops entries — the policy itself lives in the
# cfgs.
args=()
tmpfs=()
ro=()
rw=()
dev=()
overlay=()
mask=()
link=()
env=( inherit )
pre=()
post=()
late=()
net=1
seccomp=default
slice=
limit=()
name=

CFG_DEFAULT="${SANDBOX_CFG_DEFAULT:-/etc/sandbox.cfg}"
if [[ ! -f "$CFG_DEFAULT" ]]; then
  CFG_DEFAULT="@sandboxDefaultCfg@"
fi
log "SOURCE: $CFG_DEFAULT" 6
# shellcheck disable=SC1090
source "$CFG_DEFAULT"

CFG_USER="${XDG_CONFIG_HOME:-$HOME/.config}/sandbox/default.cfg"
if [[ -z "$CFG_GIVEN" && -f "$CFG_USER" ]]; then
  log "SOURCE: $CFG_USER" 6
  # shellcheck disable=SC1090
  source "$CFG_USER"
fi

log "SOURCE: $CFG" 6
# shellcheck disable=SC1090
source <(printf '%s' "$cfg_text")

# The directory's name, empty if it can't have the one it wants. A sandbox of a
# caller's own (--cfg) has none.
if [[ -n "$CFG_GIVEN" || -n "${SANDBOX:-}" ]]; then
  name=
else
  if [[ -z "$name" ]]; then
    name="$(printf '%s' "${DIR##*/}" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' -)"
    name="${name#-}"
    name="${name%-}"
  fi
  if [[ ! "$name" =~ $NAME_RE ]]; then
    log "A name has a-z, 0-9 and - in it, not ${name@Q}: set name= in $CFG" 3
    exit 1
  fi
  wanted="$name"
  claim_name
fi

if [[ "$MODE" == allow ]]; then
  if [[ -n "$name" ]]; then
    echo "allowed $CFG as $name"
  else
    echo "allowed $CFG"
    echo "The name $wanted belongs to $taken. Without one of its own, name= in the cfg, this directory can't be enabled"
  fi
  exit 0
fi

if [[ "$MODE" == enable ]]; then
  if [[ -z "$name" ]]; then
    log "Its name belongs to $taken. Give this one another, with name= in $CFG, and --allow it" 3
    exit 1
  fi
  instance="$(escape_path "$DIR")"
  if (( ${#instance} > 230 )); then
    log "The path is too long for a unit's name" 3
    exit 1
  fi
  for client in "${CLIENTS[@]}"; do
    if [[ "$client" != default && ! -f "$CLIENTS_DIR/$client/id.pub" ]]; then
      log "No client $client: put its public key in $CLIENTS_DIR/$client/id.pub" 3
      exit 1
    fi
  done

  new=
  [[ -L "$WANTS/sandbox@$instance.socket" ]] || new=1
  unit="sandbox@$instance"
  umask 077
  mkdir -p "$INSTANCES/$instance" "$WANTS"

  gone=
  if (( ${#CLIENTS[@]} )); then
    clients="$(printf '%s\n' default "${CLIENTS[@]}" | awk '!seen[$0]++')"
    if [[ -f "$INSTANCES/$instance/clients" ]]; then
      gone="$(grep -vxF -- "$clients" "$INSTANCES/$instance/clients" | paste -sd ' ')" || true
    fi
    printf '%s\n' "$clients" >"$INSTANCES/$instance/clients"
  fi

  old=
  [[ ! -f "$INSTANCES/$instance/listen" ]] || old="$(<"$INSTANCES/$instance/listen")"
  listen="$old"
  if (( ${#LISTEN[@]} )); then
    listen="$(printf '%s\n' "${LISTEN[@]}" | awk '!seen[$0]++')"
  fi
  write_listen "$instance" "$listen"
  ln -sfn ../sandbox@.socket "$WANTS/$unit.socket"

  restart="systemctl --user stop '$unit.service' && systemctl --user restart '$unit.socket'"
  if systemctl --user --quiet is-active "$unit.service"; then
    if (( ${#CLIENTS[@]} )); then
      systemctl --user reload "$unit.service"
    fi
    if [[ -n "$gone" ]]; then
      echo "No new logins for: $gone. Sessions already open stay until a restart, which ends all of them:"
      echo "  $restart"
    fi
    # systemd can't reopen a socket whose service is running
    if [[ "$listen" != "$old" ]]; then
      echo "It is running, so it still listens where it did. A restart changes that, and ends its sessions:"
      echo "  $restart"
    fi
  elif ! systemctl --user restart "$unit.socket"; then
    # Back to what worked, or to nothing
    if [[ -n "$new" ]]; then
      disable "$instance" >/dev/null 2>&1 || true
    elif [[ "$listen" != "$old" ]]; then
      write_listen "$instance" "$old"
      systemctl --user restart "$unit.socket" || true
    fi
    log "$unit.socket doesn't start; see: systemctl --user status $unit.socket" 3
    exit 1
  fi
  echo "enabled $name, $DIR"
  exit 0
fi

# Cfg paths may contain "." or ".." segments (e.g. "$DIR/../shared"), which
# both bwrap's mountpoint creation and the mask prefix matching below
# take literally. Normalize them lexically (-s: no symlink resolution, so
# NixOS symlinks like /etc/resolv.conf keep binding the symlink path itself;
# -m: allow paths that don't exist yet).
normalize() {
  local -n paths="$1"
  local i
  for (( i=0; i<${#paths[@]}; i++ )); do
    paths[i]="$(realpath -sm -- "${paths[i]}")"
  done
}

# ro/rw/dev entries are either a single path (mounted at the same path inside)
# or a SRC:DEST pair splitting on the first colon (host SRC appears at DEST
# inside); overlay and link entries are always pairs (PATH:STORE and
# TARGET:LINKPATH). A literal colon in a path is written \: — effective
# only inside quotes, since bash eats the backslash in unquoted words
# before the cfg value reaches us. Entries stay in escaped form in the
# arrays (so later splits and --show-config keep working); split_mount
# decodes one entry into src/dest via a sentinel byte no path can contain.
# For a plain entry both halves come out identical.
split_mount() {
  local entry="${1//\\:/$'\x01'}"
  src="${entry%%:*}"
  dest="${entry#*:}"
  src="${src//$'\x01'/:}"
  dest="${dest//$'\x01'/:}"
}
normalize_mounts() {
  local -n mounts="$1"
  local i src dest
  for (( i=0; i<${#mounts[@]}; i++ )); do
    split_mount "${mounts[i]}"
    src="$(realpath -sm -- "$src")"
    dest="$(realpath -sm -- "$dest")"
    if [[ "$src" == "$dest" ]]; then
      mounts[i]="${src//:/\\:}"
    else
      mounts[i]="${src//:/\\:}:${dest//:/\\:}"
    fi
  done
}

# late hooks: eval'd once every layer is sourced, before the policy is
# normalized and turned into bwrap arguments. A lower layer uses them to
# derive policy from what the layers above it added (the project's rw roots,
# say), which it can't see while it is itself being sourced; split_mount is
# defined by now for decoding entries. Their effect shows in --show-config's
# arrays, so the hooks themselves aren't printed.
for cmd in "${late[@]}"; do
  log "LATE: $cmd" 6
  eval "$cmd"
done

normalize tmpfs
normalize mask
normalize_mounts ro
normalize_mounts rw
normalize_mounts dev
normalize_mounts overlay

# The allow list stays read-only inside whatever the layers bound rw: an rw
# entry covering ALLOW_DIR (at its own path or relocated) gets a ro bind of
# ALLOW_DIR on top at the matching dest, which the depth sort below mounts
# after it. Added after the late hooks so no cfg code can drop it.
for (( i=0; i<${#rw[@]}; i++ )); do
  split_mount "${rw[i]}"
  if [[ "$ALLOW_DIR" == "$src" || "$ALLOW_DIR" == "${src%/}"/* ]] && [[ -d "$ALLOW_DIR" ]]; then
    allow_dest="$dest${ALLOW_DIR#"$src"}"
    if [[ "$allow_dest" == "$ALLOW_DIR" ]]; then
      ro+=( "${ALLOW_DIR//:/\\:}" )
    else
      ro+=( "${ALLOW_DIR//:/\\:}:${allow_dest//:/\\:}" )
    fi
  fi
done

# The state of the enabled instances holds the key that opens them all, so
# whatever covers it, rw or ro, gets it masked. An entry for something inside
# it is the units' own.
if [[ -d "$STATE" ]]; then
  for entry in "${rw[@]}" "${ro[@]}"; do
    split_mount "$entry"
    if [[ "$STATE" == "$src" || "$STATE" == "${src%/}"/* ]]; then
      mask+=( "${dest%/}${STATE#"${src%/}"}" )
    fi
  done
fi

# Pins. The kernel refuses to rename or remove a mountpoint, but not its
# parents: with only a ro file bound inside an rw tree, `mv sub sub.x &&
# mkdir sub` carries the bind away and frees the original path for new
# content the host then sees as the protected file. So every directory
# between a ro bind and the rw bind enclosing it is bound onto itself too,
# making each a mountpoint that stays put. A ro bind whose closest
# enclosing bind is ro needs none: nothing under it can be renamed. Pins
# are shallower than the ro bind they hold, so the depth sort below mounts
# them first.
declare -A pin_bound=()
pin_ro=() pin_rw_src=() pin_rw_dest=()
for entry in "${ro[@]}"; do
  split_mount "$entry"
  pin_ro+=( "$dest" )
  pin_bound[$dest]=1
done
for entry in "${rw[@]}"; do
  split_mount "$entry"
  pin_rw_src+=( "$src" )
  pin_rw_dest+=( "$dest" )
  pin_bound[$dest]=1
done
for target in "${pin_ro[@]}"; do
  enclosing=
  enclosing_rw=
  for d in "${pin_ro[@]}"; do
    if [[ "$target" == "${d%/}"/* ]] && (( ${#d} > ${#enclosing} )); then
      enclosing="$d"
      enclosing_rw=
    fi
  done
  for j in "${!pin_rw_dest[@]}"; do
    d="${pin_rw_dest[j]}"
    if [[ "$target" == "${d%/}"/* ]] && (( ${#d} > ${#enclosing} )); then
      enclosing="$d"
      enclosing_rw="$j"
    fi
  done
  if [[ -z "$enclosing_rw" ]]; then
    continue
  fi
  dir="${target%/*}"
  while [[ "$dir" == "${enclosing%/}"/* ]]; do
    if [[ -z "${pin_bound[$dir]:-}" ]]; then
      pin_bound[$dir]=1
      host="${pin_rw_src[enclosing_rw]}${dir#"$enclosing"}"
      if [[ -d "$host" ]]; then
        log "PIN: $dir" 7
        if [[ "$host" == "$dir" ]]; then
          rw+=( "${dir//:/\\:}" )
        else
          rw+=( "${host//:/\\:}:${dir//:/\\:}" )
        fi
      fi
    fi
    dir="${dir%/*}"
  done
done

# link targets stay literal (they may be deliberately dangling or relative);
# only the linkpath side is normalized.
for (( i=0; i<${#link[@]}; i++ )); do
  split_mount "${link[i]}"
  dest="$(realpath -sm -- "$dest")"
  link[i]="${src//:/\\:}:${dest//:/\\:}"
done

# --show-config[-#]: print the resolved (layered, normalized) policy as
# sourceable cfg syntax and exit. Pair arrays print two elements per line.
if [[ "$MODE" == show-config* ]]; then
  comment=""
  [[ "$MODE" == show-config-commented ]] && comment="# "
  show_array() {
    local -n elements="$1"
    local per_line="$2" i
    if (( ${#elements[@]} == 0 )); then
      printf '%s%s=()\n' "$comment" "$1"
      return
    fi
    printf '%s%s=(\n' "$comment" "$1"
    for (( i=0; i<${#elements[@]}; i+=per_line )); do
      printf '%s ' "$comment"
      printf ' %q' "${elements[@]:i:per_line}"
      printf '\n'
    done
    printf '%s)\n' "$comment"
  }
  show_array args 2
  show_array tmpfs 1
  show_array ro 1
  show_array rw 1
  show_array dev 1
  show_array overlay 1
  show_array mask 1
  show_array link 1
  # env may lead with the lone "inherit" sentinel; keep it on its own line
  # so the NAME-value pairs after it stay aligned
  if [[ "${env[0]:-}" == "inherit" ]]; then
    printf '%senv=(\n%s  inherit\n' "$comment" "$comment"
    for (( i=1; i<${#env[@]}; i+=2 )); do
      printf '%s ' "$comment"
      printf ' %q' "${env[@]:i:2}"
      printf '\n'
    done
    printf '%s)\n' "$comment"
  else
    show_array env 2
  fi
  show_array pre 1
  show_array post 1
  show_array limit 2
  printf '%snet=%q\n' "$comment" "$net"
  printf '%sseccomp=%q\n' "$comment" "$seccomp"
  printf '%sslice=%q\n' "$comment" "$slice"
  exit 0
fi

if [[ "$net" == "1" ]]; then
	log "NET: ENABLED" 6
  args+=( --share-net )
else
	log "NET: DISABLED" 6
fi

SECCOMP_FILTER=""
if [[ "$seccomp" == "none" ]]; then
	log "SECCOMP: DISABLED" 6
else
  SECCOMP_FILTER="$SECCOMP_DIR/$seccomp.bpf"
  if [[ ! -e "$SECCOMP_FILTER" ]]; then
    log "SECCOMP: filter not found ($SECCOMP_FILTER)" 3
    exit 1
  fi
	log "SECCOMP: ENABLED ($SECCOMP_FILTER)" 6
  # Open the filter on fd 10; the exec'd bwrap inherits it and reads its
  # BPF program from there.
  exec 10<"$SECCOMP_FILTER"
  args+=( --seccomp 10 )
fi

if [[ "${env[0]:-}" == "inherit" ]]; then
	# env was only appended to
  env=( "${env[@]:1}" )
else
	# env's "inherit" was replaced: clear the environment and prepend the
	# base vars to env[], so the loop below handles everything uniformly and
	# cfg-declared pairs can override the base ones (later --setenv wins).
	log "CLEARING ENVIRONMENT VARIABLES" 6
  args+=( --clearenv )
  env=(
    HOME "$HOME"
    TERM "${TERM:-xterm}"
    PATH "$PATH"
    SHELL "${SHELL:-zsh}"
    "${env[@]}"
  )
fi

for (( i=0; i<${#env[@]}; i+=2 )); do
  log "ENV: ${env[i]}=${env[i+1]}" 7
  args+=( --setenv "${env[i]}" "${env[i+1]}" )
done

for mount in "${tmpfs[@]}"; do
  log "TMPFS: $mount" 7
  args+=( --tmpfs "$mount" )
done

# bwrap creates every bind's mountpoint itself, parents included
# (mkdir_with_parents on the dest before each op), so no --dir bookkeeping
# is needed here. The one case that still fails is a dest whose path walks
# a symlink dangling *on the host* during setup: mountpoint creation
# resolves symlinks against the real root, and creat() then returns ENOENT
# ("Can't create file at ...").
#
# ro and rw binds go out shallowest destination first, because in bwrap a
# later bind covers an earlier one beneath it. Sorted, a nested bind always
# lands on top of its parent whichever array or cfg layer it came from: a
# ro file stays read-only inside a rw project dir, and a rw dir stays
# writable inside a ro tree. Equal depths keep the old order, ro before rw
# and cfg order within each (sort -s).
order=()
for (( i=0; i<${#ro[@]}; i++ )); do
  split_mount "${ro[i]}"
  slashes="${dest%/}"
  slashes="${slashes//[^\/]/}"
  order+=( "${#slashes} ro $i" )
done
for (( i=0; i<${#rw[@]}; i++ )); do
  split_mount "${rw[i]}"
  slashes="${dest%/}"
  slashes="${slashes//[^\/]/}"
  order+=( "${#slashes} rw $i" )
done
if (( ${#order[@]} )); then
  mapfile -t order < <(printf '%s\n' "${order[@]}" | sort -s -n -k1,1)
fi
for entry in "${order[@]}"; do
  read -r _ kind i <<<"$entry"
  if [[ "$kind" == ro ]]; then
    split_mount "${ro[i]}"
	  log "RO: $src -> $dest" 7
    args+=( --ro-bind "$src" "$dest" )
  else
    split_mount "${rw[i]}"
	  log "RW: $src -> $dest" 7
    args+=( --bind "$src" "$dest" )
  fi
done

# Device passthrough (/dev/kvm, /dev/dri/*, ...). The ro/rw binds above are
# mounted nodev by unprivileged bwrap, so a device node bound through them
# exists but every open() of it returns EACCES — same trap the /dev/null
# masks below sidestep. --dev-bind is bwrap's only opt-out, and since it
# drops nodev for that mount, exposing a device is a policy decision the cfg
# has to state outright rather than something an rw entry infers from the
# inode type. Writable: KVM is driven by ioctls on a rw fd, and bwrap has no
# --ro-dev-bind. Entries land after rw so a device can be handed through a
# path an rw bind covers, and before the masks so a mask still shadows it.
for mount in "${dev[@]}"; do
  split_mount "$mount"
	log "DEV: $src -> $dest" 7
  args+=( --dev-bind "$src" "$dest" )
done

# Overlays act like rw binds that divert writes: the host path becomes the
# read-only lower layer of an overlayfs, and writes go to the store dir
# instead (modified files as copied-up whole files, deletions as whiteout
# character devices). The store and the empty work dir overlayfs requires
# on the same filesystem (kept beside the store as "<store>.work") are
# created here on first use.
for mount in "${overlay[@]}"; do
  split_mount "$mount"
  path="$src"
  store="$dest"
	log "OVERLAY: $path -> $store" 7
  if [[ "$MODE" == "run" ]]; then
    mkdir -p "$store" "$store.work"
  fi
  args+=( --overlay-src "$path" --overlay "$store" "$store.work" "$path" )
done

# Masks shadow whatever the binds above exposed (later mounts win in bwrap):
# directories get an empty tmpfs, files a /dev/null bind — the same
# mechanism systemd uses for masking. The device needs --dev-bind: plain
# binds are mounted nodev in unprivileged bwrap, turning any open of the
# masked file into EACCES; dev-bound, reads see EOF and writes are
# swallowed like a real /dev/null. A mask is emitted even for paths absent
# on the host, so a file appearing later is already shadowed; bwrap creates
# the missing mountpoint itself, which leaves an empty placeholder on the
# host under a rw bind and fails the launch under a ro one. Dir-vs-file is
# decided on the host, after translating the path through any relocating
# ro/rw pairs so masks under a pair's dest resolve against the real source.
# The deepest enclosing dest wins, as it does for the binds themselves.
for mount in "${mask[@]}"; do
  hostpath="$mount"
  matched=
  for entry in "${rw[@]}" "${ro[@]}"; do
    split_mount "$entry"
    if [[ "$mount" == "$dest" || "$mount" == "$dest"/* ]] && (( ${#dest} > ${#matched} )); then
      hostpath="$src${mount#"$dest"}"
      matched="$dest"
    fi
  done
  if [[ -d "$hostpath" ]]; then
	  log "MASK (tmpfs): $mount" 7
    args+=( --tmpfs "$mount" )
  else
	  log "MASK (null): $mount" 7
    args+=( --dev-bind /dev/null "$mount" )
  fi
done

for mount in "${link[@]}"; do
  split_mount "$mount"
	log "LINK: $src -> $dest" 7
  args+=( --symlink "$src" "$dest" )
done

# Mount CFG read-only and set SANDBOX as the last step. SANDBOX is for easy
# "am I sandboxed?" detection. Only the project cfg is exposed inside — the
# default/user layers it was sourced over are not.
log "RO $CFG" 7
args+=( --ro-bind "$CFG" "$CFG" )
log "ENV: SANDBOX=$CFG" 7
args+=( --setenv SANDBOX "$CFG" )

[[ $# -ge 1 && "$1" == "--" ]] && shift
[[ $# -ge 1 ]] || set -- "${SHELL:-zsh}"

# Between bwrap and the command, as Landlock's rules can only be set by a
# process for itself and its children. A private network has none of the
# host's abstract sockets, so there is nothing to keep out.
inner=()
if [[ "$net" == "1" ]]; then
  log "LANDLOCK: ENABLED" 6
  inner=( "$LANDLOCK_EXEC" )
fi

# Resource caps. bwrap does namespaces and seccomp, not cgroups, so a cap can
# only come from the cgroup the sandbox lands in: bwrap is launched inside a
# transient systemd scope, where `limit` pairs become that scope's own
# limits (one ceiling per sandbox) and `slice` places the scope under a shared
# slice whose limits cap every sandbox in it *in aggregate* (one ceiling for
# all of them, however many are open).
#
# A slice carries no limits of its own unless a slice unit defines them, and
# systemd creates a named-but-undefined slice implicitly rather than failing —
# so `slice` alone buys grouping (systemctl --user status/stop "$slice",
# systemd-cgtop) but caps nothing until the unit exists. The limits also only
# bite for controllers systemd has delegated to the user manager: memory and
# pids are delegated by default, cpu often is not, and an undelegated
# CPUQuota= is accepted and silently ignored. Check with
#   cat /sys/fs/cgroup/user.slice/user-$UID.slice/cgroup.controllers
launcher=()
if [[ -n "$slice" || ${#limit[@]} -gt 0 ]]; then
  if (( ${#limit[@]} % 2 )); then
    log "LIMIT: odd element count; expected NAME value pairs" 3
    exit 1
  fi
  if ! command -v systemd-run >/dev/null 2>&1 ||
     [[ ! -d "${XDG_RUNTIME_DIR:-}/systemd" ]]; then
    # No systemd user session (non-systemd host, plain ssh, ...). seccomp and
    # the namespaces still hold, so warn rather than refuse to launch — at
    # level 3, since the default LOGLEVEL shows nothing above it.
    log "LIMIT: no systemd user session; launching UNCAPPED" 3
  else
    # --scope (not --service): systemd-run allocates the unit and then execs
    # bwrap in place, so the PID, the controlling TTY, the exit status and the
    # inherited seccomp fd 10 all pass straight through to it. --collect reaps
    # the unit if the sandbox dies on a cap (a MemoryMax OOM-kill leaves a
    # failed scope behind otherwise).
    launcher=(
      systemd-run --user --scope --quiet --collect
      --description="sandbox $DIR"
    )
    # It would replace $VAR and ${VAR} in the command, as in a unit file. Before
    # systemd 254 there was no such option, and a scope's command was left alone.
    if [[ "$(systemd-run --help 2>/dev/null)" == *--expand-environment* ]]; then
      launcher+=( --expand-environment=no )
    fi
    if [[ -n "$slice" ]]; then
      log "SLICE: $slice" 6
      launcher+=( --slice="$slice" )
    fi
    for (( i=0; i<${#limit[@]}; i+=2 )); do
      log "LIMIT: ${limit[i]}=${limit[i+1]}" 6
      launcher+=( --property="${limit[i]}=${limit[i+1]}" )
    done
    # Terminate systemd-run's own options: bwrap's first argument is --proc,
    # which a permuting getopt would otherwise try to claim.
    launcher+=( -- )
  fi
fi

# systemd-run builds its child's argv itself, so the exec -a argv[0] rewrite
# (which makes the sandbox show up under the command's own name rather than as
# "bwrap") survives only on the uncapped path.
launch() {
  if (( ${#launcher[@]} )); then
    exec "${launcher[@]}" bwrap "${args[@]}" -- "${inner[@]}" "$@"
  fi
  exec -a "$1" bwrap "${args[@]}" -- "${inner[@]}" "$@"
}

# --show-command: print the fully assembled bwrap invocation instead of
# running it. pre/post hooks are skipped — nothing is executed. bwrap reads
# the seccomp filter from fd 10, so the redirection feeding it is printed
# too, keeping the command runnable as-is.
if [[ "$MODE" == "show-command" ]]; then
  cmd="$(printf '%q ' "${launcher[@]}" bwrap "${args[@]}" -- "${inner[@]}" "$@")"
  cmd="${cmd% }"
  if [[ -n "$SECCOMP_FILTER" ]]; then
    cmd+=" 10<$(printf '%q' "$SECCOMP_FILTER")"
  fi
  printf '%s\n' "$cmd"
  exit 0
fi

# pre/post hooks from the cfg: eval'd here (outside the sandbox), with $DIR
# and $CFG in scope. A failing pre command aborts the launch (set -e).
for cmd in "${pre[@]}"; do
  log "PRE: $cmd" 6
  eval "$cmd"
done

log "EXEC: ${launcher[*]} bwrap ${args[*]} -- ${inner[*]} $*" 7

if [[ ${#post[@]} -eq 0 ]]; then
  launch "$@"
fi
# post hooks need this shell to outlive bwrap: trade exec for a subshell
# (keeping the argv[0] trick) and wait. They run on normal exit, not when
# the wrapper itself is killed by a signal.
rc=0
( launch "$@" ) || rc=$?
for cmd in "${post[@]}"; do
  log "POST: $cmd" 6
  eval "$cmd"
done
exit $rc
