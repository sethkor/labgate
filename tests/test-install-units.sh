#!/usr/bin/env bash
# install.sh's own path checks, one function at a time: the file is sourced (it runs nothing then) and its
# functions called with a temporary HOME_DIR, so these run anywhere, as any user, and test install.sh itself, not
# the labgate.yaml loader that refuses most of the same paths first. Each refusal must be install.sh's own message.
# check_own_path and check_paths (the early refusals), conf_paths (it refuses when it can't check), put (root's
# writes: only into a directory only root can write, where a stale .labgate-new is removed, never followed, and a
# write that fails stops the run), install_sshd when sshd -t refuses and when an earlier run used --shared-host,
# reload_services, and fix_own (owner and mode through descriptors, never through a link). own_paths runs as root
# with a real gateway user: CI's install job covers it.
# The functions under test read globals install.sh defines (HOME_DIR, USER_NAME, DRY_RUN, CONFIG), set here; and
# some of install.sh's are replaced by stand-ins, called from inside it.
# shellcheck disable=SC1091,SC2034,SC2329
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
source "$here/../install.sh"
set +e   # each case runs in its own subshell, with errexit on there (see check)
fails=0

check() {  # check <ok | message (grep -E)> <name> <command...>: it succeeds, or fails with install.sh's message
  local want=$1 name=$2 rc; shift 2
  ( set -e; "$@" ) >"$t/out" 2>&1; rc=$?
  if [[ $want == ok ]]; then
    if (( rc == 0 )); then echo "ok: $name"; else echo "FAIL: $name: refused"; cat "$t/out"; fails=$((fails + 1)); fi
  elif (( rc == 0 )); then
    echo "FAIL: $name: passed"; cat "$t/out"; fails=$((fails + 1))
  elif ! grep -qE "^labgate-install: .*($want)" "$t/out"; then
    echo "FAIL: $name: refused, but not with /$want/"; cat "$t/out"; fails=$((fails + 1))
  else
    echo "ok: $name"
  fi
}

verdict() {  # verdict <name> <command...>: ok if the command succeeds
  local name=$1; shift
  if "$@"; then echo "ok: $name"; else echo "FAIL: $name"; cat "$t/out"; fails=$((fails + 1)); fi
}

verdict_not() {  # verdict_not <name> <command...>: ok if the command fails
  local name=$1; shift
  if ! "$@"; then echo "ok: $name"; else echo "FAIL: $name"; cat "$t/out"; fails=$((fails + 1)); fi
}

fresh() {  # a new, empty gateway home
  rm -rf "${t:?}/home" "${t:?}/outside"
  mkdir -p "$t/home" "$t/outside"
  HOME_DIR=$t/home
}

# --- When install.sh runs: executed or fed on stdin (bash -s, bash < install.sh), never when sourced
stdin_help() {
  bash -s -- --help < "$here/../install.sh" > "$t/out" 2>&1 && grep -q '^Usage: ' "$t/out" && grep -q -- '--check-keys' "$t/out"
}
verdict "fed on stdin (bash -s -- --help < install.sh): it runs and prints the usage" stdin_help
options_documented() {   # docs/design.md's table of options: --help's, no more and no fewer
  bash "$here/../install.sh" --help | grep -oE '^  --[a-z-]+' | tr -d ' ' | sort > "$t/said"
  # shellcheck disable=SC2016  # Markdown's backticks
  sed -n '/^### `install.sh`/,/^## /p' "$here/../docs/design.md" |
    grep -oE '^[|] `--[a-z-]+' | tr -d '|` ' | sort > "$t/listed"
  [[ -s $t/said ]] && diff "$t/said" "$t/listed" > "$t/out"
}
verdict "docs/design.md lists the options --help does" options_documented
for both in "--shared-host --dedicated-host" "--dedicated-host --dry-run --shared-host"; do
  # shellcheck disable=SC2086  # two or three options
  check "are opposites: give one of them, or neither" "$both: refused" parse_args $both
done
sourced_quiet() {
  # shellcheck disable=SC2016  # expanded by the inner bash
  bash -c 'source "$1" --help --check-keys; declare -F check_keys >/dev/null && declare -F main >/dev/null && echo SOURCED' \
    _ "$here/../install.sh" > "$t/out" 2>&1
  [[ $(cat "$t/out") == SOURCED ]]
}
verdict "sourced (even with arguments): the functions defined, main not run, nothing printed" sourced_quiet

# --- check_own_path
fresh
h=$HOME_DIR
under="isn't under the gateway user's home"
comp="has an empty, . or .. component"
check "$under" "outside the home"               check_own_path k /etc/secrets.env file
check "$under" "the home itself"                check_own_path k "$h" dir
check "$under" "the home with a slash"          check_own_path k "$h/" dir
check "$under" "beside the home"                check_own_path k "$h-x/state" dir
check "$comp"  "a .. component"                 check_own_path k "$h/../etc" dir
check "$comp"  "a . component"                  check_own_path k "$h/./state" dir
check "$comp"  "an empty component"             check_own_path k "$h//state" dir
check "$comp"  "a trailing slash"               check_own_path k "$h/state/" dir
check ok       "not there yet"                  check_own_path k "$h/a/b/secrets.env" file
mkdir -p "$h/a/b"; : > "$h/a/b/secrets.env"
check ok       "a plain file, there"            check_own_path k "$h/a/b/secrets.env" file
check ok       "a directory, there"             check_own_path k "$h/a/b" dir
check "isn't a directory" "a dir that's a file" check_own_path k "$h/a/b/secrets.env" dir
check "isn't a directory" "a file on the way"   check_own_path k "$h/a/b/secrets.env/x" file
check "isn't a plain file" "a secrets dir"      check_own_path k "$h/a/b" file
ln "$h/a/b/secrets.env" "$t/outside/hard"
check "isn't a plain file" "a hard-linked secrets file" check_own_path k "$h/a/b/secrets.env" file
rm "$t/outside/hard"
mkfifo "$h/a/fifo"
check "isn't a plain file" "a fifo"             check_own_path k "$h/a/fifo" file
ln -s "$t/outside" "$h/link"
check "is a symlink" "a symlink on the way"     check_own_path k "$h/link/state" dir
check "is a symlink" "a symlinked state dir"    check_own_path k "$h/link" dir
ln -s "$t/outside/f" "$h/a/s.env"
check "is a symlink" "a symlinked secrets file" check_own_path k "$h/a/s.env" file
ln -s "$h" "$t/home-link"
HOME_DIR=$t/home-link
check "is a symlink" "a symlinked home"         check_own_path k "$t/home-link/state" dir
HOME_DIR=$h

# --- check_paths: install.sh's own rules on top of check_own_path, with the loader replaced by fixed answers
config_source() { echo "$t/labgate.yaml"; }
conf_paths() { printf '%s\n' "$CONF_SECRETS" "$CONF_STATE"; }
paths() { CONF_SECRETS=$1 CONF_STATE=$2; }
fresh; h=$HOME_DIR
paths "$h/.config/labgate/secrets.env" "$h/.local/state/labgate"
check ok "the defaults" check_paths
paths "$h/keys/secrets.env" "$h/state"
check ok "other paths below the home" check_paths
paths /etc/secrets.env "$h/state"
check "gateway.secrets_file: .*$under" "secrets_file outside the home" check_paths
paths "$h/s.env" /etc
check "gateway.state_dir: .*$under" "state_dir /etc" check_paths
paths "$h/state/secrets.env" "$h/state"
check "is in gateway.state_dir" "secrets_file in state_dir" check_paths
paths "$h/state" "$h/state"
check "is in gateway.state_dir" "secrets_file the state dir" check_paths
paths "$h/state" "$h/state/s"
check "is in gateway.state_dir" "state_dir below secrets_file" check_paths
# The secrets file on a directory install.sh makes, or above one
for d in .config .local .local/state; do
  paths "$h/$d" "$h/st"
  check "is $h/$d, or above it: that's a directory install.sh makes" "secrets_file ~/$d" check_paths
done
mkdir -p "$t/outside/state"
mv "$h/.local" "$t/outside/local" 2>/dev/null || mkdir -p "$t/outside/local"
ln -s "$t/outside/local" "$h/.local"
paths "$h/.config/labgate/secrets.env" "$h/st"
check "$h/.local: .*is a symlink" "a symlinked ~/.local (a fixed directory)" check_paths
rm "$h/.local"

# --- conf_paths refuses when it can't check, and check_paths with it
unset -f conf_paths config_source
source "$here/../install.sh"; set +e
fresh
printf '# nothing\n' > "$t/labgate.yaml"
CONFIG=$t/labgate.yaml
real_src=$SRC
SRC=$t/no-release
check "no .*config.py" "no release code: refused, not the defaults" conf_paths "$t/labgate.yaml"
check "no .*config.py" "no release code: check_paths refuses" check_paths
SRC=$real_src
mkdir -p "$t/bin"
printf '#!/bin/sh\nexit 1\n' > "$t/bin/python3"; chmod +x "$t/bin/python3"
# shellcheck disable=SC2016  # expanded by the inner bash
check "without python3-yaml" "no python3-yaml: refused, not the defaults" env PATH="$t/bin:$PATH" bash -c \
  'source "$1"; set +e; HOME_DIR=$2; conf_paths "$3"' _ "$here/../install.sh" "$HOME_DIR" "$t/labgate.yaml"
CONFIG=""

# --- put: root's own writes
DRY_RUN=0
mkdir -p "$t/rootdir" "$t/outside/target"
chmod 0775 "$t/rootdir"   # group-writable: never "a directory only root can write", whoever runs this
ln -s "$t/outside/target" "$t/rootdir/f.labgate-new"
check "isn't a directory only root can write" "a .labgate-new link in a directory others can write" \
  put 0644 root:root "$t/rootdir/f" <<<"x"
verdict "nothing written through the .labgate-new link" test -z "$(ls -A "$t/outside/target")"
verdict "and the link left alone (not ours to remove)" test -L "$t/rootdir/f.labgate-new"
rm "$t/rootdir/f.labgate-new"
check "isn't a directory only root can write" "a directory others can write" put 0644 root:root "$t/rootdir/f" <<<"x"
verdict "nothing written there" test ! -e "$t/rootdir/f"

# --- fix_own: owner and mode through descriptors, as this user (it may chown to itself)
USER_NAME=$(id -un)
fresh; h=$HOME_DIR
mkdir -p "$h/.config/labgate" "$h/st"; chmod 0755 "$h/.config"
printf 'x\n' > "$h/.config/labgate/secrets.env"; chmod 0644 "$h/.config/labgate/secrets.env"
check ok "fix_own fixes modes" fix_own "dir:$h/.config" "dir:$h/st" "file:$h/.config/labgate/secrets.env" "dir:$h/missing/x"
verdict "and says so" grep -q "^labgate-install: $h/.config: set its mode (700" "$t/out"
verdict "the home's .config is 0700" test -n "$(find "$h/.config" -maxdepth 0 -perm 0700)"
verdict "the secrets file is 0600" test -n "$(find "$h/.config/labgate/secrets.env" -perm 0600)"
check ok "fix_own again: nothing to do" fix_own "dir:$h/.config" "file:$h/.config/labgate/secrets.env"
verdict "and says nothing" test ! -s "$t/out"
chmod 0755 "$t/outside"
ln -s "$t/outside" "$h/link"
check "$h/link is a symlink: refusing" "fix_own: a link on the way" fix_own "dir:$h/link/state"
check "$h/link is a symlink: refusing" "fix_own: a linked directory" fix_own "dir:$h/link"
verdict "what the link pointed at is unchanged" test -n "$(find "$t/outside" -maxdepth 0 -perm 0755)"
printf 'y\n' > "$t/outside/victim"; chmod 0644 "$t/outside/victim"
ln -s "$t/outside/victim" "$h/.config/labgate/s2.env"
check "s2.env is a symlink: refusing" "fix_own: a linked secrets file" fix_own "file:$h/.config/labgate/s2.env"
ln "$t/outside/victim" "$h/.config/labgate/s3.env"
check "isn't a plain file with one link" "fix_own: a hard-linked secrets file" fix_own "file:$h/.config/labgate/s3.env"
verdict "the file outside is unchanged" test -n "$(find "$t/outside/victim" -perm 0644)"
# Empty, . and .. components, refused by fix_own itself (not only by check_own_path before it)
for bad in "$h/.config/../st" "$h/./st" "$h//st" "$h/st/"; do
  check "has an empty, . or .. component" "fix_own: $bad" fix_own "dir:$bad"
done

# --- own_paths, end to end as this user: as_user replaced by running the command directly (in check's subshell
# only), fix_own, install -d and the secrets file's creation for real. A secrets file directly in the home is a
# path the loader and check_paths accept: own_paths must not hand the home itself to fix_own.
own_paths_here() { as_user() { "$@"; }; own_paths; }
for layout in "secrets.env|.local/state/labgate" ".config/labgate/secrets.env|.local/state/labgate" \
              "keys/secrets.env|st"; do
  fresh; h=$HOME_DIR; DRY_RUN=0
  SECRETS_PATH=$h/${layout%%|*} STATE_PATH=$h/${layout##*|}
  check ok "own_paths: secrets ~/${layout%%|*}, state ~/${layout##*|}" own_paths_here
  verdict "  the secrets file made, 0600" test -n "$(find "$SECRETS_PATH" -type f -perm 0600 2>/dev/null)"
  verdict "  the state dir made, 0700" test -n "$(find "$STATE_PATH" -maxdepth 0 -type d -perm 0700 2>/dev/null)"
  check ok "  and again: kept" own_paths_here
  verdict "  says it kept the secrets file" grep -q "^labgate-install: $SECRETS_PATH kept" "$t/out"
done
# What's at the secrets path when the gateway user's create finds one is only "kept" if it's a plain 0600 file with
# one link: fix_own stubbed out, as if something was swapped in after it ran
own_paths_swapped() { as_user() { "$@"; }; fix_own() { :; }; own_paths; }
fresh; h=$HOME_DIR; DRY_RUN=0
SECRETS_PATH=$h/.config/labgate/secrets.env STATE_PATH=$h/.local/state/labgate
mkdir -p "$h/.config/labgate"
printf 'y\n' > "$t/outside/victim"; ln -s "$t/outside/victim" "$SECRETS_PATH"
check "secrets.env is there but not a plain 0600 file" "own_paths: a link swapped in at the secrets path" own_paths_swapped
verdict_not "  not called kept" grep -q "kept" "$t/out"
rm "$SECRETS_PATH"; printf 'x\n' > "$SECRETS_PATH"; chmod 0644 "$SECRETS_PATH"
check "secrets.env is there but not a plain 0600 file" "own_paths: a 0644 file swapped in" own_paths_swapped
DRY_RUN=1

# --- fix_own's dev/ino comparison, made to happen: fix_own's own Python (taken from install.sh), with os.stat
# wrapped so that right after fix_own looks at a name, that name is swapped for a new one, as a racing gateway user
# would. fix_own must notice that what it opened isn't what it checked.
sed -n '/^fix_own() {/,/^PY$/p' "$here/../install.sh" | sed '1,2d;$d' > "$t/fix_own.py"
cat > "$t/swap.py" <<'PY'
import os
import sys

real_stat = os.stat
target, kind = os.environ["SWAP_NAME"], os.environ["SWAP_KIND"]


def stat(name, *args, **kwargs):
    st = real_stat(name, *args, **kwargs)
    d = kwargs.get("dir_fd")
    if name == target and d is not None:
        os.rename(name, name + ".old", src_dir_fd=d, dst_dir_fd=d)
        if kind == "dir":
            os.mkdir(name, dir_fd=d)
        else:
            os.close(os.open(name, os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=d))
    return st


os.stat = stat
sys.argv = sys.argv[1:]
exec(compile(open(sys.argv[0]).read(), "fix_own", "exec"), {"__name__": "__main__"})
PY
fresh; h=$HOME_DIR
mkdir -p "$h/.config/labgate"; printf 'x\n' > "$h/.config/labgate/secrets.env"
check "$h/.config/labgate changed while it was checked" "fix_own: a directory swapped after its check" \
  env SWAP_NAME=labgate SWAP_KIND=dir python3 -I "$t/swap.py" "$t/fix_own.py" "$h" "$USER_NAME" "dir:$h/.config/labgate"
fresh; h=$HOME_DIR
mkdir -p "$h/.config/labgate"; printf 'x\n' > "$h/.config/labgate/secrets.env"
check "secrets.env changed while it was checked" "fix_own: the secrets file swapped after its check" \
  env SWAP_NAME=secrets.env SWAP_KIND=file python3 -I "$t/swap.py" "$t/fix_own.py" "$h" "$USER_NAME" \
  "file:$h/.config/labgate/secrets.env"

# --- Linux and root only: root_only_dir accepting what it should, and as_user's child (no terminal, no session
# of root's, PATH alone). Skipped elsewhere, but not under CI, whose tests-part job runs them.
if [[ $(uname) == Linux && $(id -u) == 0 ]]; then
  mkdir -m 0755 "$t/rootonly"
  verdict "root_only_dir: a root-owned 0755 directory" root_only_dir "$t/rootonly"
  chmod 0775 "$t/rootonly"; verdict_not "root_only_dir: not group-writable" root_only_dir "$t/rootonly"
  chmod 0757 "$t/rootonly"; verdict_not "root_only_dir: not other-writable" root_only_dir "$t/rootonly"
  chmod 0755 "$t/rootonly"; chown nobody "$t/rootonly"
  verdict_not "root_only_dir: not another user's" root_only_dir "$t/rootonly"
  chown root "$t/rootonly"; ln -s "$t/rootonly" "$t/rootonly-link"
  verdict "root_only_dir: the same directory, root's again" root_only_dir "$t/rootonly"
  verdict_not "root_only_dir: not a link to it" root_only_dir "$t/rootonly-link"

  # put in a root-only directory: a stale .labgate-new (only an interrupted run of ours could leave one there),
  # a plain file or a link, is removed and the write goes on; a link's target is left as it was
  DRY_RUN=0
  printf 'stale\n' > "$t/rootonly/a.labgate-new"
  check ok "put: a stale .labgate-new file is removed" put 0644 root:root "$t/rootonly/a" <<<"new-a"
  verdict "  and it says so" grep -q "^labgate-install: removed a stale .*a.labgate-new" "$t/out"
  verdict "  and the file written" test "$(cat "$t/rootonly/a")" = "new-a"
  verdict "  nothing left behind" test ! -e "$t/rootonly/a.labgate-new"
  mkdir -m 0755 "$t/target-dir"; printf 'keep\n' > "$t/target-file"; chmod 0640 "$t/target-file"
  for target in "$t/target-dir" "$t/target-file"; do
    ln -s "$target" "$t/rootonly/b.labgate-new"
    check ok "put: a stale .labgate-new link to $(basename "$target") is removed" \
      put 0644 root:root "$t/rootonly/b" <<<"new-b"
    verdict "  and it says so" grep -q "^labgate-install: removed a stale .*b.labgate-new" "$t/out"
    verdict "  and the file written, a plain file" test -f "$t/rootonly/b" -a ! -L "$t/rootonly/b"
    verdict "  nothing left behind" test ! -e "$t/rootonly/b.labgate-new" -a ! -L "$t/rootonly/b.labgate-new"
    rm "$t/rootonly/b"
  done
  verdict "  the link's directory target untouched" test -z "$(ls -A "$t/target-dir")"
  verdict "  the link's file target untouched" test "$(cat "$t/target-file") $(stat -c %a "$t/target-file")" = "keep 640"

  # put, called as install.sh calls it (in an ||, so set -e is off inside it), when a step fails: the run stops, the
  # file is as it was, "wrote" isn't said, and no temporary file is left
  mkdir "$t/tmp"
  put_with() {  # put_with <cat|install|mv>: that command fails, cat and install after writing a part of the file
    export TMPDIR=$t/tmp
    case $1 in
      cat) cat() { printf 'par'; return 1; } ;;
      install) install() { printf 'par' > "${!#}"; return 1; } ;;
      mv) mv() { return 1; } ;;
    esac
    put 0644 root:root "$t/rootonly/c" <<<"new-c" || true
  }
  for step in cat install mv; do
    printf 'old-c\n' > "$t/rootonly/c"
    check "$t/rootonly/c not written" "put: $step fails: the run stops" put_with "$step"
    verdict_not "  and it doesn't say it wrote it" grep -q "wrote" "$t/out"
    verdict "  the file is as it was" test "$(cat "$t/rootonly/c")" = "old-c"
    verdict "  no temporary file left" test -z "$(ls -A "$t/tmp")" -a ! -e "$t/rootonly/c.labgate-new"
  done

  # install_sshd when sshd -t refuses (sshd is a stand-in): only what this run did is undone
  sshd_run() {  # sshd_run <sshd -t's exit status>
    SSHD_VERDICT=$1 SHARED_HOST=0
    sshd() { return "$SSHD_VERDICT"; }
    install_sshd
  }
  mkdir -m 0755 "$t/sshd.d"; SSHD_DROPIN=$t/sshd.d/50-labgate.conf
  check "removed it, sshd's config is as before" "install_sshd: refused, no drop-in before" sshd_run 1
  verdict "  the new drop-in removed" test -z "$(ls -A "$t/sshd.d")"
  printf '# an older release\n' > "$SSHD_DROPIN"
  check "put the previous one back, sshd's config is as before" "install_sshd: refused, a drop-in replaced" sshd_run 1
  verdict "  the previous drop-in is back" test "$(cat "$SSHD_DROPIN")" = "# an older release"
  verdict "  and nothing else is there" test "$(ls -A "$t/sshd.d")" = 50-labgate.conf
  check ok "install_sshd: accepted" sshd_run 0
  verdict "  the new drop-in in place" grep -qx "Match User $USER_NAME" "$SSHD_DROPIN"
  verdict "  and nothing else is there" test "$(ls -A "$t/sshd.d")" = 50-labgate.conf
  cp "$SSHD_DROPIN" "$t/dropin"
  check "didn't change $SSHD_DROPIN, so it's left as it was" "install_sshd: refused, the drop-in unchanged" sshd_run 1
  verdict "  the drop-in is still there" cmp "$t/dropin" "$SSHD_DROPIN"
  verdict "  and nothing else is there" test "$(ls -A "$t/sshd.d")" = 50-labgate.conf

  # install_sshd remembers --shared-host: the drop-in an earlier run wrote says so
  sshd_args() {  # sshd_args <install.sh's options...>: its options read, then its drop-in written
    SHARED_HOST=0 DEDICATED_HOST=0
    parse_args "$@"
    sshd() { return "${SSHD_VERDICT:-0}"; }
    install_sshd
  }
  is_shared() { ! grep -qE '^(AllowUsers|PasswordAuthentication|PermitRootLogin|LoginGraceTime)' "$SSHD_DROPIN"; }
  is_dedicated() { grep -qx "AllowUsers $USER_NAME" "$SSHD_DROPIN" && grep -qx "PermitRootLogin no" "$SSHD_DROPIN"; }
  kept="^labgate-install: this machine was installed with --shared-host: keeping that"
  switched="^labgate-install: this machine was installed with --shared-host. --dedicated-host changes that: only"
  rm "$SSHD_DROPIN"
  check ok "shared host: a first install without the option" sshd_args
  verdict "  is dedicated" is_dedicated
  verdict_not "  and says nothing of --shared-host" grep -q -- --shared-host "$t/out"
  check ok "shared host: a dedicated machine, again without it" sshd_args
  verdict "  stays dedicated" is_dedicated
  verdict_not "  and says nothing of --shared-host" grep -q -- --shared-host "$t/out"
  check ok "shared host: installed with it" sshd_args --shared-host
  verdict "  is shared" is_shared
  cp "$SSHD_DROPIN" "$t/shared"
  check ok "shared host: again, without it" sshd_args
  verdict "  stays shared, not a byte changed" cmp "$t/shared" "$SSHD_DROPIN"
  verdict "  and says so" grep -q "$kept" "$t/out"
  # What releases 0.1.0 to 0.14.1 wrote: these two lines, word for word
  cat > "$SSHD_DROPIN" <<'EOF'
# Managed by labgate install.sh: rewritten at each run.
# --shared-host: sshd's own LoginGraceTime and MaxStartups; the gateway user's MaxAuthTries in its Match block

Match User labgate
    MaxAuthTries 3
Match all
EOF
  check ok "shared host: an older release's, without it" sshd_args
  verdict "  stays shared" is_shared
  verdict "  and brought up to date" cmp "$t/shared" "$SSHD_DROPIN"
  verdict "  and says so" grep -q "$kept" "$t/out"
  check ok "shared host: a dry run without it" sshd_args --dry-run
  verdict "  says it's kept" grep -q "$kept" "$t/out"
  check ok "shared host: a dry run with --dedicated-host" sshd_args --dry-run --dedicated-host
  verdict "  says it changes" grep -q "$switched" "$t/out"
  verdict "  and changes nothing" cmp "$t/shared" "$SSHD_DROPIN"
  SSHD_VERDICT=1
  check "put the previous one back" "shared host: --dedicated-host, refused by sshd -t" sshd_args --dedicated-host
  verdict "  the shared drop-in is back" cmp "$t/shared" "$SSHD_DROPIN"
  SSHD_VERDICT=0
  check ok "shared host: --dedicated-host" sshd_args --dedicated-host
  verdict "  changes it over" is_dedicated
  verdict "  and says so" grep -q "$switched" "$t/out"
  check ok "shared host: after that, without either" sshd_args
  verdict "  stays dedicated" is_dedicated
  # A file it doesn't know, though it names --shared-host: the dedicated settings, as before
  printf '# not from labgate\n# --shared-host: mine\n' > "$SSHD_DROPIN"
  check ok "shared host: a file that isn't install.sh's" sshd_args
  verdict "  is replaced by the dedicated one" is_dedicated
  # One it can't read (root can always read a file here, so cat is a stand-in): it stops, and doesn't guess
  cp "$t/shared" "$SSHD_DROPIN"
  unreadable() { cat() { [[ ${1:-} != "$SSHD_DROPIN" ]] && command cat "$@"; }; sshd_args "$@"; }
  check "can't tell whether --shared-host was used: not changed" "shared host: the file can't be read" unreadable
  verdict "  it's as it was" cmp "$t/shared" "$SSHD_DROPIN"
  check ok "shared host: a dry run that can't read it" unreadable --dry-run
  verdict "  says so" grep -q "a real run keeps that" "$t/out"
  DRY_RUN=1

  script -qec "bash $here/as-user-probe.sh $here/../install.sh nobody" /dev/null 2>&1 | tr -d '\r' > "$t/out"
  verdict "as_user: the probe's own shell had a terminal" grep -q '^outer tty: /dev/' "$t/out"
  verdict "as_user: with stty tostop on that terminal" grep -qx 'outer tostop: tostop' "$t/out"
  verdict "as_user: the child can't open /dev/tty" grep -qx 'child ctty: none' "$t/out"
  verdict "as_user: the child has no controlling terminal" grep -qx 'child tty_nr: 0' "$t/out"
  verdict "as_user: the child is in a session of its own" grep -qx 'child sid differs: yes' "$t/out"
  verdict_not "as_user: no terminal on the child's descriptors" grep -q "a tty" "$t/out"
  verdict "as_user: the child's environment is PATH alone" \
    test "$(sed -n '/^--- child env$/,/^--- end env$/p' "$t/out" | sed '1d;$d')" = "PATH=/usr/sbin:/usr/bin:/sbin:/bin"
  verdict "as_user: only printable ASCII, tab and newline kept (C0, DEL, C1 and UTF-8 C2 9B dropped)" \
    grep -qx $'ctl:a\\[2Jbcde\tf' "$t/out"
  verdict "as_user: the exit status carried" grep -qx 'status: 3' "$t/out"
elif [[ -n ${CI:-} ]]; then
  echo "FAIL: the cases that need Linux and root didn't run, and CI's tests-part job has both"; fails=$((fails + 1))
else
  echo "skipped: root_only_dir, put's writes, install_sshd and as_user (need Linux and root)"
fi

# --- reload_services: journald and sshd restarted at every run (an earlier one may have stopped after writing a
# drop-in, before its restart), sshd never reloaded; through ssh.socket's port when sshd is socket-activated (Debian 13)
# systemctl is a stand-in that logs its arguments; is-active ssh.socket answers as the case says
services() {  # services <socket: yes|no>
  mkdir -p "$t/systemd"; : > "$t/calls"
  SYSTEMD_RUN=$t/systemd SKIP_CODE=0 DRY_RUN=0
  SOCKET=$1
  systemctl() {
    echo "$*" >> "$t/calls"
    if [[ $* == "-q is-active ssh.socket" ]]; then [[ $SOCKET == yes ]]; fi
  }
  reload_services
}
calls_are() { diff <(printf '%s\n' "$@") "$t/calls" > "$t/out"; }
check ok "reload_services: socket-activated sshd" services yes
verdict "reload_services: socket-activated: journald and ssh.service restarted, ssh.socket enabled, no reload" \
  calls_are "daemon-reload" "enable --now labgate-slack.timer" "restart systemd-journald" "-q is-active ssh.socket" \
  "try-restart ssh.service" "enable ssh.socket"
check ok "reload_services: plain sshd" services no
verdict "reload_services: plain sshd: journald and ssh restarted, ssh enabled, no reload" \
  calls_are "daemon-reload" "enable --now labgate-slack.timer" "restart systemd-journald" "-q is-active ssh.socket" \
  "try-restart ssh" "enable --now ssh"
verdict_not "reload_services: never 'reload ssh'" grep -q "reload ssh" "$t/calls"
unset -f systemctl

# upgrade_config and save_upgraded: an older version's labgate.yaml prepared for the new one (which steps run, and what
# each does, is test_upgrade_config.py's), its old one kept; anything else left alone. put is a stand-in: no root here.
# The new release is a copy of this tree that says it's $NEW
release() {  # release <version>: that copy
  NEW=$1; rm -rf "$t/src"; mkdir -p "$t/src/tools"
  cp -R "$here/../lib" "$t/src/lib"; cp "$here/../tools/upgrade-config.py" "$t/src/tools/"
  sed "s/^__version__ = .*/__version__ = \"$1\"/" "$here/../lib/labgate/__init__.py" > "$t/src/lib/labgate/__init__.py"
}
upgrade() {  # upgrade <installed version> <labgate.yaml text> [<--config file>]
  SRC=$t/src INSTALL_DIR=$t/inst CONFIG=${3:-} SKIP_CODE=0 DRY_RUN=0
  rm -rf "$INSTALL_DIR"; mkdir -p "$INSTALL_DIR/lib/labgate"
  printf '__version__ = "%s"\n' "$1" > "$INSTALL_DIR/lib/labgate/__init__.py"
  printf '%s\n' "$2" > "$INSTALL_DIR/labgate.yaml"; cp "$INSTALL_DIR/labgate.yaml" "$t/was"
  put() { cat > "$3"; }
  [[ -z ${EARLIER:-} ]] || echo earlier > "$INSTALL_DIR/labgate.yaml.before-0.7.0"
  upgrade_config
  save_upgraded
}
hook=$'targets:\n  home-assistant:\n    url: https://ha.home.arpa\n    writes:\n      rules:\n        - POST /webhook/porch'
same() { cmp -s "$t/was" "$t/inst/labgate.yaml" && ! compgen -G "$t/inst/labgate.yaml.before-*" > "$t/kept"; }
converted() { cmp -s "$t/was" "$t/inst/labgate.yaml.before-$NEW" && grep -q '# 0.7.0: ' "$t/inst/labgate.yaml"; }
if python3 -c 'import yaml' 2>/dev/null; then
  release 0.7.0
  for v in 0.1.0 0.6.0 0.6.3; do
    check ok "upgrade_config: from $v" upgrade "$v" "$hook"
    verdict "upgrade_config: from $v: converted, the old file kept" converted
  done
  for v in 0.7.0 0.10.0 1.0.0 x; do
    check ok "upgrade_config: from $v" upgrade "$v" "$hook"
    verdict "upgrade_config: from $v: left alone" same
  done
  check ok "upgrade_config: nothing to change" upgrade 0.6.0 "gateway: {secrets_file: $HOME_DIR/s/secrets.env}"
  verdict "upgrade_config: nothing to change: left alone" same
  printf 'targets:\n  unifi-access:\n    url: https://a.home.arpa\n    writes: open\n' > "$t/other.yaml"
  check ok "upgrade_config: --config" upgrade 0.6.0 "$hook" "$t/other.yaml"
  verdict "upgrade_config: --config: warns, naming the line" grep -q 'warning: .*line 4: targets.unifi-access.writes' "$t/out"
  verdict "upgrade_config: --config: left alone" same
  printf 'targets:\n  unifi-access: {url: "https://a.home.arpa", writes: open}\n' > "$t/flow.yaml"
  check ok "upgrade_config: --config, on one line" upgrade 0.6.0 "$hook" "$t/flow.yaml"
  verdict "upgrade_config: --config, on one line: warns too" grep -q 'warning: .*could now unlock doors' "$t/out"
  check ok "upgrade_config: --config, nothing in it" upgrade 0.6.0 "$hook" "$here/../packaging/config/labgate.yaml.example"
  verdict_not "upgrade_config: --config, nothing in it: no warning" grep -q warning "$t/out"
  put_fails() { put() { [[ $3 != *.before-* ]] || cat > "$3"; }; save_upgraded; }
  stuck() { upgrade 0.7.0 "$hook"; UPGRADED=$t/other.yaml OLD_KEPT=$INSTALL_DIR/labgate.yaml.before-0.7.0; put_fails; }
  check "the new version isn't installed" "save_upgraded: labgate.yaml can't be written: stops" stuck
  check "needs a change by hand before this upgrade" "upgrade_config: a line it can't change" upgrade 0.6.0 \
    $'targets:\n  unifi-access: {url: "https://a.home.arpa", writes: open}'
  verdict "upgrade_config: a line it can't change: left alone" same
  release 0.8.0
  open=$hook$'\n  proxmox-ve:\n    url: https://pve.home.arpa\n    writes: open'
  tells() { grep -q 'now also allows sending files: proxmox-ve' "$t/out"; }
  check ok "upgrade_config: 0.6.0 to 0.8.0" upgrade 0.6.0 "$open"
  verdict "upgrade_config: 0.6.0 to 0.8.0: 0.8.0's step tells" tells
  verdict "upgrade_config: 0.6.0 to 0.8.0: 0.7.0's converts, the old file kept as before-0.8.0" converted
  check ok "upgrade_config: 0.7.0 to 0.8.0" upgrade 0.7.0 "$open"
  verdict "upgrade_config: 0.7.0 to 0.8.0: tells" tells
  verdict "upgrade_config: 0.7.0 to 0.8.0: changes nothing" same
  printf 'targets:\n  proxmox-ve:\n    url: https://pve.home.arpa\n    writes: open\n' > "$t/open.yaml"
  check ok "upgrade_config: 0.7.0 to 0.8.0, --config" upgrade 0.7.0 "$hook" "$t/open.yaml"
  verdict "upgrade_config: 0.7.0 to 0.8.0, --config: tells too" tells
  EARLIER=1
  check ok "upgrade_config: an earlier upgrade's old file is there" upgrade 0.6.0 "$hook"
  verdict "upgrade_config: an earlier upgrade's old file is kept" grep -qx earlier "$t/inst/labgate.yaml.before-0.7.0"
  verdict "upgrade_config: and this one's beside it" converted
  EARLIER=""
  check ok "upgrade_config: a version it can't read" upgrade 0.6.0-rc1 "$hook"
  verdict "upgrade_config: a version it can't read: warns" grep -q "warning: can't tell which version" "$t/out"
  check ok "upgrade_config: 0.8.0 again" upgrade 0.8.0 "$open"
  verdict_not "upgrade_config: 0.8.0 again: says nothing" grep -q . "$t/out"
  verdict "upgrade_config: 0.8.0 again: changes nothing" same
elif [[ -n ${CI:-} ]]; then echo "FAIL: no python3-yaml under CI"; fails=$((fails + 1)); fi

# --- The two services' sandbox: the same in both, nothing dropped. A check of the text only: no systemd here to run them
units_sandboxed() {
  local u d
  for u in systemd/labgate-slack.service aws/labgate-actions.service; do
    for d in NoNewPrivileges=yes ProtectSystem=strict ProtectHome=yes ReadWritePaths=/var/lib/labgate PrivateTmp=yes \
             PrivateDevices=yes ProtectKernelTunables=yes ProtectKernelModules=yes ProtectKernelLogs=yes \
             "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK"; do
      [[ $(sed -n '/^\[Service\]/,$p' "$here/../packaging/$u" | grep -cxF -- "$d") == 1 ]] ||
        { echo "packaging/$u: not one line $d" > "$t/out"; return 1; }
    done
  done
}
verdict "labgate-slack.service and labgate-actions.service: every sandbox setting, once" units_sandboxed

# --- .dockerignore: what README.md's try steps write in the checkout never goes into the image
try_files_ignored() {
  local f p hit files
  files=$(sed -n '/^## Try it in 10 minutes/,/^## Related/p' "$here/../README.md" |
          grep -oE '(\./|> |-i )try[-.][a-z]+' | sed 's/^.*try/try/' | sort -u)
  for f in try-agent try-admin try-keys try.yaml; do
    grep -qx -- "$f" <<<"$files" || { echo "README.md's try steps no longer write $f: $files" > "$t/out"; return 1; }
  done
  for f in $files try-agent.pub try-admin.pub; do
    hit=0
    while IFS= read -r p; do
      # shellcheck disable=SC2053  # each line of .dockerignore is a pattern
      if [[ -n $p && $p != '#'* && $f == $p ]]; then hit=1; fi
    done < "$here/../.dockerignore"
    (( hit )) || { echo ".dockerignore lets $f into the image" > "$t/out"; return 1; }
  done
}
verdict ".dockerignore keeps the try steps' files out of the image" try_files_ignored

(( fails == 0 )) || { echo "$fails failure(s)"; exit 1; }
