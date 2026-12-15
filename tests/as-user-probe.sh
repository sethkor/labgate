#!/usr/bin/env bash
# as-user-probe.sh INSTALL_SH USER: what install.sh's as_user leaves the command it runs as USER. Run it as root
# under script(1), so this shell has a controlling terminal to leak. test-install-units.sh (as nobody) and CI's
# install job (as the gateway user) check what it prints:
#   outer tty: /dev/pts/N     this shell's terminal (so there was one to leak)
#   outer tostop: tostop      with tostop set, and every line below still printed (no SIGTTOU stop)
#   child ctty: none          the child can't open /dev/tty
#   child tty_nr: 0           and the kernel lists no controlling terminal for it
#   child sid differs: yes    it runs in a session of its own
#   (no "child fd N: a tty")  no terminal on its descriptors
#   the lines between "--- child env" and "--- end env": PATH=... alone
#   ctl:a[2Jbcde<TAB>f        of its output only printable ASCII, tab and newline kept: ESC, BEL, a raw C1 CSI
#                             (0x9b) and UTF-8's C2 9B (U+009B, CSI) dropped, the tab kept
#   status: 3                 its exit status carried through
# USER_NAME is install.sh's, read by as_user.
# shellcheck disable=SC1090,SC2016,SC2034
set -uo pipefail
source "$1"
USER_NAME=$2
set +e
export LABGATE_PROBE_LEAK=root-environment
echo "outer tty: $(tty)"
# tostop on, as some admins' terminals have it: as_user's output must still reach the terminal (a writer in a
# background process group would be stopped by SIGTTOU, and the probe would hang until the timeout)
stty tostop
echo "outer tostop: $(stty -a | grep -o -- '-\{0,1\}tostop')"
as_user sh -c '
  if (: </dev/tty) 2>/dev/null; then echo "child ctty: yes"; else echo "child ctty: none"; fi
  echo "child tty_nr: $(cut -d" " -f7 /proc/self/stat)"
  for fd in 0 1 2; do if [ -t "$fd" ]; then echo "child fd $fd: a tty"; fi; done
  if [ "$(cut -d" " -f6 /proc/self/stat)" != "$1" ]; then echo "child sid differs: yes"; else echo "child sid differs: no"; fi
' sh "$(cut -d' ' -f6 "/proc/$$/stat")"
echo "--- child env"
as_user env
echo "--- end env"
as_user printf 'ctl:a\033[2Jb\007c\302\233d\233e\tf\n'
as_user sh -c 'exit 3'
echo "status: $?"
