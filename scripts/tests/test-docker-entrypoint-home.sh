#!/usr/bin/env bash
# docker/entrypoint.sh: HOME is moved off root's home for the unprivileged user,
# an operator-chosen HOME and CT_AGENT_STATE_DIR stay exactly as given.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
ep="$here/../../docker/entrypoint.sh"
stub="$(mktemp -d)"; trap 'rm -rf "$stub"' EXIT
# stub chroot: print what the exec'd process would see
cat >"$stub/chroot" <<'S'
#!/bin/sh
echo "HOME=${HOME:-<unset>} STATE=${CT_AGENT_STATE_DIR:-<unset>}"
S
chmod +x "$stub/chroot"
run() { env -i PATH="$stub:/usr/bin:/bin" "$@" sh "$ep" ct-agent; }
fail=0
check() { [ "$2" = "$3" ] || { echo "FAIL $1: got '$2' want '$3'"; fail=1; }; }

check "HOME=/root is replaced"   "$(run HOME=/root)"            "HOME=/var/lib/ct-agent STATE=<unset>"
check "unset HOME is set"        "$(run)"                       "HOME=/var/lib/ct-agent STATE=<unset>"
check "custom HOME is kept"      "$(run HOME=/data/home)"       "HOME=/data/home STATE=<unset>"
check "state dir is untouched"   "$(run HOME=/root CT_AGENT_STATE_DIR=/state)" "HOME=/var/lib/ct-agent STATE=/state"
[ "$fail" = 0 ] && echo "ok: entrypoint HOME handling"
exit "$fail"
