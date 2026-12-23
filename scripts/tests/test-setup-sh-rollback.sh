#!/usr/bin/env bash
# R2-2: a bare `setup.sh` install (no --version) does not go back to an older release than the
# ct-agent already installed, even when the older release is validly published; naming a version
# or CT_AGENT_ALLOW_DOWNGRADE=1 is the operator's decision. The check reads the manifest's
# `version` line, so a file:// mirror with no valid signature is enough: what is asserted is
# whether the refusal comes from the rollback check or the install goes on to the next check.
#
#   scripts/tests/test-setup-sh-rollback.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SETUP_SH="$ROOT/scripts/setup.sh"
fail=0
case "$(uname -m)" in
  x86_64|amd64) arch=x86_64 ;; aarch64|arm64) arch=aarch64 ;; i686|i386) arch=i686 ;;
  *) echo "SKIP: unsupported test arch $(uname -m)"; exit 0 ;;
esac
os="$(uname -s | tr '[:upper:]' '[:lower:]')"
asset="ct-agent-${os}-${arch}"
sha() { { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | cut -d' ' -f1; }
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; fail=1; }

w="$(mktemp -d)"; trap 'rm -rf "$w"' EXIT

# --- the version comparison, against the order `ct-agent update` uses --------------------------
eval "$(sed -n '/^version_cmp() {/,/^}/p' "$SETUP_SH")"
cmp_is() { [ "$(version_cmp "$1" "$2")" = "$3" ] && ok "version_cmp $1 $2 = $3" || bad "version_cmp $1 $2 = $(version_cmp "$1" "$2"), wanted $3"; }
cmp_is 0.8.2 0.9.0 -1
cmp_is 0.9.0 0.8.2 1
cmp_is 0.7.9 0.7.12 -1
cmp_is v0.7.12 0.7.12 0
cmp_is 0.9.0-ctwrap.rc.1 0.9.0 -1
cmp_is 0.9.0 0.9.0-ctwrap.rc.3 1
cmp_is 0.9.0-ctwrap.rc.2 0.9.0-ctwrap.rc.10 -1
cmp_is 0.9.0-ctwrap.rc.3 0.8.2 1
cmp_is 0.8.2 0.9.0-ctwrap.rc.3 -1
cmp_is 1.0.0-rc.1 1.0.0-rc.1.1 -1

# --- a mirror whose manifest names version $1 -----------------------------------------------------
mirror="$w/mirror"; mkdir -p "$mirror"
printf '#!/bin/sh\necho new\n' > "$mirror/$asset"
(cd "$mirror" && printf '%s  %s\n' "$(sha "$asset")" "$asset" > "$asset.sha256")
make_manifest() { # <version>
  printf 'ct-agent-release v1\nversion %s\nartifact %s %s %s\n' "$1" "$(sha "$mirror/$asset")" "$(wc -c < "$mirror/$asset" | tr -d ' ')" "$asset" > "$mirror/release-manifest.hybrid"
  echo 00 > "$mirror/release-manifest.hybrid.sig"
}
install_over() { # <installed version or ""> <manifest version> [extra env...] -> $out $rc
  local have="$1" want="$2"; shift 2
  local dir; dir="$(mktemp -d "$w/run.XXXXXX")"
  [ -z "$have" ] || printf '#!/bin/sh\necho "ct-agent %s"\n' "$have" > "$dir/ct-agent"; [ -z "$have" ] || chmod +x "$dir/ct-agent"
  make_manifest "$want"
  out=$(cd "$dir" && env -i PATH="$PATH" HOME="$dir" CT_RELEASE_BASE="file://$mirror" CT_AGENT_UPDATE_SKIP_VERIFY=1 \
    CT_AGENT_PYTHON=/nonexistent "$@" bash "$SETUP_SH" --client-only 2>&1 </dev/null); rc=$?
}
refused_as_older() { printf '%s' "$out" | grep -qF "not going back to an older release"; }

install_over 0.9.0-ctwrap.rc.3 0.8.2
{ [ "$rc" -ne 0 ] && refused_as_older; } && ok "installed rc.3, latest says 0.8.2: refused as a rollback" || bad "no rollback refusal (rc=$rc): $out"
install_over 0.8.2 0.8.1
{ [ "$rc" -ne 0 ] && refused_as_older; } && ok "installed 0.8.2, latest says 0.8.1: refused" || bad "no rollback refusal (rc=$rc): $out"
install_over 0.8.1 0.8.2
refused_as_older && bad "an upgrade was taken for a rollback: $out" || ok "an upgrade goes on to the signature check"
install_over 0.8.2 0.8.2
refused_as_older && bad "the same version was taken for a rollback: $out" || ok "the same version goes on"
install_over "" 0.8.1
refused_as_older && bad "a fresh machine was taken for a rollback: $out" || ok "nothing installed: no rollback check"
install_over 0.9.0-ctwrap.rc.3 0.8.2 CT_AGENT_ALLOW_DOWNGRADE=1
refused_as_older && bad "CT_AGENT_ALLOW_DOWNGRADE=1 did not allow it: $out" || ok "CT_AGENT_ALLOW_DOWNGRADE=1 is the operator's decision"
[ "$fail" = 0 ] && echo "test-setup-sh-rollback: all checks passed"
exit "$fail"
