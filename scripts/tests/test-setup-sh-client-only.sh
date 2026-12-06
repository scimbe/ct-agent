#!/usr/bin/env bash
# Regression test for #219: --client-only must install the binary without a
# .env, without the sandbox confirm, and without starting a serving agent.
# Uses a file:// CT_RELEASE_BASE so no network is touched.
#
#   scripts/tests/test-setup-sh-client-only.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SETUP_SH="$ROOT/scripts/setup.sh"
fail=0

case "$(uname -m)" in
  x86_64|amd64)  arch=x86_64 ;;
  aarch64|arm64) arch=aarch64 ;;
  i686|i386)     arch=i686 ;;
  *) echo "SKIP: unsupported test arch $(uname -m)"; exit 0 ;;
esac
os="$(uname -s | tr '[:upper:]' '[:lower:]')"

mirror="$(mktemp -d)"
printf '#!/bin/sh\necho fake-ct-agent\n' > "$mirror/ct-agent-${os}-${arch}"
# The installer verifies downloads (test-setup-sh-verify.sh covers that); here only the checksum
# is published and the signature step is skipped explicitly.
(cd "$mirror" && { sha256sum "ct-agent-${os}-${arch}" 2>/dev/null || shasum -a 256 "ct-agent-${os}-${arch}"; } \
  > "ct-agent-${os}-${arch}.sha256")

# --- case 1: piped, no .env, no TTY, no --yes -- must still install the binary.
dir1="$(mktemp -d)"
out1=$(cd "$dir1" && env -i PATH="$PATH" HOME="$dir1" CT_RELEASE_BASE="file://$mirror" CT_AGENT_UPDATE_SKIP_VERIFY=1 CT_AGENT_ALLOW_CLASSIC_RELEASE=1 \
  bash -s -- --client-only < "$SETUP_SH" 2>&1)
rc1=$?
[ "$rc1" -eq 0 ] && echo "ok: case 1 exited 0" || { echo "FAIL: case 1 rc=$rc1 output: $out1" >&2; fail=1; }
if [ -x "$dir1/ct-agent" ] && [ "$("$dir1/ct-agent")" = "fake-ct-agent" ]; then
  echo "ok: case 1 installed the binary"
else
  echo "FAIL: case 1 did not install an executable ct-agent -- output: $out1" >&2; fail=1
fi
for f in .env.example ct-agent.pid ct-agent.log .ct-agent-state; do
  [ -e "$dir1/$f" ] && { echo "FAIL: case 1 created $f (should not touch agent setup)" >&2; fail=1; }
done
echo "ok: case 1 left no agent-setup files behind"
rm -rf "$dir1"

# --- case 2: --client-only combined with a serving-agent flag is refused.
dir2="$(mktemp -d)"
out2=$(cd "$dir2" && env -i PATH="$PATH" HOME="$dir2" CT_RELEASE_BASE="file://$mirror" \
  bash "$SETUP_SH" --client-only --docker 2>&1)
rc2=$?
if [ "$rc2" -ne 0 ] && [ ! -e "$dir2/ct-agent" ]; then
  echo "ok: case 2 refused --client-only --docker"
else
  echo "FAIL: case 2 rc=$rc2 output: $out2" >&2; fail=1
fi
rm -rf "$dir2" "$mirror"

# --- case 3: --version installs the named release, not the latest one (G13).
root="$(mktemp -d)"
publish() { # dir content: one release directory with the asset and its checksum
  mkdir -p "$1"
  printf '%s' "$2" > "$1/ct-agent-${os}-${arch}"
  (cd "$1" && { sha256sum "ct-agent-${os}-${arch}" 2>/dev/null || shasum -a 256 "ct-agent-${os}-${arch}"; } > "ct-agent-${os}-${arch}.sha256")
}
digest_of() { { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | cut -d' ' -f1; }
# A stand-in binary: answers `release-manifest verify --pinned` with the exit code in $2.
fake_agent() { printf '#!/bin/sh\n[ "$1" = release-manifest ] && exit %s\necho %s\n' "$2" "$1"; }
publish "$root/v9.9.9-ctwrap.rc.1" "$(fake_agent candidate 0)"
publish "$root/v0.8.1" "$(fake_agent stable 0)"
run_setup() { # dir args...
  local d="$1"; shift
  (cd "$d" && env -i PATH="$PATH" HOME="$d" CT_AGENT_RELEASE_ROOT="file://$root" CT_AGENT_UPDATE_SKIP_VERIFY=1 CT_AGENT_ALLOW_CLASSIC_RELEASE=1 CT_AGENT_VERIFIER="${VERIFIER:-}" bash "$SETUP_SH" "$@" 2>&1)
}
dir3="$(mktemp -d)"
out3=$(run_setup "$dir3" --client-only --version 9.9.9-ctwrap.rc.1); rc3=$?
if [ "$rc3" -eq 0 ] && [ "$("$dir3/ct-agent" 2>/dev/null)" = candidate ]; then
  echo "ok: case 3 --version installed the named candidate"
else
  echo "FAIL: case 3 rc=$rc3 output: $out3" >&2; fail=1
fi
out3=$(run_setup "$dir3" --client-only --version=v0.8.1); rc3=$?
if [ "$rc3" -eq 0 ] && [ "$("$dir3/ct-agent" 2>/dev/null)" = stable ]; then
  echo "ok: case 3 --version=v0.8.1 installed that release (a leading v is accepted)"
else
  echo "FAIL: case 3 (v0.8.1) rc=$rc3 output: $out3" >&2; fail=1
fi
rm -rf "$dir3"

# --- case 4: a --version that is no version, or names no release, installs nothing.
for bad in "../v0.8.1" "latest" "0.9" "0.9.0-" "0.9.0/x" "" "7.7.7"; do
  dir4="$(mktemp -d)"
  out4=$(run_setup "$dir4" --client-only --version "$bad"); rc4=$?
  if [ "$rc4" -ne 0 ] && [ ! -e "$dir4/ct-agent" ] && [ ! -e "$dir4/ct-agent.download" ]; then
    echo "ok: case 4 refused --version '$bad'"
  else
    echo "FAIL: case 4 --version '$bad' rc=$rc4 output: $out4" >&2; fail=1
  fi
  rm -rf "$dir4"
done

# --- case 4b (#1182): the whole value must be a version, not just one of its lines. The check
# itself refuses it (its message), before any download is tried.
for bad in $'9.9.9-ctwrap.rc.1\nx' $'x\n0.8.1' $'0.8.1\n' $'0.8.1\n../v9.9.9-ctwrap.rc.1'; do
  dir4="$(mktemp -d)"
  out4=$(run_setup "$dir4" --client-only --version "$bad"); rc4=$?
  shown="${bad//$'\n'/\\n}"
  if [ "$rc4" -ne 0 ] && printf '%s' "$out4" | grep -q 'is not a release version' \
     && [ ! -e "$dir4/ct-agent" ] && [ ! -e "$dir4/ct-agent.download" ]; then
    echo "ok: case 4b refused the multi-line --version '$shown'"
  else
    echo "FAIL: case 4b --version '$shown' rc=$rc4 output: $out4" >&2; fail=1
  fi
  rm -rf "$dir4"
done

# --- case 5: without --version the latest release is asked for; with it, the release's own
# directory. A stand-in curl records the URL and fails, so nothing is downloaded.
stub="$(mktemp -d)"
printf '#!/bin/sh\nfor a in "$@"; do case "$a" in http*) echo "$a" >> "%s/urls";; esac; done\nexit 22\n' "$stub" > "$stub/curl"
chmod +x "$stub/curl"
dir5="$(mktemp -d)"
(cd "$dir5" && env -i PATH="$stub:$PATH" HOME="$dir5" bash "$SETUP_SH" --client-only >/dev/null 2>&1)
(cd "$dir5" && env -i PATH="$stub:$PATH" HOME="$dir5" bash "$SETUP_SH" --client-only --version 0.9.0-ctwrap.rc.1 >/dev/null 2>&1)
want_latest="https://github.com/scimbe/ct-agent/releases/latest/download/ct-agent-${os}-${arch}"
want_named="https://github.com/scimbe/ct-agent/releases/download/v0.9.0-ctwrap.rc.1/ct-agent-${os}-${arch}"
if [ "$(sed -n 1p "$stub/urls")" = "$want_latest" ] && [ "$(sed -n 2p "$stub/urls")" = "$want_named" ]; then
  echo "ok: case 5 default is the latest release, --version the named one"
else
  echo "FAIL: case 5 asked for: $(tr '\n' ' ' < "$stub/urls")" >&2; fail=1
fi
rm -rf "$dir5"

# --- case 6: platform detection. A stand-in uname decides which asset is asked for.
detect() { # uname-s uname-m -> the first URL asked for (or the error)
  local d; d="$(mktemp -d)"; : > "$stub/urls"
  printf '#!/bin/sh\ncase "$1" in -s) echo "%s";; -m) echo "%s";; esac\n' "$1" "$2" > "$stub/uname"; chmod +x "$stub/uname"
  (cd "$d" && env -i PATH="$stub:$PATH" HOME="$d" bash "$SETUP_SH" --client-only --version 0.9.0-ctwrap.rc.1 2>&1 | grep -i 'unsupported' | head -1)
  sed -n 1p "$stub/urls" | sed 's#.*/##'
  rm -rf "$d"
}
platform_ok=1
while read -r s m want; do
  got="$(detect "$s" "$m")"
  if [ "$got" = "$want" ]; then echo "ok: case 6 $s/$m -> $want"; else echo "FAIL: case 6 $s/$m -> '$got', expected '$want'" >&2; platform_ok=0; fi
done <<'PLATFORMS'
Linux x86_64 ct-agent-linux-x86_64
Linux aarch64 ct-agent-linux-aarch64
Linux arm64 ct-agent-linux-aarch64
Darwin arm64 ct-agent-darwin-aarch64
Darwin x86_64 ct-agent-darwin-x86_64
Linux i686 ct-agent-linux-i686
PLATFORMS
[ "$platform_ok" -eq 1 ] || fail=1
for pair in "FreeBSD x86_64" "Linux riscv64" "MINGW64_NT-10.0 x86_64"; do
  # shellcheck disable=SC2086
  got="$(detect $pair)"
  case "$got" in
    *nsupported*) echo "ok: case 6 $pair is refused" ;;
    *) echo "FAIL: case 6 $pair was not refused: '$got'" >&2; fail=1 ;;
  esac
done
rm -f "$stub/uname"

# --- case 7: a release with a hybrid manifest. It must list the download with its size and
# digest, and the check of the two signatures must pass. The checker here is a ct-agent
# already on the machine (CT_AGENT_VERIFIER, a stand-in that answers with a given exit code);
# the download is never asked: it answers the opposite. The script's own verifier and real
# signatures are in test-setup-sh-verify.sh.
hybrid_release() { # dir verify-exit-code digest-or-empty
  publish "$1" "$(fake_agent hybrid $((1 - $2)))"
  fake_agent installed "$2" > "$root/installed-agent"; chmod +x "$root/installed-agent"
  local f="$1/ct-agent-${os}-${arch}" d="$3"
  [ -n "$d" ] || d="$(digest_of "$f")"
  printf 'ct-agent-release v1\nversion 9.9.8\nissued 1790000000\nartifact %s %s %s\n' "$d" "$(wc -c < "$f" | tr -d '[:space:]')" "ct-agent-${os}-${arch}" > "$1/release-manifest.hybrid"
  echo "00" > "$1/release-manifest.hybrid.sig"
}
case7() { # description expectation(installed|refused) verify-exit digest [remove-file]
  rm -rf "$root/v9.9.8"; hybrid_release "$root/v9.9.8" "$3" "$4"
  [ -z "${5:-}" ] || rm -f "$root/v9.9.8/$5"
  local d out rc; d="$(mktemp -d)"
  out=$(VERIFIER="$root/installed-agent" run_setup "$d" --client-only --version 9.9.8); rc=$?
  if { [ "$2" = installed ] && [ "$rc" -eq 0 ] && [ -x "$d/ct-agent" ]; } || { [ "$2" = refused ] && [ "$rc" -ne 0 ] && [ ! -e "$d/ct-agent" ] && [ ! -e "$d/ct-agent.download" ]; }; then
    echo "ok: case 7 $1: $2"
  else
    echo "FAIL: case 7 $1: expected $2, rc=$rc output: $out" >&2; fail=1
  fi
  rm -rf "$d"
}
case7 "consistent hybrid manifest, signatures verify" installed 0 ""
case7 "hybrid manifest lists another digest" refused 0 "$(printf 'x' | { sha256sum 2>/dev/null || shasum -a 256; } | cut -d' ' -f1)"
case7 "hybrid signatures do not verify" refused 1 ""
case7 "hybrid manifest without its signature" refused 0 "" release-manifest.hybrid.sig
rm -rf "$root" "$stub"

if [ "$fail" -eq 0 ]; then
  echo "PASS: setup.sh --client-only behaves"
else
  echo "FAIL: setup.sh --client-only regressed"
fi
exit "$fail"
