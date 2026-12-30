#!/usr/bin/env bash
# The installer verifies what it downloads, like `ct-agent update`: the binary must match its
# .sha256, and the signed release-manifest.json must verify against the pinned release key and
# list the same digest. Uses a file:// mirror signed with a throwaway key (passed in through
# CT_AGENT_RELEASE_PUBKEY, the same override self_update.rs honours), so no network is touched.
#
#   scripts/tests/test-setup-sh-verify.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SETUP_SH="$ROOT/scripts/setup.sh"
fail=0

command -v openssl >/dev/null 2>&1 && openssl pkeyutl -help 2>&1 | grep -q -- '-rawin' \
  || { echo "SKIP: needs OpenSSL >= 3"; exit 0; }

case "$(uname -m)" in
  x86_64|amd64)  arch=x86_64 ;;
  aarch64|arm64) arch=aarch64 ;;
  i686|i386)     arch=i686 ;;
  *) echo "SKIP: unsupported test arch $(uname -m)"; exit 0 ;;
esac
os="$(uname -s | tr '[:upper:]' '[:lower:]')"
asset="ct-agent-${os}-${arch}"
sha() { { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | cut -d' ' -f1; }

keys="$(mktemp -d)"
openssl genpkey -algorithm ed25519 -out "$keys/release.pem" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$keys/other.pem" 2>/dev/null
pubhex() { openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'; }
RELEASE_KEY="$(pubhex "$keys/release.pem")"

# make_mirror <dir> <binary text> <signing key> [manifest digest override]
make_mirror() {
  local dir="$1" body="$2" key="$3" digest
  mkdir -p "$dir"
  printf '#!/bin/sh\necho %s\n' "$body" > "$dir/$asset"
  (cd "$dir" && { sha256sum "$asset" 2>/dev/null || shasum -a 256 "$asset"; } > "$asset.sha256")
  digest="${4:-$(sha "$dir/$asset")}"
  printf '{"assets":{"%s":"%s"},"created_at":1,"schema":1,"tag":"v9.9.9"}' "$asset" "$digest" \
    > "$dir/release-manifest.json"
  openssl pkeyutl -sign -inkey "$key" -rawin -in "$dir/release-manifest.json" -out "$dir/sig.bin"
  openssl base64 -A -in "$dir/sig.bin" > "$dir/release-manifest.sig"
  rm -f "$dir/sig.bin"
}

# run_install <mirror> [extra env...] -> sets $out, $rc, $dir
run_install() {
  local mirror="$1"; shift
  dir="$(mktemp -d)"
  # CLASSIC=1 (the default here): the mirror is a release from before the hybrid signature.
  out=$(cd "$dir" && env -i PATH="$PATH" HOME="$dir" CT_RELEASE_BASE="file://$mirror" \
    CT_AGENT_RELEASE_PUBKEY="$RELEASE_KEY" CT_AGENT_ALLOW_CLASSIC_RELEASE="${CLASSIC-1}" "$@" bash "$SETUP_SH" --client-only 2>&1 </dev/null)
  rc=$?
}

expect_installed() { # <name> <expected output of the binary>
  if [ "$rc" -eq 0 ] && [ -x "$dir/ct-agent" ] && [ "$("$dir/ct-agent")" = "$2" ]; then
    echo "ok: $1"
  else
    echo "FAIL: $1 rc=$rc output: $out" >&2; fail=1
  fi
}

expect_refused() { # <name> <text the output must contain>
  if [ "$rc" -ne 0 ] && [ ! -e "$dir/ct-agent" ] && [ ! -e "$dir/ct-agent.download" ] \
     && printf '%s' "$out" | grep -qF -- "$2"; then
    echo "ok: $1"
  else
    echo "FAIL: $1 rc=$rc (expected a refusal naming '$2') output: $out" >&2; fail=1
  fi
}

m="$(mktemp -d)"

make_mirror "$m/good" good "$keys/release.pem"
run_install "$m/good"
expect_installed "a signed, matching release installs" good
printf '%s' "$out" | grep -qF "release signature verified" || { echo "FAIL: no signature line: $out" >&2; fail=1; }

make_mirror "$m/tampered" good "$keys/release.pem"
printf '#!/bin/sh\necho evil\n' > "$m/tampered/$asset"
run_install "$m/tampered"
expect_refused "a binary that does not match its .sha256 is refused" "does not match its .sha256"

make_mirror "$m/swapped" evil "$keys/release.pem" "$(printf '%064d' 0)"
run_install "$m/swapped"
expect_refused "a binary + .sha256 swapped behind the signed manifest is refused" "does not list $asset with this digest"

make_mirror "$m/forged" evil "$keys/other.pem"
run_install "$m/forged"
expect_refused "a manifest signed by another key is refused" "does not verify against the pinned release key"

make_mirror "$m/unsigned" good "$keys/release.pem"
rm -f "$m/unsigned/release-manifest.sig"
run_install "$m/unsigned"
expect_refused "a release without a signature is refused" "no release-manifest.sig"

make_mirror "$m/nosum" good "$keys/release.pem"
rm -f "$m/nosum/$asset.sha256"
run_install "$m/nosum"
expect_refused "a release without a .sha256 is refused" "no $asset.sha256"

run_install "$m/forged" CT_AGENT_UPDATE_SKIP_VERIFY=1
expect_installed "CT_AGENT_UPDATE_SKIP_VERIFY=1 skips only the signature" evil

# ---- The hybrid manifest (order 30d): required, and checked by the script's own verifier.
CLASSIC=0 run_install "$m/good"
expect_refused "a release without a hybrid manifest is refused (no fallback to the classic checks)" "publishes no release-manifest.hybrid"

# v0.8.1, v0.8.2 and v0.8.3 have no hybrid manifest and stay installable: by the digests the script pins.
eval "$(sed -n '/^PRE_HYBRID_SHA256="/,/^# \$5 is 1 when/p' "$SETUP_SH" | sed '$d')"
pre() { pre_hybrid_digest "$@"; }
if pre ct-agent-linux-x86_64 75b2d323b3c433a2b7eff9ae2c5017776eaeb9f40db9de88ed9a9ab9b0dbd88a \
   && ! pre ct-agent-linux-x86_64 "$(sha "$m/good/$asset")" \
   && ! pre ct-agent-linux-aarch64 75b2d323b3c433a2b7eff9ae2c5017776eaeb9f40db9de88ed9a9ab9b0dbd88a \
   && ! pre ct-agent-linux-x86_64 ""; then
  echo "ok: without a hybrid manifest only the pinned v0.8.1 file of that very asset passes"
else
  echo "FAIL: the pinned v0.8.1 digests do not decide as they should" >&2; fail=1
fi

# Every pinned line is "<64 hex>  <asset>" and each table covers every asset of its release: a
# TODO-FILL placeholder left in a table fails here, so it cannot be merged by accident.
want="ct-agent-darwin-aarch64 ct-agent-darwin-x86_64 ct-agent-linux-aarch64 ct-agent-linux-i686 ct-agent-linux-x86_64"
for table in PRE_HYBRID_SHA256 PRE_HYBRID_SHA256_V0_8_2 PRE_HYBRID_SHA256_V0_8_3; do
  body="$(printf '%s\n' "${!table}" | sed '/^$/d')"
  bad="$(printf '%s\n' "$body" | grep -vcE '^[0-9a-f]{64}  ct-agent-[a-z0-9_-]+$')"
  got="$(printf '%s\n' "$body" | awk '{print $2}' | sort | tr '\n' ' ' | sed 's/ $//')"
  if [ "$bad" = 0 ] && [ "$got" = "$want" ]; then
    echo "ok: $table pins a 64-hex digest for each of the 5 assets"
  else
    echo "FAIL: $table has $bad malformed line(s) (a TODO placeholder?) or the wrong assets: $got" >&2; fail=1
  fi
done

# The version special case accepts 0.8.1, 0.8.2 and 0.8.3, nothing else.
ok_v=1
for v in 0.8.1 0.8.2 0.8.3; do pre_hybrid_version "$v" || ok_v=0; done
for v in 0.8.0 0.8.4 0.8.10 0.8.22 0.9.0 0.8.2-rc.1 v0.8.2 "0.8.2 " 0.8 "" 1.8.2; do pre_hybrid_version "$v" && ok_v=0; done
if [ "$ok_v" = 1 ]; then echo "ok: the checker is skipped for 0.8.1, 0.8.2 and 0.8.3 only"
else echo "FAIL: pre_hybrid_version must accept exactly 0.8.1, 0.8.2 and 0.8.3" >&2; fail=1; fi

# A 0.8.2 digest from the table installs (end to end on a copy of the script whose v0.8.2 line for
# this asset carries the digest of the mirror's binary); a v0.8.1 line does the same; an unknown
# digest is refused.
real="$(sha "$m/good/$asset")"
for tbl in PRE_HYBRID_SHA256_V0_8_3 PRE_HYBRID_SHA256_V0_8_2 PRE_HYBRID_SHA256; do
  patched="$(mktemp)"
  awk -v t="$tbl" -v a="$asset" -v d="$real" '
    $0 ~ "^"t"=\"" { inside=1 }
    inside && index($0, "  " a) { sub(/^[^ ]+/, d) ; inside=0 }
    { print }' "$SETUP_SH" > "$patched"
  saved_setup="$SETUP_SH"; SETUP_SH="$patched"
  CLASSIC=0 run_install "$m/good"
  SETUP_SH="$saved_setup"; rm -f "$patched"
  if [ "$rc" -eq 0 ] && [ -x "$dir/ct-agent" ] && printf '%s' "$out" | grep -q "from before the hybrid signature"; then
    echo "ok: a download pinned in $tbl installs without a hybrid manifest"
  else
    echo "FAIL: a download pinned in $tbl did not install (rc=$rc): $out" >&2; fail=1
  fi
done
CLASSIC=0 run_install "$m/good"
expect_refused "an unpinned download without a hybrid manifest is refused" "only v0.8.1, v0.8.2 and v0.8.3 install"

# Fixtures: manifests under throwaway hybrid keys (scripts/tests/fixtures/release-hybrid).
FIX="$ROOT/scripts/tests/fixtures/release-hybrid"
HYBRID_KEY="$(tr -d '\n' < "$FIX/pinned/pubkey.hex")"
add_hybrid() { cp "$FIX/$2/release-manifest.hybrid" "$FIX/$2/release-manifest.hybrid.sig" "$1/"; } # <mirror> <pinned|other>
hybrid_install() { CLASSIC=0 run_install "$1" CT_AGENT_RELEASE_HYBRID_PUBKEY="$HYBRID_KEY" "${@:2}"; }

make_mirror "$m/hybrid" good "$keys/release.pem"; add_hybrid "$m/hybrid" pinned
hybrid_install "$m/hybrid"
expect_installed "a release with a hybrid manifest of the pinned key installs" good
printf '%s' "$out" | grep -qF "by this script's own verifier" || { echo "FAIL: not checked by the script's verifier: $out" >&2; fail=1; }

# The download vouches for itself: a "binary" that answers every question with success,
# under a hybrid manifest of the attacker's key, with a checksum and an Ed25519 signature
# that are right (the attacker model: Ed25519 and the download's TLS are broken).
make_mirror "$m/selfsigned" good "$keys/release.pem"
printf '#!/bin/sh\nexit 0\n' > "$m/selfsigned/$asset"
(cd "$m/selfsigned" && { sha256sum "$asset" 2>/dev/null || shasum -a 256 "$asset"; } > "$asset.sha256")
printf '{"assets":{"%s":"%s"},"created_at":1,"schema":1,"tag":"v9.9.9"}' "$asset" "$(sha "$m/selfsigned/$asset")" > "$m/selfsigned/release-manifest.json"
openssl pkeyutl -sign -inkey "$keys/release.pem" -rawin -in "$m/selfsigned/release-manifest.json" -out "$m/selfsigned/sig.bin"
openssl base64 -A -in "$m/selfsigned/sig.bin" > "$m/selfsigned/release-manifest.sig"; rm -f "$m/selfsigned/sig.bin"
add_hybrid "$m/selfsigned" other
hybrid_install "$m/selfsigned"
expect_refused "a binary that vouches for itself under another key's hybrid manifest is refused" "hybrid release signature does not verify"
# Control: the same mirror is in order for someone who pins that other key.
CLASSIC=0 run_install "$m/selfsigned" CT_AGENT_RELEASE_HYBRID_PUBKEY="$(tr -d '\n' < "$FIX/other/pubkey.hex")"
[ "$rc" -eq 0 ] && echo "ok: control: that mirror installs under the key that signed it" || { echo "FAIL: control: $out" >&2; fail=1; }

make_mirror "$m/hybrid-changed" good "$keys/release.pem"; add_hybrid "$m/hybrid-changed" pinned
sed 's/^issued .*/issued 1/' "$FIX/pinned/release-manifest.hybrid" > "$m/hybrid-changed/release-manifest.hybrid"
hybrid_install "$m/hybrid-changed"
expect_refused "a hybrid manifest changed after signing is refused" "hybrid release signature does not verify"

make_mirror "$m/hybrid-nosig" good "$keys/release.pem"; add_hybrid "$m/hybrid-nosig" pinned
rm -f "$m/hybrid-nosig/release-manifest.hybrid.sig"
hybrid_install "$m/hybrid-nosig"
expect_refused "a hybrid manifest without its signature is refused" "without its signature"

make_mirror "$m/hybrid-other-file" evil "$keys/release.pem"; add_hybrid "$m/hybrid-other-file" pinned
hybrid_install "$m/hybrid-other-file"
expect_refused "another binary under a genuine hybrid manifest is refused" "does not list $asset with this size and digest"

# No checker on this machine (macOS without Python, for one): refused, not "checksum only".
hybrid_install "$m/hybrid" CT_AGENT_PYTHON=/nonexistent/python3
expect_refused "without a Python 3 the install is refused" "cannot check the hybrid release signature"
printf '%s' "$out" | grep -qF "Python 3 is missing" && printf '%s' "$out" | grep -qF "https://www.python.org/downloads/" \
  && echo "ok: that refusal says what is missing and where to get it" || { echo "FAIL: the refusal names no Python 3 or no link: $out" >&2; fail=1; }

# A named release (--version): the same question is asked before anything is downloaded.
# The release root of these runs does not exist, so a download would fail with another text.
precheck() { # <version> [VAR=value ...]
  local version="$1"; shift
  dir="$(mktemp -d)"
  out=$(cd "$dir" && env -i PATH="$PATH" HOME="$dir" CT_AGENT_RELEASE_ROOT="file://$m/no-such-root" "$@" \
    bash "$SETUP_SH" --client-only --version "$version" 2>&1 </dev/null)
  rc=$?
}
precheck 0.9.0-ctwrap.rc.3 CT_AGENT_PYTHON=/nonexistent/python3
expect_refused "a named release without a Python 3 is refused" "Python 3 is missing (looked for: /nonexistent/python3)"
if printf '%s' "$out" | grep -qF "hybrid release signature" && printf '%s' "$out" | grep -qF "https://www.python.org/downloads/" \
   && printf '%s' "$out" | grep -qF "nothing was downloaded, nothing was installed" \
   && ! printf '%s' "$out" | grep -qE "downloading|download failed|checking your environment" && [ -z "$(ls -A "$dir")" ]; then
  echo "ok: it says why, gives the link, and has neither downloaded nor written anything"
else
  echo "FAIL: the refusal before the download is not as specified (dir: $(ls -A "$dir")): $out" >&2; fail=1
fi
# Where the check is not needed, or another checker is named, the script goes on to the
# download (which fails here, the root being empty) and does not ask for Python.
for case in "0.8.1 CT_AGENT_PYTHON=/nonexistent/python3" \
            "0.9.0-ctwrap.rc.3 CT_AGENT_PYTHON=/nonexistent/python3 CT_AGENT_VERIFIER=/usr/local/bin/ct-agent" \
            "0.9.0-ctwrap.rc.3 CT_AGENT_PYTHON=/nonexistent/python3 CT_AGENT_ALLOW_CLASSIC_RELEASE=1" \
            "0.9.0-ctwrap.rc.3"; do
  # shellcheck disable=SC2086
  precheck $case
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "download failed" && ! printf '%s' "$out" | grep -qF "Python 3 is missing"; then
    echo "ok: no question for Python before the download: --version $case"
  else
    echo "FAIL: --version $case: expected the download to be tried: rc=$rc $out" >&2; fail=1
  fi
done

# The Ed25519 check skipped (what a machine without OpenSSL 3 does): the hybrid one decides.
hybrid_install "$m/selfsigned" CT_AGENT_UPDATE_SKIP_VERIFY=1
expect_refused "with the Ed25519 check skipped the hybrid signature still decides" "hybrid release signature does not verify"
hybrid_install "$m/hybrid" CT_AGENT_UPDATE_SKIP_VERIFY=1
expect_installed "with the Ed25519 check skipped a release of the pinned hybrid key installs" good

# No usable OpenSSL 3 (ct-agent#349): a release with a hybrid manifest is still held to the hybrid
# signature (above); a classic release (no hybrid manifest) would be left with the same-origin
# checksum alone and is refused, unless CT_AGENT_UPDATE_SKIP_VERIFY is explicitly truthy.
noossl="$(mktemp -d)"
printf '#!/bin/sh\nexit 1\n' > "$noossl/openssl"; chmod +x "$noossl/openssl"
NOOSSL_PATH="$noossl:$PATH"
run_install "$m/good" PATH="$NOOSSL_PATH"
expect_refused "a classic release without OpenSSL 3 is refused (no checksum-only fallback)" "CT_AGENT_UPDATE_SKIP_VERIFY=1"
for off in 0 false no off YES ""; do
  run_install "$m/good" PATH="$NOOSSL_PATH" CT_AGENT_UPDATE_SKIP_VERIFY="$off"
  expect_refused "CT_AGENT_UPDATE_SKIP_VERIFY='$off' is not an opt-out" "could not be verified"
done
for on in 1 true yes on; do
  run_install "$m/good" PATH="$NOOSSL_PATH" CT_AGENT_UPDATE_SKIP_VERIFY="$on"
  expect_installed "CT_AGENT_UPDATE_SKIP_VERIFY='$on' installs on the checksum alone" good
  printf '%s' "$out" | grep -qF "Ed25519 release signature NOT verified" || { echo "FAIL: no warning for the opt-out '$on': $out" >&2; fail=1; }
done
hybrid_install "$m/hybrid" PATH="$NOOSSL_PATH"
expect_installed "without OpenSSL 3 a release with a hybrid manifest still installs on the hybrid signature" good
hybrid_install "$m/selfsigned" PATH="$NOOSSL_PATH"
expect_refused "without OpenSSL 3 a hybrid manifest of another key is still refused" "hybrid release signature does not verify"
rm -rf "$noossl"

# An installed ct-agent as the checker (CT_AGENT_BIN: a built ct-agent).
agent="${CT_AGENT_BIN:-}"
if [ -n "$agent" ] && [ -x "$agent" ]; then
  CLASSIC=0 run_install "$m/hybrid" CT_AGENT_VERIFIER="$agent"
  expect_refused "an installed ct-agent checks against the key it pins" "hybrid release signature does not verify"
  hybrid_install "$m/hybrid" CT_AGENT_VERIFIER="$agent"
  expect_installed "an installed ct-agent as the checker, told this mirror's key" good
else
  echo "note: CT_AGENT_BIN not set: the cases with an installed ct-agent as the checker did not run"
fi

# The verifier itself, against the fixtures and (with CT_AGENT_BIN) against the product's signer.
bash "$ROOT/scripts/tests/test-release-verify.sh" || fail=1

# docker/verify-release.sh makes the same checks inside the image build.
VERIFY="$ROOT/docker/verify-release.sh"
docker_verify() { # <name> <mirror> <expect 0|1> [text]
  local o r
  o=$(env -i PATH="$PATH" CT_AGENT_RELEASE_PUBKEY="$RELEASE_KEY" \
    bash "$VERIFY" "$2/$asset" "$asset" "file://$2" 2>&1); r=$?
  if { [ "$3" -eq 0 ] && [ "$r" -eq 0 ]; } || { [ "$3" -ne 0 ] && [ "$r" -ne 0 ] && printf '%s' "$o" | grep -qF -- "$4"; }; then
    echo "ok: docker/verify-release.sh: $1"
  else
    echo "FAIL: docker/verify-release.sh: $1 rc=$r output: $o" >&2; fail=1
  fi
}
docker_verify "accepts a signed, matching release" "$m/good" 0
docker_verify "refuses a tampered binary" "$m/tampered" 1 "does not match its .sha256"
docker_verify "refuses a swapped binary + .sha256" "$m/swapped" 1 "does not list $asset with this digest"
docker_verify "refuses another key's signature" "$m/forged" 1 "does not verify against the pinned release key"
docker_verify "refuses a release without a signature" "$m/unsigned" 1 "no release-manifest.sig"

rm -rf "$keys" "$m"
if [ "$fail" -eq 0 ]; then
  echo "PASS: setup.sh verifies what it installs"
else
  echo "FAIL: setup.sh download verification regressed"
fi
exit "$fail"
