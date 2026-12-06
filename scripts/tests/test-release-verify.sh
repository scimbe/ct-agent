#!/usr/bin/env bash
# The installer's own verifier (scripts/ct-release-verify.py, embedded in setup.sh and
# setup.ps1) against the signer of the product (ct-agent release-manifest, libcrux): what the
# one signs the other accepts, and nothing else. Also: the copies embedded in the installers
# are this file, and the key the installers pin is the one the build pins.
#
#   CT_AGENT_BIN=/path/to/ct-agent scripts/tests/test-release-verify.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
V="$ROOT/scripts/ct-release-verify.py"
fail=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; fail=1; }
expect() { # <name> <wanted exit> <command...>
  local name="$1" want="$2"; shift 2
  "$@" >/dev/null 2>&1; local rc=$?
  if [ "$rc" = "$want" ]; then ok "$name"; else bad "$name (exit $rc, wanted $want)"; fi
}

# The embedded copies and the pinned key.
embedded() { awk '/^# >>> ct-release-verify.py$/{f=1;next} /^# <<< ct-release-verify.py$/{f=0} f' "$1"; }
for f in setup.sh setup.ps1; do
  if [ "$(embedded "$ROOT/scripts/$f" | tr -d '\r')" = "$(cat "$V")" ]; then ok "$f embeds scripts/ct-release-verify.py unchanged"
  else bad "$f: the embedded verifier differs from scripts/ct-release-verify.py"; fi
  pinned="$(grep -v '^#' "$ROOT/native/release-keys/hybrid.pub" | tr -d ' \n')"
  if grep -qF "$pinned" "$ROOT/scripts/$f"; then ok "$f pins the hybrid release key of native/release-keys/hybrid.pub"
  else bad "$f does not pin the hybrid release key of native/release-keys/hybrid.pub"; fi
done

# Against the fixtures: signatures of the product under throwaway keys.
FIX="$ROOT/scripts/tests/fixtures/release-hybrid"
fpub="$(tr -d '\n' < "$FIX/pinned/pubkey.hex")"; fother="$(tr -d '\n' < "$FIX/other/pubkey.hex")"
expect "fixture: the manifest verifies under its key" 0 python3 -I "$V" "$FIX/pinned/release-manifest.hybrid" "$FIX/pinned/release-manifest.hybrid.sig" "$fpub"
expect "fixture: the other manifest verifies under the other key" 0 python3 -I "$V" "$FIX/other/release-manifest.hybrid" "$FIX/other/release-manifest.hybrid.sig" "$fother"
expect "fixture: not under the other key" 1 python3 -I "$V" "$FIX/pinned/release-manifest.hybrid" "$FIX/pinned/release-manifest.hybrid.sig" "$fother"
expect "fixture: not the other manifest's signature" 1 python3 -I "$V" "$FIX/pinned/release-manifest.hybrid" "$FIX/other/release-manifest.hybrid.sig" "$fpub"
fs1="$(tr -d '\n' < "$FIX/pinned/release-manifest.hybrid.sig")"
# The same key signed nothing else here, so the halves are crossed with a changed digit each.
t="$(mktemp -d)"
flip() { local at="$1" c r; c="${fs1:$at:1}"; case "$c" in 0) r=1 ;; *) r=0 ;; esac; printf '%s%s%s\n' "${fs1:0:$at}" "$r" "${fs1:$((at+1))}"; }
flip 20 > "$t/ed-broken.sig"; flip 3000 > "$t/pq-broken.sig"
expect "fixture: the Ed25519 half changed (ML-DSA-65 right): refused" 1 python3 -I "$V" "$FIX/pinned/release-manifest.hybrid" "$t/ed-broken.sig" "$fpub"
expect "fixture: the ML-DSA-65 half changed (Ed25519 right): refused" 1 python3 -I "$V" "$FIX/pinned/release-manifest.hybrid" "$t/pq-broken.sig" "$fpub"
rm -rf "$t"

agent="${CT_AGENT_BIN:-}"
if [ -z "$agent" ] || [ ! -x "$agent" ]; then
  echo "note: CT_AGENT_BIN not set: fresh signatures of the product were not made in this run (fixtures only)"
  [ "$fail" = 0 ] && echo "test-release-verify: all checks passed"
  exit "$fail"
fi
w="$(mktemp -d)"; trap 'rm -rf "$w"' EXIT
hexpub() { sed -n 's/^public key: *//p;s/^pubkey: *//p' "$1" | head -1; }
"$agent" release-manifest keygen "$w/key" > "$w/keygen.out" 2>&1
"$agent" release-manifest keygen "$w/other" > "$w/other.out" 2>&1
pub="$(grep -oE '[0-9a-f]{3970}' "$w/keygen.out" | head -1)"
other="$(grep -oE '[0-9a-f]{3970}' "$w/other.out" | head -1)"
[ -n "$pub" ] && [ -n "$other" ] || { echo "FAIL: keygen printed no public key" >&2; exit 1; }
printf 'one\n' > "$w/ct-agent-linux-x86_64"; printf 'two\n' > "$w/ct-agent-darwin-aarch64"
n=0
for round in 1 2 3 4 5 6; do
  "$agent" release-manifest sign --key "$w/key" --version "9.9.$round" --out "$w/m$round" "$w/ct-agent-linux-x86_64" "$w/ct-agent-darwin-aarch64" >/dev/null 2>&1
  python3 -I "$V" "$w/m$round" "$w/m$round.sig" "$pub" >/dev/null 2>&1 && n=$((n+1))
done
if [ "$n" = 6 ]; then ok "six signatures of the product verify (libcrux signs, this verifier accepts)"; else bad "only $n of 6 signatures of the product verify"; fi
"$agent" release-manifest verify --pubkey "$pub" "$w/m1" >/dev/null 2>&1 || bad "control: the product does not verify its own manifest"

m="$w/m1"; s="$w/m1.sig"
expect "the right key among several" 0 python3 -I "$V" "$m" "$s" "$other" "$pub"
expect "another key: refused" 1 python3 -I "$V" "$m" "$s" "$other"
sed 's/9\.9\.1/9.9.7/' "$m" > "$w/changed"
expect "a changed manifest: refused" 1 python3 -I "$V" "$w/changed" "$s" "$pub"
expect "the signature of another manifest: refused" 1 python3 -I "$V" "$m" "$w/m2.sig" "$pub"
# One half right, the other from another signature: what breaking one of the two schemes gives.
sig1="$(tr -d '\n' < "$s")"; sig2="$(tr -d '\n' < "$w/m2.sig")"
printf '%s%s\n' "${sig1:0:130}" "${sig2:130}" > "$w/ed-only.sig"
printf '%s%s\n' "${sig2:0:130}" "${sig1:130}" > "$w/pq-only.sig"
expect "only the Ed25519 half is right (ML-DSA-65 forged): refused" 1 python3 -I "$V" "$m" "$w/ed-only.sig" "$pub"
expect "only the ML-DSA-65 half is right: refused" 1 python3 -I "$V" "$m" "$w/pq-only.sig" "$pub"
# A flipped bit at several places of the ML-DSA-65 half (challenge, response, hints).
flips=0
for at in 140 400 3000 6000 6700 6746; do
  c="${sig1:$at:1}"; case "$c" in 0) r=1 ;; *) r=0 ;; esac
  printf '%s%s%s\n' "${sig1:0:$at}" "$r" "${sig1:$((at+1))}" > "$w/flip.sig"
  python3 -I "$V" "$m" "$w/flip.sig" "$pub" >/dev/null 2>&1 || flips=$((flips+1))
done
if [ "$flips" = 6 ]; then ok "a changed digit anywhere in the signature: refused (6 places)"; else bad "a changed signature was accepted ($flips of 6 refused)"; fi
printf 'abcd\n' > "$w/short.sig"
expect "a short signature: refused" 1 python3 -I "$V" "$m" "$w/short.sig" "$pub"
[ "$fail" = 0 ] && echo "test-release-verify: all checks passed"
exit "$fail"
