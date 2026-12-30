#!/usr/bin/env bash
# The release workflow's signing isolation (R2-1) and its refusal to overwrite a published
# release (R2-3), checked on the text of .github/workflows/release.yml -- the workflow itself
# can only run for a real release, so what is asserted here is the shape that keeps the key away
# from the build output:
#   * sign-hybrid runs no binary of this run's build; its signer is a released ct-agent pinned by
#     tag and SHA-256, fetched over https and checked before it is run;
#   * the key is in the environment of one step, the signer's, which runs without a network;
#   * the manifest is checked by the independent Python verifier in a step without the key;
#   * `--clobber` appears only for a draft and for the explicit replace_assets dispatch.
# The network namespace itself (sudo unshare --net) needs a runner; it is not exercised here.
# With CT_SIGNER_BIN=/path/to/the-pinned-ct-agent (a Linux x86_64 binary) it also runs the
# sign-and-verify steps for real with a throwaway key: see the end of this file.
#
#   scripts/tests/test-release-workflow.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WF="$ROOT/.github/workflows/release.yml"
fail=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; fail=1; }
job() { awk -v j="$1" '$0 ~ "^  "j":$" {f=1; next} f && /^  [a-z][a-z-]*:$/ {exit} f' "$WF"; }
step() { # <job text on stdin> <step name prefix>: the lines of that step
  awk -v n="$1" 'index($0, "      - name: " n) == 1 {f=1; print; next} f && /^      - / {exit} f'
}

sh_job="$(job sign-hybrid)"
[ -n "$sh_job" ] || { bad "no sign-hybrid job found"; exit 1; }
code="$(printf '%s\n' "$sh_job" | grep -v '^ *#')"

# --- R2-1 ------------------------------------------------------------------------------------
if printf '%s\n' "$code" | awk '
  /uses: actions\/checkout@/ { checkout = NR; checkouts++ }
  /uses: actions\/download-artifact@/ { download = NR; downloads++ }
  END { exit !(checkouts == 1 && downloads == 1 && checkout < download) }
'; then
  ok "checkout precedes the artifact download"
else
  bad "checkout must precede the artifact download"
fi
printf '%s' "$code" | grep -Eq 'dist/ct-agent[-a-z0-9_.]*"? *(release-manifest|"\$)|install -m 0755 dist/|RUNNER_TEMP/ct-agent"' \
  && bad "sign-hybrid runs a binary built in this run" || ok "sign-hybrid runs no binary of this run's build"
sha="$(printf '%s\n' "$code" | sed -n 's/^ *SIGNER_SHA256: *\([0-9a-f]\{64\}\) *$/\1/p')"
[ -n "$sha" ] && ok "the signer is pinned by a SHA-256" || bad "SIGNER_SHA256 is not a 64-digit hex pin"
tag="$(printf '%s\n' "$code" | sed -n 's/^ *SIGNER_TAG: *\(v[0-9][^ ]*\) *$/\1/p')"
[ -n "$tag" ] && ok "and by a release tag ($tag)" || bad "SIGNER_TAG is not pinned"
fetch="$(printf '%s\n' "$sh_job" | step 'Fetch the pinned signer')"
printf '%s' "$fetch" | grep -q 'releases/download/\$SIGNER_TAG/' && printf '%s' "$fetch" | grep -q 'sha256sum -c' \
  && ok "it is fetched from that release and checked before use" || bad "the signer is not fetched from the pinned release and checked"
printf '%s' "$fetch" | grep -q -- '--proto .=https' && ok "over https only" || bad "the fetch does not insist on https"
# the secret is read by exactly one step, and that step runs the signer without a network
n="$(printf '%s\n' "$code" | grep -c 'secrets.CT_RELEASE_HYBRID_KEY')"
[ "$n" = 1 ] && ok "the key is read by one step" || bad "the key appears in $n places"
signs="$(printf '%s\n' "$sh_job" | step 'Sign release-manifest.hybrid')"
printf '%s' "$signs" | grep -q 'secrets.CT_RELEASE_HYBRID_KEY' && printf '%s' "$signs" | grep -q 'unshare --net -- "\$RUNNER_TEMP/ct-agent-signer" release-manifest sign' \
  && ok "that step runs the pinned signer in a network namespace of its own" || bad "the signing step is not the pinned signer under unshare -rn"
printf '%s' "$signs" | grep -q -- '--out meta/release-manifest.hybrid dist/\*' && ok "the build's files are arguments (data), not programs" || bad "the signer is not given the build's files as data"
ver="$(printf '%s\n' "$sh_job" | step 'Verify the manifest independently')"
printf '%s' "$ver" | grep -q 'secrets\.' && bad "the verifying step can read a secret" || ok "the verifying step has no secret"
printf '%s' "$ver" | grep -q 'python3 -I scripts/ct-release-verify.py' && ok "and uses the independent Python verifier" || bad "the verifier is not scripts/ct-release-verify.py"
printf '%s' "$code" | grep -q 'release-manifest verify --pinned' && bad "the manifest is verified by the signer's own code again" || ok "no self-verification by the signing binary"
printf '%s\n' "$sh_job" | grep -qE '^    permissions:' && printf '%s\n' "$sh_job" | grep -A2 '^    permissions:' | grep -q 'contents: read' \
  && ok "the job's token can only read" || bad "sign-hybrid has more than contents: read"
printf '%s\n' "$sh_job" | grep -q 'environment: release' && ok "environment release (the reviewer) is unchanged" || bad "environment release is gone"
printf '%s\n' "$sh_job" | grep -q 'needs: \[version-matches-tag, build\]' && grep -q 'needs: \[version-matches-tag, sign, sign-hybrid\]' "$WF" \
  && ok "the job split is unchanged" || bad "the job graph changed"

# --- R2-3 ------------------------------------------------------------------------------------
pub="$(job publish | grep -v '^ *#')"
n="$(printf '%s\n' "$pub" | grep -c -- '--clobber')"
# one for the draft, one for replace_assets, one in `gh release download` (a local file)
[ "$n" = 3 ] && ok "--clobber appears three times in publish (draft, replace_assets, a local download)" || bad "--clobber appears $n times in publish"
printf '%s\n' "$pub" | grep -B1 'gh release upload .* --clobber' | grep -qE 'draft|replace_assets|then' && ok "each upload with it sits under a condition" || bad "an unconditional clobber"
grep -q 'replace_assets:' "$WF" && grep -q 'default: false' "$WF" && ok "replace_assets is an explicit input, off by default" || bad "no replace_assets input"
printf '%s\n' "$pub" | awk '/gh release upload "\$RELEASE_TAG" "\$\{R\[@\]\}" \.\/\* --clobber/ {print prev} {prev=$0}' | grep -qE 'draft|\[ "\$\{REPLACE' && ok "the whole-set upload with --clobber is behind the draft / replace_assets conditions" || bad "whole-set clobber upload is not conditional"

# --- the signing steps, for real, with a throwaway key -----------------------------------------
agent="${CT_SIGNER_BIN:-}"
if [ -z "$agent" ] || [ ! -x "$agent" ]; then
  echo "note: CT_SIGNER_BIN not set: the signing steps were not run (text checks only)"
  [ "$fail" = 0 ] && echo "test-release-workflow: all checks passed"; exit "$fail"
fi
w="$(mktemp -d)"; trap 'rm -rf "$w"' EXIT
mkdir -p "$w/dist" "$w/meta"
printf 'one\n' > "$w/dist/ct-agent-linux-x86_64"; printf 'two\n' > "$w/dist/ct-agent-darwin-aarch64"
"$agent" release-manifest keygen "$w/key" > "$w/keygen.out" 2>&1
pub="$(grep -oE '[0-9a-f]{3970}' "$w/keygen.out" | head -1)"; other_pub=""
[ -n "$pub" ] || { bad "keygen printed no public key"; exit 1; }
# the secret is the key file's 64 bytes as 128 hex characters
export CT_RELEASE_HYBRID_KEY="$(od -An -v -tx1 "$w/key" | tr -d ' \n')"
(cd "$w" && "$agent" release-manifest sign --key-env CT_RELEASE_HYBRID_KEY --version 9.9.9 --out meta/release-manifest.hybrid dist/*) >/dev/null 2>&1 \
  && ok "the pinned signer signs the files of a run" || bad "the signer did not sign"
unset CT_RELEASE_HYBRID_KEY
python3 -I "$ROOT/scripts/ct-release-verify.py" "$w/meta/release-manifest.hybrid" "$w/meta/release-manifest.hybrid.sig" "$pub" \
  && ok "the independent verifier accepts it under the key" || bad "the independent verifier refused the signed manifest"
"$agent" release-manifest keygen "$w/key2" > "$w/keygen2.out" 2>&1; pub2="$(grep -oE '[0-9a-f]{3970}' "$w/keygen2.out" | head -1)"
python3 -I "$ROOT/scripts/ct-release-verify.py" "$w/meta/release-manifest.hybrid" "$w/meta/release-manifest.hybrid.sig" "$pub2" 2>/dev/null \
  && bad "it verified under another key" || ok "and refuses it under another key"
# the workflow's own digest check, taken from release.yml, on the real manifest
awk '/python3 -I - <<.PY.$/ {f=1; next} f && /^ *PY$/ {exit} f' "$WF" | sed 's/^          //' > "$w/check.py"
(cd "$w" && python3 -I check.py) >/dev/null 2>&1 && ok "the workflow's digest/size check passes on it" || bad "the workflow's digest/size check failed on a good manifest"
printf 'tampered\n' > "$w/dist/ct-agent-linux-x86_64"
(cd "$w" && python3 -I check.py) >/dev/null 2>&1 && bad "the digest check passed a changed file" || ok "and fails when a file changed after signing"
[ "$fail" = 0 ] && echo "test-release-workflow: all checks passed"
exit "$fail"
