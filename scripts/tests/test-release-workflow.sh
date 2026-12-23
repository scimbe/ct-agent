#!/usr/bin/env bash
# The release workflow's refusal to overwrite a published release (R2-3), checked on the text of
# .github/workflows/release.yml -- the workflow itself can only run for a real release, so what
# is asserted here is the shape: `--clobber` appears only for a draft and for the explicit
# replace_assets dispatch, and replace_assets is an input that is off by default.
#
#   scripts/tests/test-release-workflow.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WF="$ROOT/.github/workflows/release.yml"
fail=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; fail=1; }
job() { awk -v j="$1" '$0 ~ "^  "j":$" {f=1; next} f && /^  [a-z][a-z-]*:$/ {exit} f' "$WF"; }

# --- R2-3 ------------------------------------------------------------------------------------
pub="$(job publish | grep -v '^ *#')"
n="$(printf '%s\n' "$pub" | grep -c -- '--clobber')"
# one for the draft, one for replace_assets, one in `gh release download` (a local file)
[ "$n" = 3 ] && ok "--clobber appears three times in publish (draft, replace_assets, a local download)" || bad "--clobber appears $n times in publish"
printf '%s\n' "$pub" | grep -B1 'gh release upload .* --clobber' | grep -qE 'draft|replace_assets|then' && ok "each upload with it sits under a condition" || bad "an unconditional clobber"
grep -q 'replace_assets:' "$WF" && grep -q 'default: false' "$WF" && ok "replace_assets is an explicit input, off by default" || bad "no replace_assets input"
printf '%s\n' "$pub" | awk '/gh release upload "\$RELEASE_TAG" "\$\{R\[@\]\}" \.\/\* --clobber/ {print prev} {prev=$0}' | grep -qE 'draft|\[ "\$\{REPLACE' && ok "the whole-set upload with --clobber is behind the draft / replace_assets conditions" || bad "whole-set clobber upload is not conditional"

[ "$fail" = 0 ] && echo "test-release-workflow: all checks passed"
exit "$fail"
