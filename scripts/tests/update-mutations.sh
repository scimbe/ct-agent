#!/usr/bin/env bash
# The tests of the release installation path, held against broken code: each mutation below
# removes one check from the sources, and the tests named beside it must then FAIL. A test
# that stays green against the broken code proves nothing about the check.
#
#   scripts/tests/update-mutations.sh            # all mutations (several builds: minutes)
#   scripts/tests/update-mutations.sh <name>...  # only these
#
# Works on the checkout in place and restores every file it touched, also when interrupted.
# Exit 0: the unmutated tests are green and every mutation was caught.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 2
export PATH="$HOME/.cargo/bin:$PATH"
SU=native/src/self_update.rs
SW=native/src/self_update/swap.rs
SH=scripts/setup.sh
BACKUP="$(mktemp -d)"
restore() { for f in "$SU" "$SW" "$SH"; do [ -f "$BACKUP/$(basename "$f")" ] && cp "$BACKUP/$(basename "$f")" "$f"; done; }
trap 'restore; rm -rf "$BACKUP"' EXIT
for f in "$SU" "$SW" "$SH"; do cp "$f" "$BACKUP/$(basename "$f")"; done

# mutate <file> <python expression over s that returns the mutated text>
mutate() {
  python3 - "$1" "$2" <<'PY'
import sys
path, expr = sys.argv[1], sys.argv[2]
s = open(path).read()
t = eval(expr)
if t == s:
    sys.exit("mutation did not apply to " + path)
open(path, "w").write(t)
PY
}
lib()  { cargo test --locked -p ct-agent --lib -- "$@" 2>&1 | tail -40; return "${PIPESTATUS[0]}"; }
cli()  { cargo test --locked -p ct-agent --test update_cli -- "$@" 2>&1 | tail -40; return "${PIPESTATUS[0]}"; }
setup() { bash scripts/tests/test-setup-sh-client-only.sh 2>&1 | tail -40; return "${PIPESTATUS[0]}"; }

RESULT=0
ONLY=("$@")
wanted() { [ "${#ONLY[@]}" -eq 0 ] && return 0; local n; for n in "${ONLY[@]}"; do [ "$n" = "$1" ] && return 0; done; return 1; }

# run <name> <what it breaks> <file> <mutation> <test command...>
run() {
  local name=$1 what=$2 file=$3 mutation=$4; shift 4
  wanted "$name" || return 0
  restore
  if ! mutate "$file" "$mutation"; then echo "RED   $name: the mutation does not apply any more"; RESULT=1; return; fi
  if "$@" >"$BACKUP/out.txt" 2>&1; then
    echo "RED   $name ($what): the tests stayed GREEN against the broken code: $*"; RESULT=1
  elif grep -Eq 'error(\[E[0-9]+\])?:|could not compile' "$BACKUP/out.txt" && ! grep -Eq 'test result: FAILED|^FAIL' "$BACKUP/out.txt"; then
    echo "RED   $name ($what): the mutation does not build:"; tail -15 "$BACKUP/out.txt"; RESULT=1
  else
    echo "ok    $name ($what): caught -- $(grep -E 'panicked at|^FAIL' "$BACKUP/out.txt" | head -1 | cut -c1-150)"
  fi
  restore
}

if [ "${#ONLY[@]}" -eq 0 ]; then
  echo "== unmutated: the tests must be green"
  if lib self_update >"$BACKUP/base.txt" 2>&1 && cli >>"$BACKUP/base.txt" 2>&1 && setup >>"$BACKUP/base.txt" 2>&1; then
    echo "ok    unmutated: $(grep -c 'test result: ok' "$BACKUP/base.txt") test binaries green, setup.sh test PASS"
  else
    echo "RED   unmutated tests fail:"; tail -30 "$BACKUP/base.txt"; exit 1
  fi
fi

echo "== mutations: each must turn its tests red"
run signature-lib "the hybrid signature is not verified" "$SU" \
  's.replace("let manifest = crate::wrap::release::verify(text, sig, keys)", "let _ = (sig, keys);\n    let manifest = crate::wrap::release::ReleaseManifest::parse(text)")' \
  lib self_update::tests::hybrid_a_wrong_signature_installs_nothing
run signature-cli "the hybrid signature is not verified" "$SU" \
  's.replace("let manifest = crate::wrap::release::verify(text, sig, keys)", "let _ = (sig, keys);\n    let manifest = crate::wrap::release::ReleaseManifest::parse(text)")' \
  cli a_wrong_signature_installs_nothing
run missing-manifest "a release without the hybrid manifest is accepted" "$SU" \
  's.replace("            if provenance.requires_hybrid() {\n                let hybrid = fetch_hybrid_manifest(client, base_url).await?;", "            let hybrid = fetch_hybrid_manifest(client, base_url).await?;\n            if provenance.requires_hybrid() && hybrid.is_some() {")' \
  lib self_update::tests::hybrid_a_release_without_the_hybrid_manifest_or_for_another_version_installs_nothing
run replayed-version "a hybrid manifest of another version is accepted" "$SU" \
  's.replace("if Some(manifest.version.as_str()) != expected_tag.strip_prefix(\x27v\x27) {", "if false {")' \
  lib self_update::tests::hybrid_a_release_without_the_hybrid_manifest_or_for_another_version_installs_nothing
run digest-manifest "the hybrid manifest\x27s digest is not compared" "$SU" \
  's.replace("if hybrid_digest != digest {", "if false {")' \
  lib self_update::tests::hybrid_a_wrong_digest_installs_nothing
run digest-bytes-lib "the downloaded bytes are not hashed" "$SU" \
  's.replace("        verify_sha256(&body, expected).map_err(|e| format!(\"{url}: {e} -- refusing to install it\"))?;", "        let _ = expected;")' \
  lib self_update::tests::hybrid_a_wrong_digest_installs_nothing
run digest-bytes-cli "the downloaded bytes are not hashed" "$SU" \
  's.replace("        verify_sha256(&body, expected).map_err(|e| format!(\"{url}: {e} -- refusing to install it\"))?;", "        let _ = expected;")' \
  cli a_wrong_digest_installs_nothing
run interrupted-lib "a short download is not noticed (size and digest unchecked)" "$SU" \
  's.replace("        if body.len() as u64 != size {", "        if false {").replace("        verify_sha256(&body, expected).map_err(|e| format!(\"{url}: {e} -- refusing to install it\"))?;", "        let _ = expected;")' \
  lib self_update::tests::hybrid_an_interrupted_download_installs_nothing
run interrupted-cli "a download that breaks off is installed as far as it came" "$SU" \
  's.replace("    while let Some(chunk) = resp.chunk().await.map_err(|e| format!(\"GET {url}: reading body: {e}\"))? {", "    while let Ok(Some(chunk)) = resp.chunk().await {").replace("        if body.len() as u64 != size {", "        if false {").replace("        verify_sha256(&body, expected).map_err(|e| format!(\"{url}: {e} -- refusing to install it\"))?;", "        let _ = expected;")' \
  cli an_interrupted_download_installs_nothing
run rollback-kept-lib "an update does not keep the binary it replaces" "$SW" \
  's.replace("let kept = std::fs::rename(&keep, &previous)", "let kept = std::fs::remove_file(&keep)")' \
  lib self_update::swap::tests
run rollback-kept-cli "an update does not keep the binary it replaces" "$SW" \
  's.replace("let kept = std::fs::rename(&keep, &previous)", "let kept = std::fs::remove_file(&keep)")' \
  cli an_update_installs_the_named_release a_rollback_exchanges
run rollback-empty "a rollback installs an empty file" "$SW" \
  's.replace("if !meta.file_type().is_file() || meta.len() == 0 {", "if false {")' \
  lib self_update::swap::tests::a_rollback_without_a_previous_binary_changes_nothing
run platform-agent "macOS asks for an asset that does not exist" "$SU" \
  's.replace("\"macos\" => \"darwin\",", "\"macos\" => \"macos\",")' \
  lib self_update::tests::asset_name_for_platform
run platform-entry "the asset of another platform is accepted for this one" "$SU" \
  's.replace("let entry = manifest.artifacts.iter().find(|a| a.name == asset_name)", "let entry = manifest.artifacts.first()")' \
  lib self_update::tests::hybrid_the_asset_of_another_platform_is_not_installed
run platform-setup "setup.sh maps arm64 to an asset that does not exist" "$SH" \
  's.replace("aarch64|arm64) arch=aarch64 ;;", "aarch64|arm64) arch=arm64 ;;", 1)' \
  setup
run candidate-as-latest "a candidate counts as newer for the check against the latest release" "$SU" \
  's.replace("(Some(current), Some(candidate)) => candidate.is_stable() && candidate > current,", "(Some(current), Some(candidate)) => candidate > current,")' \
  lib self_update::tests::a_running_candidate_compares_as_a_version self_update::tests::version_is_newer
run channel-draft "a channel installs a draft or a candidate of another line" "$SU" \
  's.replace(".filter(|r| !r.draft && r.tag_name.starts_with(\x27v\x27))", ".filter(|r| r.tag_name.starts_with(\x27v\x27))")' \
  lib self_update::tests::a_channel_picks_its_newest_release
run setup-empty-version "setup.sh takes an empty --version for \"the latest\"" "$SH" \
  's.replace("if [ \"$VERSION_GIVEN\" -eq 1 ]; then", "if [ -n \"$VERSION\" ]; then")' \
  setup
run setup-hybrid-digest "setup.sh does not compare the hybrid manifest\x27s entry" "$SH" \
  's.replace("  grep -qxF \"artifact $expected $size $asset\" \"$tmp/release-manifest.hybrid\" \\\n    || {", "  true \\\n    || {")' \
  setup
run setup-hybrid-signature "setup.sh ignores the result of the hybrid signature check" "$SH" \
  's.replace("    || { warn \"the hybrid release signature does not verify: $(head -1 \"$tmp/hybrid.err\")\"; return 1; }", "    || true")' \
  setup
run isolation-beyond-release "the updater reaches into ct-wrap beyond wrap::release" "$SU" \
  's.replace("crate::wrap::release::decode_public_key(hex)", "crate::wrap::state::unhex(hex.trim()).and_then(|b| HybridPublicKey::decode(&b).ok()).ok_or_else(String::new)")' \
  lib wrap::isolation

restore
if [ "$RESULT" -eq 0 ]; then echo "PASS: every mutation was caught"; else echo "FAIL: see RED lines"; fi
exit "$RESULT"
