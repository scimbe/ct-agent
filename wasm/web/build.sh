#!/usr/bin/env bash
# Build the ct-wrap browser bundle: the wasm module, its glue and the SDK, the key origin's page
# and script (the door) and its service worker (the engine: ke.js holds the glue and the SDK too), the
# application's page, relay, service worker and shell, with a manifest of SHA-256 hashes and SRI
# values. (The application's host delivers index.html, shell.js, shell.css, relay.js and sw.js; the key
# origin delivers k.html, k.js, ke.js, the wasm module and shell.css: docs/wrap-key-origin.md.)
#
#   wasm/web/build.sh [OUT_DIR]        default OUT_DIR: wasm/dist
#
# The output is a function of the sources, Cargo.lock, the Rust toolchain
# (rust-toolchain.toml) and the wasm-bindgen CLI version below, and of nothing else: not of
# the directory the repository is checked out in, the user, or the time. `--check` builds a
# second time from a copy in another directory and compares.
#
#   wasm/web/build.sh --check [OUT_DIR]
set -euo pipefail

WASM_BINDGEN_VERSION=0.2.127

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)

check=0
if [ "${1:-}" = "--check" ]; then
  check=1
  shift
fi
out=${1:-$repo/wasm/dist}

need() { command -v "$1" >/dev/null 2>&1 || { echo "build.sh: $1 not found" >&2; exit 1; }; }
need cargo; need wasm-bindgen; need sha256sum; need openssl; need base64
have=$(wasm-bindgen --version | awk '{print $2}')
if [ "$have" != "$WASM_BINDGEN_VERSION" ]; then
  echo "build.sh: wasm-bindgen $have found, $WASM_BINDGEN_VERSION required (it must match Cargo.lock)" >&2
  exit 1
fi
locked=$(awk '/^name = "wasm-bindgen"$/ {getline; gsub(/[^0-9.]/, "", $3); print $3; exit}' "$repo/Cargo.lock")
if [ "$locked" != "$WASM_BINDGEN_VERSION" ]; then
  echo "build.sh: Cargo.lock has wasm-bindgen $locked, this script expects $WASM_BINDGEN_VERSION" >&2
  exit 1
fi

sha() { sha256sum "$1" | cut -d' ' -f1; }
# base64 without line breaks, portable (GNU and BSD base64 differ in the flag for it)
sri() { printf 'sha384-%s' "$(openssl dgst -sha384 -binary "$1" | base64 | tr -d '\n')"; }
size() { wc -c < "$1" | tr -d ' '; }

build_into() {
  local src=$1 dst=$2 target=$3
  local cargo_home=${CARGO_HOME:-$HOME/.cargo}
  # No path of this machine in the binary: panic locations and the like name the remapped
  # roots. RUSTFLAGS is set here and only here, so an ambient value cannot change the bytes.
  RUSTFLAGS="--remap-path-prefix=$src=/ct-agent --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$HOME=/home" \
  CARGO_TARGET_DIR=$target SOURCE_DATE_EPOCH=0 \
    cargo build --manifest-path "$src/Cargo.toml" -p ct-agent-wasm --features ct-wrap \
      --release --target wasm32-unknown-unknown --locked

  local work
  work=$(mktemp -d)
  trap "rm -rf '$work'" RETURN
  wasm-bindgen --target no-modules --no-typescript --out-dir "$work" --out-name ct-wrap-wasm \
    "$target/wasm32-unknown-unknown/release/ct_agent_wasm.wasm"

  rm -rf "$dst"
  mkdir -p "$dst"
  cp "$work/ct-wrap-wasm_bg.wasm" "$dst/ct-wrap.wasm"
  cp "$work/ct-wrap-wasm.js" "$dst/ct-wrap-wasm.js"
  cp "$src/wasm/web/sdk.js" "$dst/ct-wrap.js"
  cp "$src/wasm/web/shell.css" "$dst/shell.css"
  rm -rf "$work"

  # The build id names the inputs of everything generated below.
  local build
  build=$( {
    for f in ct-wrap.wasm ct-wrap-wasm.js ct-wrap.js shell.css; do printf '%s %s\n' "$f" "$(sha "$dst/$f")"; done
    for f in sw.js shell.js relay.js index.html k.html k.js ke.js VERSION; do printf 'src/%s %s\n' "$f" "$(sha "$src/wasm/web/$f")"; done
  } | sha256sum | cut -d' ' -f1)
  local wasm_sha
  wasm_sha=$(sha "$dst/ct-wrap.wasm")
  # The version is a counter someone raises on purpose (wasm/web/VERSION). It is signed with
  # the manifest, and a browser refuses a signed version below the highest it has verified.
  local version
  version=$(tr -d ' \n' < "$src/wasm/web/VERSION")
  case "$version" in
    ''|*[!0-9]*|0*) echo "build.sh: wasm/web/VERSION must be a positive integer, got '$version'" >&2; exit 1 ;;
  esac

  # The service worker is one file: a worker cannot check a script it imports before it runs.
  # It holds no key and runs no engine: no wasm glue, no SDK.
  {
    printf 'self.CT_WRAP_BUILD = {"build":"%s","version":%s};\n' "$build" "$version"
    cat "$src/wasm/web/sw.js"
  } > "$dst/sw.js"
  cp "$src/wasm/web/relay.js" "$dst/relay.js"
  {
    printf 'window.CT_WRAP_BUILD = {"build":"%s","version":%s,"swSha256":"%s"};\n' "$build" "$version" "$(sha "$dst/sw.js")"
    cat "$src/wasm/web/shell.js"
  } > "$dst/shell.js"
  # The key origin's service worker: the engine (keys, jar, tunnel socket), in one file with the wasm glue and
  # the SDK, because a worker cannot check a script it imports before it runs. It names the wasm module by hash.
  {
    printf 'self.CT_WRAP_BUILD = {"build":"%s","version":%s,"wasmSha256":"%s"};\n' "$build" "$version" "$wasm_sha"
    cat "$dst/ct-wrap-wasm.js"; printf '\n'; cat "$dst/ct-wrap.js"; printf '\n'
    cat "$src/wasm/web/ke.js"
  } > "$dst/ke.js"
  # The key origin's page script: the door the application's pages talk to. It holds nothing, and names the
  # engine by hash before it starts it.
  {
    printf 'window.CT_WRAP_BUILD = {"build":"%s","version":%s,"keSha256":"%s"};\n' "$build" "$version" "$(sha "$dst/ke.js")"
    cat "$src/wasm/web/k.js"
  } > "$dst/k.js"

  local page name
  for name in index.html k.html; do
    page=$(cat "$src/wasm/web/$name")
    for f in shell.css k.js relay.js shell.js; do
      page=${page//"@SRI:$f@"/$(sri "$dst/$f")}
    done
    if printf '%s' "$page" | grep -q '@SRI:'; then
      echo "build.sh: $name names a file this script does not build" >&2
      exit 1
    fi
    printf '%s\n' "$page" > "$dst/$name"
  done

  type_of() {
    case "$1" in
      *.html) echo 'text/html; charset=utf-8' ;;
      *.js) echo 'text/javascript; charset=utf-8' ;;
      *.css) echo 'text/css; charset=utf-8' ;;
      *.wasm) echo 'application/wasm' ;;
    esac
  }
  {
    printf '{\n  "v": 1,\n  "build": "%s",\n  "version": %s,\n  "files": {\n' "$build" "$version"
    local first=1
    for f in ct-wrap-wasm.js ct-wrap.js ct-wrap.wasm index.html k.html k.js ke.js relay.js shell.css shell.js sw.js; do
      [ $first = 1 ] || printf ',\n'
      first=0
      printf '    "%s": {"sha256": "%s", "sri": "%s", "bytes": %s, "type": "%s"}' \
        "$f" "$(sha "$dst/$f")" "$(sri "$dst/$f")" "$(size "$dst/$f")" "$(type_of "$f")"
    done
    printf '\n  }\n}\n'
  } > "$dst/manifest.json"
}

build_into "$repo" "$out" "${CARGO_TARGET_DIR:-$repo/target}"
echo "bundle:   $out"
echo "build:    $(sed -n 's/.*"build": "\([0-9a-f]*\)".*/\1/p' "$out/manifest.json")"
echo "manifest: $(sha "$out/manifest.json")"

if [ $check = 1 ]; then
  # A second build from a copy of the tracked sources, in another directory with its own
  # target directory. Equal manifests mean every file is equal: the manifest lists each hash.
  again=$(mktemp -d)
  trap 'rm -rf "$again"' EXIT
  mkdir -p "$again/elsewhere/deeper"
  (cd "$repo" && git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf - 2>/dev/null) | tar -xf - -C "$again/elsewhere/deeper"
  build_into "$again/elsewhere/deeper" "$again/out" "$again/target" >/dev/null
  if cmp -s "$out/manifest.json" "$again/out/manifest.json"; then
    echo "reproducible: second build in $again/elsewhere/deeper has the same manifest"
  else
    echo "build.sh: NOT reproducible" >&2
    diff "$out/manifest.json" "$again/out/manifest.json" >&2 || true
    exit 1
  fi
fi
