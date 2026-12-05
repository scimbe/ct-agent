#!/usr/bin/env bash
# Build the ct-wrap bundle and the reference provider, then run the interoperability test
# (node) and the browser test (Playwright, Chromium) against them.
#
#   wasm/tests/run.sh [interop|browser|all]      default: all
#
# Needs: the Rust toolchain with wasm32-unknown-unknown, wasm-bindgen (see ../web/build.sh),
# node >= 22, python3, and for the browser test the Chromium of the pinned playwright-core
# (npx playwright-core install chromium). Every process it starts is bound to 127.0.0.1 on a
# free port, runs under a timeout and is killed when the test ends.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
what=${1:-all}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CT_WRAP_BUNDLE=${CT_WRAP_BUNDLE:-$work/dist}
"$repo/wasm/web/build.sh" "$CT_WRAP_BUNDLE"

target=${CARGO_TARGET_DIR:-$repo/target}
cargo build --manifest-path "$repo/Cargo.toml" -p ct-wrap-shell --example reference_provider --locked
export CT_WRAP_PROVIDER=$target/debug/examples/reference_provider

cd "$here"
if [ "$what" != interop ] && [ ! -d node_modules/playwright-core ]; then
  npm ci --no-audit --no-fund
fi
status=0
if [ "$what" = interop ] || [ "$what" = all ]; then
  timeout 600 node --test --test-reporter=spec interop.mjs || status=1
fi
if [ "$what" = browser ] || [ "$what" = all ]; then
  timeout 1200 node --test --test-reporter=spec browser.mjs || status=1
fi
exit $status
