#!/usr/bin/env bash
# Build the ct-wrap bundle, the reference provider and ct-agent, then run the
# interoperability test (node) and the browser test (Playwright, Chromium) against each
# provider: the reference provider of the shell crate, and the product, `ct-agent expose
# --web` (plus agent.mjs, which tests what only the product has).
#
#   wasm/tests/run.sh [interop|browser|keys|isolation|signout|nav|all]      default: all
#
#   CT_WRAP_PROVIDERS="reference agent"   which providers (default: both)
#   CT_WRAP_AGENT=/path/to/ct-agent       use this binary as the product instead of building one
#   CT_WRAP_BROWSERS="chromium firefox webkit"   browsers for the suites that run in several (default: chromium;
#                                       browser.mjs takes the first, or CT_WRAP_BROWSER)
#
# Needs: the Rust toolchain with wasm32-unknown-unknown, wasm-bindgen (see ../web/build.sh),
# node >= 22, python3, and for the browser test the Chromium of the pinned playwright-core
# (npx playwright-core install chromium; firefox and webkit for CT_WRAP_BROWSERS). The tests use the
# names app.t.localhost, app-keys.t.localhost, evil.t.localhost, app.localhost, app-keys.localhost and
# foreign.localhost: Chromium and Firefox resolve *.localhost themselves, where a resolver does not
# (WebKit on Linux) they must map to 127.0.0.1 (/etc/hosts, docker --add-host). Every process it starts is bound to 127.0.0.1 on a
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

providers=${CT_WRAP_PROVIDERS:-reference agent}
agent=${CT_WRAP_AGENT:-}
case " $providers " in
  *" agent "*)
    if [ -z "$agent" ]; then
      cargo build --manifest-path "$repo/Cargo.toml" -p ct-agent --locked
      agent=$target/debug/ct-agent
    fi
    ;;
esac

cd "$here"
if [ "$what" != interop ] && [ ! -d node_modules/playwright-core ]; then
  npm ci --no-audit --no-fund
fi
status=0
for provider in $providers; do
  case "$provider" in
    reference) unset CT_WRAP_AGENT ;;
    agent) export CT_WRAP_AGENT=$agent ;;
    *) echo "run.sh: unknown provider $provider (reference, agent)" >&2; exit 64 ;;
  esac
  echo "== provider: $provider"
  if [ "$what" = interop ] || [ "$what" = all ]; then
    timeout 600 node --test --test-reporter=spec interop.mjs || status=1
  fi
  if [ "$what" = keys ] || [ "$what" = all ]; then
    timeout 900 node --test --test-reporter=spec keys.mjs || status=1
  fi
  if [ "$provider" = reference ] && { [ "$what" = isolation ] || [ "$what" = all ]; }; then
    # (the oracle for "no access remains" is the reference provider's count of open tunnel sockets)
    timeout 1800 node --test --test-reporter=spec isolation.mjs || status=1
  fi
  if [ "$what" = signout ] || [ "$what" = all ]; then
    timeout 900 node --test --test-reporter=spec signout.mjs || status=1
    timeout 600 node --test --test-reporter=spec hostile.mjs || status=1
  fi
  if [ "$what" = nav ] || [ "$what" = all ]; then
    timeout 600 node --test --test-reporter=spec nav.mjs || status=1
  fi
  if [ "$what" = browser ] || [ "$what" = all ]; then
    timeout 1200 node --test --test-reporter=spec browser.mjs || status=1
    if [ "$provider" = agent ]; then
      timeout 600 node --test --test-reporter=spec agent.mjs || status=1
    fi
  fi
done
exit $status
