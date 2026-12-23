#!/usr/bin/env bash
# ct-agent guided setup (Linux/macOS) — a richer, optional alternative to the
# portal's thin curl-pipe-sh one-liner (CADS-Tunnel's /install.sh). Checks your
# environment, walks you through a .env file, optionally grabs a starter
# template, installs + onboards the agent (directly on this host, or as a
# Docker container), then reports your tunnel's certificate tier (Rot/Gelb/
# Grün) and the commands you need to stop/reset it or go from Gelb to Grün.
#
#   ./scripts/setup.sh                  # direct-host install (asks to confirm)
#   ./scripts/setup.sh --docker         # run as a Docker container instead
#   ./scripts/setup.sh --yes            # skip the sandbox-warning confirmation
#   ./scripts/setup.sh --template       # also fetch the starter site template
#   ./scripts/setup.sh --green          # push straight through to Grün (own cert)
#   ./scripts/setup.sh --client-only    # just install the binary (ssh/ssh-config/login/channel)
#   ./scripts/setup.sh --help
#
# Env overrides: CT_RELEASE_BASE (default: this repo's GitHub releases), NO_COLOR.
set -euo pipefail

# --- pretty output (matches CADS-Tunnel's scripts/install.sh convention) ------
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_B="\033[1m"; C_G="\033[32m"; C_Y="\033[33m"; C_R="\033[31m"; C_0="\033[0m"
else
  C_B=""; C_G=""; C_Y=""; C_R=""; C_0=""
fi
log()  { printf "${C_B}==>${C_0} %s\n" "$*"; }
ok()   { printf "${C_G}  ✓${C_0} %s\n" "$*"; }
warn() { printf "${C_Y}  !${C_0} %s\n" "$*" >&2; }
die()  { printf "${C_R}error:${C_0} %s\n" "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
ct-agent guided setup (Linux/macOS) — a richer, optional alternative to the
portal's thin curl-pipe-sh one-liner (CADS-Tunnel's /install.sh). Checks your
environment, walks you through a .env file, optionally grabs a starter
template, installs + onboards the agent (directly on this host, or as a
Docker container), then reports your tunnel's certificate tier (Rot/Gelb/
Grün) and the commands you need to stop/reset it or go from Gelb to Grün.

  ./scripts/setup.sh                  # direct-host install (asks to confirm)
  ./scripts/setup.sh --docker         # run as a Docker container instead
  ./scripts/setup.sh --yes            # skip the sandbox-warning confirmation
  ./scripts/setup.sh --template       # also fetch the starter site template
  ./scripts/setup.sh --green          # push straight through to Grün (own cert)
  ./scripts/setup.sh --client-only    # just install the binary (ssh/ssh-config/login/channel)
  ./scripts/setup.sh --help

Piped: curl -fsSL .../setup.sh | bash -s -- --client-only

Env overrides: CT_RELEASE_BASE (default: this repo's GitHub releases), NO_COLOR.
USAGE
  exit "${1:-0}"
}

RELEASE_BASE="${CT_RELEASE_BASE:-https://github.com/scimbe/ct-agent/releases/latest/download}"
# The release signing key(s) (hex ed25519, space-separated during a rotation) -- the same key
# native/src/self_update.rs pins, so the first install is held to what `ct-agent update` is.
RELEASE_PUBKEYS="${CT_AGENT_RELEASE_PUBKEY:-73706122db4e9186743ab3aabdf55d80ecf7f08ddc6c5243c9887f7d9bcc9a78}"
MODE="direct"
ASSUME_YES=0
WANT_TEMPLATE=0
WANT_GREEN=0
CLIENT_ONLY=0
STATE_DIR="${CT_AGENT_STATE_DIR:-./.ct-agent-state}"
PID_FILE="./ct-agent.pid"

while [ $# -gt 0 ]; do
  case "$1" in
    --docker)   MODE="docker" ;;
    --yes)      ASSUME_YES=1 ;;
    --template) WANT_TEMPLATE=1 ;;
    --green)    WANT_GREEN=1 ;;
    --client-only) CLIENT_ONLY=1 ;;
    -h|--help)  usage 0 ;;
    *)          die "unknown argument: $1 (try --help)" ;;
  esac
  shift
done

if [ "$CLIENT_ONLY" -eq 1 ] && { [ "$MODE" = "docker" ] || [ "$WANT_TEMPLATE" -eq 1 ] || [ "$WANT_GREEN" -eq 1 ]; }; then
  die "--client-only installs just the CLI binary; it can't be combined with --docker/--template/--green"
fi

# --- 1. environment check ------------------------------------------------------
os=""
arch=""
detect_env() {
  log "checking your environment"
  local u_os u_arch
  u_os=$(uname -s | tr '[:upper:]' '[:lower:]')
  u_arch=$(uname -m)
  case "$u_os" in
    linux|darwin) os="$u_os" ;;
    *) die "unsupported OS '$u_os' — this script covers Linux/macOS only (see scripts/setup.ps1 for Windows)" ;;
  esac
  case "$u_arch" in
    x86_64|amd64)  arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    i686|i386)     arch=i686 ;;
    *) die "unsupported architecture '$u_arch'" ;;
  esac
  ok "OS/arch: ${os}/${arch}"

  command -v curl >/dev/null 2>&1 || die "curl is required but not found — install it and re-run"
  ok "curl present"

  if [ "$MODE" = "docker" ]; then
    command -v docker >/dev/null 2>&1 || die "docker not found — install it from https://docs.docker.com/get-docker/ and re-run with --docker"
    ok "docker present"
  fi

  if [ "$WANT_TEMPLATE" -eq 1 ]; then
    # maybe_install_template unconditionally shells out to unzip -- found live
    # (this host has curl but no unzip) that without this check it fails with a
    # raw "unzip: command not found" instead of this script's own clear,
    # actionable die messages.
    command -v unzip >/dev/null 2>&1 || die "unzip is required for --template but not found — install it and re-run"
    ok "unzip present"
  fi
}

# --- 2. mode select + sandbox warning ------------------------------------------
confirm_mode() {
  if [ "$MODE" = "docker" ]; then
    log "mode: Docker container (recommended isolation)"
    return
  fi
  log "mode: direct install on this host"
  warn "ct-agent is a network-facing process that will run directly on this machine."
  warn "It's designed to run inside an isolated environment (a VM, a container, or a"
  warn "dedicated host) — not on a machine holding data/credentials you wouldn't want"
  warn "reachable if this agent were ever compromised. Prefer --docker if unsure."
  if [ "$ASSUME_YES" -eq 1 ]; then
    ok "proceeding (--yes)"
    return
  fi
  if [ ! -t 0 ]; then
    die "not an interactive terminal — pass --yes to confirm direct-host install non-interactively"
  fi
  printf "Continue with a direct-host install? [y/N] "
  read -r reply
  case "$reply" in
    y|Y|yes|YES) ok "confirmed" ;;
    *) die "aborted" ;;
  esac
}

# --- 3. .env handling -----------------------------------------------------------
write_env_template() {
  cat > .env.example <<'EOF'
# ct-agent tunnel config -- get these values from your tunnel's page on
# the portal (Install button), then re-run ./scripts/setup.sh.
#
# Preferred: a single short-lived bootstrap token (never touches disk/history
# beyond this file); the script redeems it for real credentials server-side.
CT_BOOTSTRAP=

# Alternative to CT_BOOTSTRAP: the two tokens it would have redeemed into.
#CT_AGENT_JOIN_TOKEN=
#CT_AGENT_TOKEN=

# Your control plane (the portal's own URL).
CT_AGENT_CP_URL=https://bunsenbrenner.org

# The hostname the portal assigned (or you configured) for this tunnel.
CT_AGENT_HOSTNAME=

# Where your own site/service is actually running, and how ct-agent should
# forward to it. tcp+host:port for a plain backend; while your tunnel is
# Gelb, this origin must serve PLAIN HTTP (not TLS) -- see the Gelb->Gruen
# note this script prints after onboarding.
CT_AGENT_ORIGIN=127.0.0.1:8080
CT_AGENT_ORIGIN_PROTO=tcp
EOF
}

ensure_env() {
  log "checking for .env"
  if [ -f .env ]; then
    ok ".env found"
    set -a
    # shellcheck disable=SC1091
    . ./.env
    set +a
  elif [ -n "${CT_BOOTSTRAP:-}" ] || { [ -n "${CT_AGENT_JOIN_TOKEN:-}" ] && [ -n "${CT_AGENT_TOKEN:-}" ]; }; then
    # Real gap found live (help.bunsenbrenner.org sandbox-instructions work): a
    # genuine one-liner (CT_BOOTSTRAP=... curl ... | sh, matching the portal's
    # own rendered command in installer.rs's install_one_liner_bootstrap) could
    # never actually complete non-interactively -- this gate unconditionally
    # demanded a real .env FILE on disk even when the one secret that actually
    # matters was already sitting right there in the process environment.
    # Every other required var (CT_AGENT_CP_URL/CT_AGENT_HOSTNAME/CT_AGENT_ORIGIN)
    # is still validated by the `missing` check below regardless of source.
    ok "no .env file, but a real bootstrap/join token is already set in the environment — proceeding without one"
  else
    warn ".env not found in $(pwd)"
    write_env_template
    warn "wrote .env.example — copy it to .env, fill in the values from your portal"
    warn "tunnel page, then re-run this script. Stopping here."
    exit 1
  fi

  if [ -n "${CT_BOOTSTRAP:-}" ]; then
    log "redeeming CT_BOOTSTRAP server-side"
    : "${CT_AGENT_CP_URL:?set CT_AGENT_CP_URL in .env}"
    # ct-agent#367: same token-alphabet check quickstart.sh's redeem() already does --
    # a stray quote/space/newline from a bad paste would otherwise reach the JSON body
    # verbatim and produce a malformed request (and a misleading "expired/already used"
    # error) instead of a clear local message.
    case "$CT_BOOTSTRAP" in *[!A-Za-z0-9._~-]*) die "CT_BOOTSTRAP holds characters a token never has — copy it again from the Install page" ;; esac
    local resp bundle
    # Body on stdin (printf is a builtin): as a --data argument the token would be
    # readable by any local user via ps / /proc/<pid>/cmdline while curl runs.
    # ct-agent#367: no -L / --max-redirs 0 -- with -L, a 307/308 response re-sends this
    # body, bootstrap token included, to whatever host the redirect names. quickstart.sh's
    # redeem() already runs this call the same way.
    resp=$(printf '{"token":"%s"}' "$CT_BOOTSTRAP" | curl -fsS --max-redirs 0 -X POST -H 'content-type: application/json' \
      --data-binary @- "${CT_AGENT_CP_URL%/}/bootstrap/redeem") \
      || die "bootstrap redeem failed — the token may be expired/already used"
    bundle=$(printf '%s' "$resp" | sed -n 's/.*"secret"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    CT_AGENT_JOIN_TOKEN=$(printf '%s' "$bundle" | sed -n 's/.*CT_JOIN_TOKEN=\([^;"]*\).*/\1/p')
    CT_AGENT_TOKEN=$(printf '%s' "$bundle" | sed -n 's/.*CT_AGENT_TOKEN=\([^;"]*\).*/\1/p')
    # ct-agent#367: the redeemed tokens were exported without any validation. Same
    # alphabet check as quickstart.sh's RE_TOKEN, so a malformed or empty response is
    # caught here instead of surfacing later as a confusing agent error.
    case "$CT_AGENT_JOIN_TOKEN" in ""|*[!A-Za-z0-9._~+/=-]*) die "the control plane returned a token with unexpected characters — nothing was written" ;; esac
    case "$CT_AGENT_TOKEN" in ""|*[!A-Za-z0-9._~+/=-]*) die "the control plane returned a token with unexpected characters — nothing was written" ;; esac
    export CT_AGENT_JOIN_TOKEN CT_AGENT_TOKEN
    ok "bootstrap redeemed"
    # ct-agent#346: CT_BOOTSTRAP is single-use. Leaving a spent one in .env made
    # every later run (a reboot, a retry after a failed download, --green) die
    # at the redeem step above with a misleading "expired/already used" error.
    # Replace it with the tokens it just redeemed into, so a re-run against this
    # same .env reads real, reusable credentials instead of re-spending nothing.
    if [ -f .env ]; then
      local env_tmp=.env.new
      grep -v '^CT_BOOTSTRAP=' .env > "$env_tmp" || true
      {
        printf 'CT_AGENT_JOIN_TOKEN=%s\n' "$CT_AGENT_JOIN_TOKEN"
        printf 'CT_AGENT_TOKEN=%s\n' "$CT_AGENT_TOKEN"
      } >> "$env_tmp"
      chmod 600 "$env_tmp"
      mv -f "$env_tmp" .env
    fi
  fi

  local missing=()
  for v in CT_AGENT_CP_URL CT_AGENT_HOSTNAME CT_AGENT_ORIGIN; do
    [ -n "${!v:-}" ] || missing+=("$v")
  done
  [ -n "${CT_AGENT_JOIN_TOKEN:-}" ] || missing+=("CT_AGENT_JOIN_TOKEN (or CT_BOOTSTRAP)")
  [ -n "${CT_AGENT_TOKEN:-}" ] || missing+=("CT_AGENT_TOKEN (or CT_BOOTSTRAP)")
  if [ "${#missing[@]}" -gt 0 ]; then
    warn "missing/blank in .env: ${missing[*]}"
    die "fill these in and re-run"
  fi
  ok "required variables present"

  # Deployment-wide defaults ct-agent needs but a customer wouldn't usually set
  # by hand -- mirrors CADS-Tunnel's own /install.sh (installer.rs). Missing
  # CT_AGENT_EDGE_CERT_URL in particular makes the agent hang forever, not just
  # error, so this is defaulted rather than left optional.
  : "${CT_AGENT_MODE:=browser}"
  : "${CT_AGENT_EDGE_CERT_URL:=$CT_AGENT_CP_URL}"
  # ct-agent itself defaults CT_AGENT_ORIGIN_PROTO to tcp when unset (config.rs) --
  # this was wrongly required above (pre-dating this default in the .env template),
  # breaking any .env written before this var existed. Match the binary's own default
  # instead of hard-requiring it. Found live: a customer with an older .env (no
  # CT_AGENT_ORIGIN_PROTO line at all) hit "missing/blank in .env" for a value the
  # agent would have happily defaulted itself.
  : "${CT_AGENT_ORIGIN_PROTO:=tcp}"
  # A fresh CT_AGENT_ID every run would break restore: ct-agent's onboard_or_restore
  # only reuses persisted identity/tenant when CT_AGENT_ID matches the "agent" file
  # written at onboard time (src/onboard.rs's OnboardedAgent::restore) -- otherwise
  # it silently falls through to re-onboarding with the (already single-use-spent)
  # join token and the background process dies on a 409, right after this script's
  # own "already onboarded, skipping onboard" line claimed success. Found live: a
  # second run against existing state crashed the backgrounded agent this way.
  if [ -z "${CT_AGENT_ID:-}" ] && [ -f "$STATE_DIR/agent" ]; then
    CT_AGENT_ID="$(cat "$STATE_DIR/agent")"
  fi
  : "${CT_AGENT_ID:=agent-$(date +%s)-$$}"
  # ct-agent defaults this to /shared/capability.bin -- a path from CADS-Tunnel's
  # own docker-compose shared volume that doesn't exist on a customer's machine.
  # Without overriding it, onboarding fails (ENOENT) right after fetching the
  # edge cert.
  : "${CT_AGENT_CAPABILITY_OUT:=$STATE_DIR/capability.bin}"
  : "${CT_AGENT_EDGE:=}"
  if [ -z "$CT_AGENT_EDGE" ]; then
    # /network-info returns just the port ({"mesh_edge_port":4433,...}), not a
    # host:port string -- the host is the same one CT_AGENT_CP_URL points at.
    local ni edge_host edge_port
    ni=$(curl -fsSL "${CT_AGENT_CP_URL%/}/network-info" 2>/dev/null || true)
    edge_port=$(printf '%s' "$ni" | sed -n 's/.*"mesh_edge_port"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p')
    edge_host=$(printf '%s' "$CT_AGENT_CP_URL" | sed -E 's#^[a-zA-Z]+://##; s#[:/].*##')
    [ -n "$edge_port" ] && [ -n "$edge_host" ] && CT_AGENT_EDGE="${edge_host}:${edge_port}"
    [ -n "$CT_AGENT_EDGE" ] || die "could not determine CT_AGENT_EDGE automatically — set it in .env (host:port of the mesh edge)"
  fi
  # ct-agent reads/writes its bound-identity state here but doesn't create the
  # directory itself -- onboarding fails (ENOENT) on a fresh checkout otherwise.
  mkdir -p "$STATE_DIR"
  export CT_AGENT_MODE CT_AGENT_EDGE_CERT_URL CT_AGENT_ID CT_AGENT_EDGE CT_AGENT_CAPABILITY_OUT \
    CT_AGENT_ORIGIN_PROTO CT_AGENT_STATE_DIR="$STATE_DIR"
}

# --- 4. optional template -------------------------------------------------------
maybe_install_template() {
  [ "$WANT_TEMPLATE" -eq 1 ] || return 0
  log "fetching the starter site template"
  local tmp
  tmp="$(mktemp -d)" || { warn "could not create a temporary directory -- skipping the template"; return 0; }
  # No hash pin on purpose: a self-hosted control plane serves its own template, so there is no
  # single digest to compare with. The archive is treated as untrusted instead (unpack_template).
  if curl -fsSL "${CT_AGENT_CP_URL%/}/downloads/hello-world-pipeline.zip" -o "$tmp/template.zip"; then
    unpack_template "$tmp/template.zip" template || warn "template not installed"
  else
    warn "template download failed — skipping"
  fi
  rm -rf "$tmp"
  return 0
}

# Unpack the starter template archive $1 into the directory $2 without trusting it:
#  * it is listed first, and refused if any entry has an absolute or drive path, a backslash, a
#    `..` component, a control character, or is a symlink;
#  * it is extracted into a fresh private temp directory, never straight into $2;
#  * only regular files are then moved into $2, and a file that already exists there with
#    different content is kept, not overwritten (a warning names it).
unpack_template() {
  local zip="$1" dest="$2" stage names name listing rel target d
  local placed=0 kept=0 ok
  command -v unzip >/dev/null 2>&1 || { warn "unzip is required to unpack the template"; return 1; }
  names="$(LC_ALL=C unzip -Z1 "$zip" 2>/dev/null)" || { warn "the template is not a readable zip archive"; return 1; }
  while IFS= read -r name; do
    [ -n "$name" ] || continue
    case "$name" in
      /*|[A-Za-z]:*|*\\*|..|../*|*/../*|*/..) warn "the template has an unsafe entry name ($name) -- refusing it"; return 1 ;;
    esac
    case "$name" in *[[:cntrl:]]*) warn "the template has an entry name with control characters -- refusing it"; return 1 ;; esac
  done <<<"$names"
  listing="$(LC_ALL=C unzip -Z "$zip" 2>/dev/null)" || { warn "the template is not a readable zip archive"; return 1; }
  if grep -Eq '^l[-rwxsStT]{9}[[:space:]]' <<<"$listing"; then
    warn "the template contains a symlink -- refusing it"; return 1
  fi
  stage="$(mktemp -d)" || return 1
  if ! unzip -q -d "$stage" "$zip" >/dev/null 2>&1; then
    rm -rf "$stage"; warn "the template could not be unpacked"; return 1
  fi
  # Whatever the archive said, only plain files and directories may have come out of it.
  if [ -n "$(find "$stage" ! -type f ! -type d -print -quit)" ]; then
    rm -rf "$stage"; warn "the template unpacked to something other than plain files -- refusing it"; return 1
  fi
  if [ -L "$dest" ]; then rm -rf "$stage"; warn "$dest is a symlink -- refusing to unpack into it"; return 1; fi
  mkdir -p "$dest" || { rm -rf "$stage"; return 1; }
  while IFS= read -r -d '' rel; do
    rel="${rel#./}"
    target="$dest/$rel"
    # No directory on the way to the target may be a symlink (one that was already in $dest).
    ok=1; d="$(dirname "$rel")"
    while [ "$d" != "." ] && [ "$d" != "/" ]; do
      [ -L "$dest/$d" ] && ok=0
      d="$(dirname "$d")"
    done
    if [ "$ok" -eq 0 ] || [ -L "$target" ]; then warn "kept $target (a symlink is in the way)"; kept=$((kept + 1)); continue; fi
    if [ -e "$target" ]; then
      if cmp -s "$stage/$rel" "$target"; then continue; fi
      warn "kept your existing $target (the template's version was not written)"; kept=$((kept + 1)); continue
    fi
    mkdir -p "$(dirname "$target")" && mv "$stage/$rel" "$target" && placed=$((placed + 1))
  done < <(cd "$stage" && find . -type f -print0)
  rm -rf "$stage"
  ok "template unpacked into ./$dest ($placed files written, $kept kept as they were)"
}

# --- 5. install + onboard -------------------------------------------------------
download_binary() {
  local asset="ct-agent-${os}-${arch}"
  local url="${RELEASE_BASE%/}/${asset}"
  log "downloading $asset"
  curl -fsSL "$url" -o ./ct-agent.download -w '' || { rm -f ./ct-agent.download; die "download failed: $url"; }
  verify_release_asset ./ct-agent.download "$asset" || { rm -f ./ct-agent.download; die "refusing to install $asset"; }
  chmod +x ./ct-agent.download
  mv -f ./ct-agent.download ./ct-agent
  ok "ct-agent binary ready"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# Check a downloaded release asset before it is installed, like `ct-agent update` does:
#  1. it must hash to its published <asset>.sha256 (always);
#  2. the signed release-manifest.json must verify against the pinned release key and list the
#     same digest for this asset. Needs OpenSSL >= 3 (ed25519 `pkeyutl -rawin`); without it the
#     signature is skipped with a warning. CT_AGENT_UPDATE_SKIP_VERIFY=1 skips step 2 on purpose.
verify_release_asset() {
  local tmp
  tmp="$(mktemp -d)" || return 1
  if verify_release_asset_in "$tmp" "$@"; then rm -rf "$tmp"; return 0; fi
  rm -rf "$tmp"
  return 1
}

verify_release_asset_in() {
  local tmp="$1" file="$2" asset="$3" base="${RELEASE_BASE%/}" expected actual
  curl -fsSL "$base/$asset.sha256" -o "$tmp/sum" || { warn "no $asset.sha256 at $base"; return 1; }
  expected="$(tr -d '\r' < "$tmp/sum" | awk 'NF { print tolower($1); exit }')"
  case "$expected" in
    *[!0-9a-f]*|"") warn "$asset.sha256 holds no SHA-256 digest"; return 1 ;;
  esac
  [ "${#expected}" -eq 64 ] || { warn "$asset.sha256 holds no SHA-256 digest"; return 1; }
  actual="$(sha256_of "$file")"
  [ "$actual" = "$expected" ] || { warn "$asset does not match its .sha256 (got $actual)"; return 1; }
  ok "checksum verified"

  case "${CT_AGENT_UPDATE_SKIP_VERIFY:-}" in
    1|true|yes|on) warn "CT_AGENT_UPDATE_SKIP_VERIFY is set: release signature NOT verified"; return 0 ;;
  esac
  if ! command -v openssl >/dev/null 2>&1 || ! openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'; then
    warn "OpenSSL >= 3 not found: the release signature was NOT verified (checksum only)"
    return 0
  fi
  curl -fsSL "$base/release-manifest.json" -o "$tmp/manifest" \
    || { warn "the release publishes no release-manifest.json"; return 1; }
  curl -fsSL "$base/release-manifest.sig" -o "$tmp/sig.b64" \
    || { warn "the release publishes no release-manifest.sig"; return 1; }
  openssl base64 -d -A -in "$tmp/sig.b64" -out "$tmp/sig" 2>/dev/null \
    || { warn "release-manifest.sig is not base64"; return 1; }
  local key verified=0
  for key in $RELEASE_PUBKEYS; do
    case "$key" in *[!0-9a-fA-F]*) continue ;; esac
    [ "${#key}" -eq 64 ] || continue
    # SubjectPublicKeyInfo for a raw ed25519 key: the fixed 12-byte DER prefix, then the key.
    printf "$(printf '302a300506032b6570032100%s' "$key" | sed 's/../\\x&/g')" > "$tmp/pub.der"
    openssl pkey -pubin -inform DER -in "$tmp/pub.der" -out "$tmp/pub.pem" 2>/dev/null || continue
    if openssl pkeyutl -verify -pubin -inkey "$tmp/pub.pem" -rawin -in "$tmp/manifest" \
         -sigfile "$tmp/sig" >/dev/null 2>&1; then
      verified=1
      break
    fi
  done
  [ "$verified" -eq 1 ] || { warn "release-manifest.json does not verify against the pinned release key"; return 1; }
  grep -qF "\"$asset\":\"$expected\"" "$tmp/manifest" \
    || { warn "the signed release-manifest.json does not list $asset with this digest"; return 1; }
  ok "release signature verified"
}

install_direct() {
  # ct-agent#341: a re-run that doesn't stop an already-running agent starts a
  # second process under the same identity, overwriting $PID_FILE and
  # truncating ct-agent.log out from under the first one -- which then keeps
  # running, orphaned, holding the tunnel credentials, with nothing left able
  # to find and stop it via $PID_FILE.
  if [ -f "$PID_FILE" ]; then
    old_pid="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
      log "stopping the previous ct-agent (pid $old_pid) before starting a new one"
      kill "$old_pid" 2>/dev/null || true
      sleep 1
      kill -0 "$old_pid" 2>/dev/null && kill -9 "$old_pid" 2>/dev/null || true
    fi
    rm -f "$PID_FILE"
  fi

  download_binary

  local fresh=1
  if [ -d "$STATE_DIR" ] && [ -n "$(ls -A "$STATE_DIR" 2>/dev/null || true)" ]; then
    ok "existing state in $STATE_DIR — restoring bound identity"
    fresh=0
  fi

  # `ct-agent onboard` (and the bare invocation with CT_AGENT_JOIN_TOKEN set --
  # they're the same code path) never returns: once onboarding succeeds it
  # falls straight into serving, forever, in the foreground. A prior version
  # of this script called `./ct-agent onboard` synchronously before
  # backgrounding a separate serve process -- on a genuinely fresh install
  # that just hung forever, since onboard never gets to the point of
  # returning. Found live. Fix: always background it up front, then on a
  # fresh install confirm onboarding actually completed by watching for its
  # persisted state file rather than waiting on the process to exit.
  log "starting ct-agent in the background"
  nohup ./ct-agent >./ct-agent.log 2>&1 &
  echo $! > "$PID_FILE"

  sleep 1
  kill -0 "$(cat "$PID_FILE")" 2>/dev/null || die "ct-agent exited immediately — see ./ct-agent.log for details"

  if [ "$fresh" -eq 1 ]; then
    log "onboarding (this reads CT_AGENT_JOIN_TOKEN/CT_AGENT_TOKEN from the environment, never the command line)"
    local deadline=$((SECONDS + 45))
    while [ "$SECONDS" -lt "$deadline" ]; do
      [ -f "$STATE_DIR/tenant" ] && break
      kill -0 "$(cat "$PID_FILE")" 2>/dev/null || die "onboarding failed — see ./ct-agent.log for details"
      sleep 1
    done
    if [ ! -f "$STATE_DIR/tenant" ]; then
      kill "$(cat "$PID_FILE")" 2>/dev/null || true
      rm -f "$PID_FILE"
      die "onboarding did not complete within 45s — see ./ct-agent.log for details"
    fi
    ok "onboarded"
  fi

  ok "running, pid $(cat "$PID_FILE") (logs: ./ct-agent.log)"
}

install_docker() {
  # Security-hardening pass: this used to build from `#main`, which drifts
  # silently -- an install today and an install tomorrow could pull different,
  # unaudited commits with nothing to pin them apart. Resolve the latest
  # RELEASE tag instead (same GitHub API endpoint the self-update mechanism
  # uses, `ct-agent update`) -- a real, versioned, `version-matches-tag`-CI-
  # checked point rather than a moving branch tip. Every install always gets
  # the CURRENT latest release automatically; nothing here needs a manual bump.
  log "resolving the latest ct-agent release tag"
  local latest_tag
  latest_tag=$(curl -fsSL "https://api.github.com/repos/scimbe/ct-agent/releases/latest" \
    | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
  [ -n "$latest_tag" ] || die "could not resolve the latest ct-agent release tag from GitHub"
  log "building the Docker image (pinned to release ${latest_tag})"
  # Build straight from this repo's git history (docker supports git-URL build
  # contexts natively) rather than a local ../docker path -- this script is
  # commonly run via `curl ... | bash`, where no local checkout exists.
  docker buildx build --load -t ct-agent:local --build-arg "CT_AGENT_RELEASE=${latest_tag}" \
    "https://github.com/scimbe/ct-agent.git#${latest_tag}:docker" \
    || die "docker build failed"
  log "starting the container"
  docker rm -f ct-agent >/dev/null 2>&1 || true
  mkdir -p "$STATE_DIR"
  local abs_state
  abs_state="$(cd "$STATE_DIR" && pwd)"
  # ensure_env resolved the redeemed tokens, CT_AGENT_ID, CT_AGENT_EDGE and the
  # other defaults into THIS process's environment; a bare --env-file .env drops
  # all of them (and fails outright when there is no .env). `-e NAME` without a
  # value makes docker copy it from our environment, keeping secrets out of argv.
  local env_file=()
  [ -f .env ] && env_file=(--env-file .env)
  CT_AGENT_STATE_DIR=/state CT_AGENT_CAPABILITY_OUT=/state/capability.bin \
    docker run -d --name ct-agent ${env_file[@]+"${env_file[@]}"} -v "$abs_state:/state" \
    -e CT_AGENT_CP_URL -e CT_AGENT_HOSTNAME -e CT_AGENT_ORIGIN -e CT_AGENT_ORIGIN_PROTO \
    -e CT_AGENT_JOIN_TOKEN -e CT_AGENT_TOKEN -e CT_AGENT_MODE -e CT_AGENT_EDGE_CERT_URL \
    -e CT_AGENT_ID -e CT_AGENT_EDGE -e CT_AGENT_STATE_DIR -e CT_AGENT_CAPABILITY_OUT \
    ct-agent:local || die "docker run failed"
  case "$CT_AGENT_ORIGIN" in
    127.*|localhost*|\[::1\]*)
      warn "CT_AGENT_ORIGIN=${CT_AGENT_ORIGIN} is loopback: inside the container that is the"
      warn "container itself, not this host. Point it at an address the container can reach." ;;
  esac
  ok "container 'ct-agent' running (logs: docker logs -f ct-agent)"
}

# --- 6. bring up to Gelb (default) or Grün --------------------------------------
# One admission poll; on success the JSON answer is in $ADMISSION_BODY.
# The routing token goes in the x-ct-agent-token header, like the agent's own poll
# (acme_orchestrate.rs): a token in a URL path ends up in proxy and access logs. Both the URL and
# the header go through curl's stdin config, so neither is readable via ps (ct-agent#348). The old
# token-in-path route is used ONLY when the control plane answers 404 on the new one (a control
# plane from before the header route, ct-agent#98/#171); any other failure is just a failed poll.
# No -L: a redirect would carry the header to wherever it points.
ADMISSION_BODY=""
ADMISSION_LEGACY_NOTED=0
admission_poll() {
  local base="${CT_AGENT_CP_URL%/}" out code
  ADMISSION_BODY=""
  out=$(printf 'url = "%s"\nheader = "x-ct-agent-token: %s"\n' \
    "$base/agent/acme-admission/${CT_AGENT_HOSTNAME}" "${CT_AGENT_TOKEN}" \
    | curl -sS --config - -w '\n%{http_code}' 2>/dev/null) || return 1
  code="${out##*$'\n'}"
  case "$code" in
    2??) ADMISSION_BODY="${out%$'\n'*}"; return 0 ;;
    404) ;;
    *) return 1 ;;
  esac
  if [ "$ADMISSION_LEGACY_NOTED" -eq 0 ]; then
    ADMISSION_LEGACY_NOTED=1
    warn "this control plane has no header route for the admission status; falling back to the old token-in-URL route (upgrade the control plane)"
  fi
  out=$(printf 'url = "%s"\n' "$base/agent/acme-admission/${CT_AGENT_TOKEN}/${CT_AGENT_HOSTNAME}" \
    | curl -fsS --config - 2>/dev/null) || return 1
  ADMISSION_BODY="$out"
}

poll_status() {
  log "checking certificate tier (Rot -> Gelb -> Grün)"
  local deadline=$((SECONDS + 120))
  local status="" last=""
  while [ "$SECONDS" -lt "$deadline" ]; do
    local resp=""
    admission_poll && resp="$ADMISSION_BODY"
    status=$(printf '%s' "$resp" | sed -n 's/.*"status"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    if [ -n "$status" ] && [ "$status" != "$last" ]; then
      case "$status" in
        rot)   warn "🔴 Rot — still being set up, waiting..." ;;
        gelb)  ok "🟡 Gelb — live now via the shared certificate" ;;
        gruen) ok "🟢 Grün — your own certificate, fully zero-knowledge"; break ;;
      esac
      last="$status"
    fi
    [ "$status" = "gruen" ] && break
    [ "$status" = "gelb" ] && [ "$WANT_GREEN" -eq 0 ] && break
    sleep 3
  done

  if [ "$status" = "gelb" ] && [ "$WANT_GREEN" -eq 1 ]; then
    warn "Gelb->Grün: your origin (${CT_AGENT_ORIGIN}) must serve PLAIN HTTP right now,"
    warn "not TLS — it only needs its own certificate once Grün is reached."
    if [ "$MODE" = "docker" ]; then
      # There is no ./ct-agent on the host in Docker mode -- only inside the
      # container -- so the direct-mode "run it locally in the background" path
      # below would silently fail (exec: no such file) while still printing a
      # false success message. Found live: reproduced the exact ENOENT/exit-127
      # failure before this fix. Rather than guess at a docker-exec + docker-cp
      # flow that can't be round-trip tested here without a real registered
      # tunnel, tell the customer exactly what to run themselves.
      warn "--green isn't automated in --docker mode yet — run this yourself once you're ready:"
      warn "  docker exec ct-agent sh -c 'CT_ACME_CERT_OUT_DIR=/ct-agent-cert ct-agent certificate' &"
      warn "  # then, once it reports Grün above: docker cp ct-agent:/ct-agent-cert ./ct-agent-cert"
    else
      log "requesting your own certificate (ct-agent certificate)"
      CT_ACME_CERT_OUT_DIR="${CT_ACME_CERT_OUT_DIR:-./ct-agent-cert}" \
        ./ct-agent certificate >>./ct-agent.log 2>&1 &
      ok "certificate issuance running in the background (watch ./ct-agent.log)"
    fi
  fi
  FINAL_STATUS="${status:-unknown}"
}

# --- 7. final report -------------------------------------------------------------
final_report() {
  echo
  log "done — current tier: ${FINAL_STATUS:-unknown}"
  if [ "$MODE" = "docker" ]; then
    echo "  stop:   docker stop ct-agent"
    echo "  reset:  docker rm -f ct-agent && rm -rf ${STATE_DIR} && ./scripts/setup.sh --docker"
  else
    echo "  stop:   kill \$(cat ${PID_FILE}) 2>/dev/null || true"
    echo "  reset:  kill \$(cat ${PID_FILE}) 2>/dev/null; rm -rf ${STATE_DIR} ${PID_FILE}; ./scripts/setup.sh"
    echo "  rotate origin key only (keep the same tunnel): ./ct-agent rotate"
  fi
  echo "  full revoke/delete of the tunnel itself: use the portal UI (${CT_AGENT_CP_URL%/}/portal/tunnels) — not scriptable today."
  if [ "${FINAL_STATUS:-}" = "gelb" ]; then
    echo
    echo "  Still Gelb. To get your own certificate (Grün) once you're ready:"
    echo "    1. Make sure ${CT_AGENT_ORIGIN} serves PLAIN HTTP (not TLS) for now."
    # ct-agent#348: CT_AGENT_TOKEN is a bearer credential -- it stays out of this
    # printed hint (terminal scrollback, any captured install log) and out of the
    # process list; the operator's own .env (or shell environment, for the
    # env-var-only bootstrap one-liner) already has it.
    echo "    2. CT_AGENT_CP_URL=${CT_AGENT_CP_URL} CT_AGENT_TOKEN=<see .env, or your shell env if you used the one-liner> CT_AGENT_HOSTNAME=${CT_AGENT_HOSTNAME} \\"
    echo "         CT_ACME_CERT_OUT_DIR=./ct-agent-cert ./ct-agent certificate"
    echo "    3. Once Grün, switch ${CT_AGENT_ORIGIN} back to serving its own TLS cert."
  fi
}

# The CLI subcommands (ssh, ssh-config, login, channel ...) take everything via
# flags/args and need no .env, tunnel config or running agent (#219).
client_only() {
  detect_env
  download_binary
  echo
  log "done — ct-agent CLI installed at $(pwd)/ct-agent (no serving agent was started)"
  echo "  move it onto your PATH, e.g.:  sudo install -m 0755 ./ct-agent /usr/local/bin/ct-agent"
  echo "  then see:  ct-agent --help"
}

main() {
  if [ "$CLIENT_ONLY" -eq 1 ]; then client_only; return; fi
  detect_env
  confirm_mode
  ensure_env
  maybe_install_template
  if [ "$MODE" = "docker" ]; then install_docker; else install_direct; fi
  poll_status
  final_report
}
# Guarded so scripts/tests/*.sh can `source` this file to unit-test individual
# functions (e.g. ensure_env) without it immediately downloading/running a
# real agent -- `main` only fires on a direct invocation, matching `${0}`.
# Under `curl ... | bash` there is no backing file, BASH_SOURCE is empty, and
# `set -u` turns the bare expansion into a hard error before main (#218).
if [ "${BASH_SOURCE[0]:-$0}" = "${0}" ]; then
  main
fi
