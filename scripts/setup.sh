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
#   ./scripts/setup.sh --version V      # install exactly release V instead of the latest one
#                                       # (also a candidate, e.g. 0.9.0-ctwrap.rc.1 for ct-wrap)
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
  ./scripts/setup.sh --version V      # install exactly release V instead of the latest one
                                      # (also a candidate, e.g. 0.9.0-ctwrap.rc.1 for ct-wrap)
  ./scripts/setup.sh --help

Piped: curl -fsSL .../setup.sh | bash -s -- --client-only

Without --version the latest release is installed. A candidate is never the latest release:
it is installed only when it is named here or by `ct-agent update --version V`.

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
VERSION=""
VERSION_GIVEN=0
STATE_DIR="${CT_AGENT_STATE_DIR:-./.ct-agent-state}"
PID_FILE="./ct-agent.pid"

while [ $# -gt 0 ]; do
  case "$1" in
    --docker)   MODE="docker" ;;
    --yes)      ASSUME_YES=1 ;;
    --template) WANT_TEMPLATE=1 ;;
    --green)    WANT_GREEN=1 ;;
    --client-only) CLIENT_ONLY=1 ;;
    --version)  [ $# -ge 2 ] || die "--version needs a value (e.g. --version 0.9.0-ctwrap.rc.1)"
                VERSION="$2"; VERSION_GIVEN=1; shift ;;
    --version=*) VERSION="${1#--version=}"; VERSION_GIVEN=1 ;;
    -h|--help)  usage 0 ;;
    *)          die "unknown argument: $1 (try --help)" ;;
  esac
  shift
done

if [ "$CLIENT_ONLY" -eq 1 ] && { [ "$MODE" = "docker" ] || [ "$WANT_TEMPLATE" -eq 1 ] || [ "$WANT_GREEN" -eq 1 ]; }; then
  die "--client-only installs just the CLI binary; it can't be combined with --docker/--template/--green"
fi

# --version: the release is named, so the download comes from that release's own directory
# and not from wherever "latest" points. The value becomes a URL path segment: only the shape
# of a release version is accepted (MAJOR.MINOR.PATCH, optionally -PRE of letters, digits, dots).
if [ "$VERSION_GIVEN" -eq 1 ]; then
  [ "$MODE" = "docker" ] && die "--version selects a release binary; the Docker image is built from the latest release (--docker cannot be combined with it)"
  [ -z "${CT_RELEASE_BASE:-}" ] || die "--version and CT_RELEASE_BASE both name where to download from; give one (CT_AGENT_RELEASE_ROOT moves the root that --version resolves under)"
  VERSION="${VERSION#v}"
  # [[ =~ ]] matches the whole value; grep would test each line and accept $'0.9.0\nx' (#1182).
  version_re='^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(-[0-9A-Za-z]{1,32}(\.[0-9A-Za-z]{1,32})*)?$'
  if ! [[ $VERSION =~ $version_re ]]; then
    die "--version '$VERSION' is not a release version (expected MAJOR.MINOR.PATCH, optionally with a pre-release part such as 0.9.0-ctwrap.rc.1)"
  fi
  RELEASE_ROOT="${CT_AGENT_RELEASE_ROOT:-https://github.com/scimbe/ct-agent/releases/download}"
  RELEASE_BASE="${RELEASE_ROOT%/}/v${VERSION}"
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
  log "downloading $asset${VERSION:+ of release v$VERSION}"
  curl -fsSL "$url" -o ./ct-agent.download -w '' || { rm -f ./ct-agent.download; die "download failed: $url"; }
  verify_release_asset ./ct-agent.download "$asset" || { rm -f ./ct-agent.download; die "refusing to install $asset"; }
  chmod +x ./ct-agent.download
  mv -f ./ct-agent.download ./ct-agent
  ok "ct-agent binary ready${VERSION:+ (release v$VERSION)}"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# Check a downloaded release asset before it is installed, like `ct-agent update` does:
#  1. it must hash to its published <asset>.sha256 (always);
#  2. the signed release-manifest.json must verify against the pinned release key and list the
#     same digest for this asset. Needs OpenSSL >= 3 (ed25519 `pkeyutl -rawin`); without it step 2
#     is skipped and step 3 (the hybrid manifest, a stronger signature) decides. A release WITHOUT
#     a hybrid manifest (CT_AGENT_ALLOW_CLASSIC_RELEASE) then has nothing but the same-origin
#     checksum behind it and is refused (ct-agent#349). CT_AGENT_UPDATE_SKIP_VERIFY=1 skips step 2
#     on purpose and so accepts that.
#  3. the hybrid manifest must verify (verify_hybrid_manifest below), on every path: with or
#     without OpenSSL 3, and with step 2 skipped.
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
    1|true|yes|on) warn "CT_AGENT_UPDATE_SKIP_VERIFY is set: Ed25519 release signature NOT verified"
                   verify_hybrid_manifest "$tmp" "$file" "$asset" "$expected" 0; return $? ;;
  esac
  if ! command -v openssl >/dev/null 2>&1 || ! openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'; then
    warn "OpenSSL >= 3 not found: the Ed25519 release signature is not checked here; the hybrid signature below is"
    verify_hybrid_manifest "$tmp" "$file" "$asset" "$expected" 0
    return $?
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
  if [ -n "$VERSION" ] && ! grep -qF "\"tag\":\"v$VERSION\"" "$tmp/manifest"; then
    warn "the signed release-manifest.json is not the one of release v$VERSION"; return 1
  fi
  ok "release signature verified"
  verify_hybrid_manifest "$tmp" "$file" "$asset" "$expected" 1
}

# The hybrid release key this script pins: hex of the encoded public key (Ed25519 and
# ML-DSA-65), the line of native/release-keys/hybrid.pub. CT_AGENT_RELEASE_HYBRID_PUBKEY
# replaces it (a private mirror), as it does for `ct-agent update`.
RELEASE_HYBRID_PUBKEYS="01b6f74cea93e9e515708cc932051f9e553db9871135b79bc11c59792cc8f600acb54bf921da5da03c13f652104756d256d2fa751574f01a09b1c1a20dafec7d82ea243507c153036c858e0d61030ce684719f6b1f6ac60fac9c13ada4d021dfbd5573e22af3e03dc7a0b37752afcd44d3514c8f3f3652a96a881a843dd2b47227863da4cab05f777afb45daae47ae33235877ab2888d34be6c40b28c1ea2f4931331165e438d7ae4b88b443c44fd991f7c2946e3ee172bb043d60c87878b51fddb40e9fa428b65f68d7f2b54d58577bff871c085d6a688684a24162274a9f82e5cea5e2a639db5ca48627111de651f3e6e83199a1940a3e64a8a0219c7ccbef3e73278b5d36abda9b9e3c9fd9a2a510b7cc9dc2758569688f03956f03099aef3a3c047dbb165870c5900651ac873d8d80d159a4ba406af5a39cf05203075d7890b4e4a40853d1abc1d3f1021c4f7ceccaced8392b81ff73d45a70d17371bdea4db41522e55f71216b1b794f2eab4be6f1f96e72a92d71c646bc0761b7b47a8b62289e3bfe962d763c8b85eea5a936869446b18ae75306e2fe5be39b4c5ad4f994467b1a0e775cf1824a44dd2c083e7e1e916ccd4dc9753f9002d99c1a035ec0383f3a5d7f25605c16a4a88f58734a5e1f51f491dcd34141aea037fa7cec577daa4a962203220509fa3d231ae4aa3fdbad1b4cc6a2579c6bf184571af636b9f793fcd6bfe2ebf28835e83cdf20e59e0bf468a252154e0ba8bca9bedacba5bf781c5676aaef7738a971cac20154d4083b556061e44afa54a8488632fe560c061f07ed3c83408afd4bc4078f0288560e79db4e21fe3e1b34826f9357464cd5cf6f53b0ebbdc59ff643dd5a8c357119bbad90af027efaab286317eb7ad99121107a7d08e4a1cc14ba65290a2770eed8346cca7fca74c7fce8c405fc65b02169531e3533fc5d99caeeffe47e4a81719cf1df6f6e58d988d7f1a3a295f7c431ed6893978e5145e7b416178328ca1e94b9af7d201c04bdbf3baa4faf8257a8c2137bd216272eb0c1fb9409129bd2c69451f9947e4342ba4cfd64d76f8edccba23b83df8d2bb55fd53ee246bbc35849b02606cd957111a9828785220e94218c24502548a820563e83dcdf75c3b5ffed61ba3e541c946babc4413a14a75866446e67926725a94ab1c7b8290ad0c0eb59c7b8089ae3f30eac9db072659f95767f1b85eee16237b15d673d514376b7a0b6a734d37ea4d657d8b59dddb7e1fbdb035139cb97ff0bd887a45e87523a1f103a1c4239771df933499535009df37d8cbdf2f619baef6647fae7d092623ce301586d9fe63afbd46a16bc27bc194fb81f814253500c3836ad513cf207e1a96e17b98fe853daaf990eae5847ce0360294faf71a698e4cfc971f79ca0ef3a40df8d87e7d43e85f9d386ff51799198523ae6b7ff69be9ceeebfb13f5624881cd1e3df8f61737238b81a947736d068fee58061dc3760f3157f4c3ae5e705563b4748c87a2227313d379f3e279641b98909f308d386158d6c52c01beffad43f2fdb6ae87fc80254ab64fb8010c25b539ee54d0280608f54b2d2880cdf2aa26fefc60164538a8ede413ac421c0d1dedfa2d773e3eb1e2eed9bd698c71773e8606c1ab7c11e23a6fe200023c7ff74a4748b847c5f5742de5e14e9c41fc1ecfb3bf30f57ac7604ca171f7654a7b46c0e3fc139eb2f6e9d81b71510bca9f0d462daa88b286eeb197e29c226f666d7a5e49c47c12e11237ffaa3b3248ccb3f2855425c44eff4a20023a5033e7d081791cf258fc194a55d8c186958480407d88f8015fc55c2a31846cacace60fb44340333e8b78028adbaff6112029145dc096d8f6cb3929c9fa97b02db0ac7f27a9e6771e4d86f38fa3798168cd72da2be0e2d7514777974f2533edb1027c2bfb1b78b670f522f8d5066b1504444d97cbccc2ae7ef8fbc7c33270f7f5f0f693f960e39aa70f95755443a467c721b260ac15dc85c3789248a78d3e6a2f014463dda402724fcd5e3910ec1108ae11fd4e5cfd2b95918c387dbcf56f99e04b81cf00afedd61762b9759a32ed8d4974e19e9f108f2d7404e804b428769212b56193c505661464f949090d679890e6383a95701e042b6429dca6b9cbcc15f8484a2c1b70f3df708e8e170e678b5c29ee6efa6c117a755cc36e0b9eb32dcd4240f92b6aaef290310ab558dd5e779329fd6d3328ce4d9ae5a9c5e8548b7b2b9d94c55a7bb0c718c1a035d55d45d189f05c8601197da9a8a5f8b7d3a56610908d2f60d965310b338075fd18c721a80a1cf4955b705a335a37916531e94c321d77b940abf29bfdda20a0d718f0124ad03f511afa70d924d4835b9bdab7232edbc26666f5b50149adc3cb56b9786462ae7181739b2f144b6607147b8c19cb98a831c71d63a07fad8c3f8b1ed9423aa0e25fcf6897fb5cc5c76128fc89a6198dd001dc42821829a3a5718785798831a1278de7c77c7b8058e8c39928418bb0fd7f0d4e7c355697eed2f461a88ab1e5ca3e820578de1c4f9a63683b9e8e9c924adbec1dd8c73bf661fd9c12ee01bc8010ce423a9f26f78544a11fd5bd763aaaadaf04bdadd1cd3a1e899db0693601c9d676cd63867c8034dc5ca705656532e10bb45bc081f4d70084b11641fe946320dda232cecb52dd9e017b6bf7de6a400a1a07562e09a70f4fcfc59ae6c75487353a1341c787983aa17968a79c0bdf075ae0ad90b350dc1648af3d10d1b71bb31eeffb93b1a6b94c083958a005c633aec19b0c2ef763a66f0a6cfbfa7c8f7d01a3b13f4da59a"

# The installer's own verifier of the hybrid release signature: scripts/ct-release-verify.py,
# carried in this script so that what checks a download is fixed with the script and is not
# the download. Python 3 standard library, verification only.
write_release_verifier() {
  cat > "$1" <<'CT_RELEASE_VERIFY_PY'
# >>> ct-release-verify.py
#!/usr/bin/env python3
# ct-release-verify: verify the hybrid signature (Ed25519 AND ML-DSA-65) of a ct-agent
# release manifest. Standard library only, verification only (no secret is ever handled).
#
#   ct-release-verify.py MANIFEST SIGNATURE PUBKEY_HEX [PUBKEY_HEX...]
#
# MANIFEST is release-manifest.hybrid, SIGNATURE release-manifest.hybrid.sig (hex of
# alg(1) | Ed25519(64) | ML-DSA-65(3309)), each PUBKEY_HEX a pinned release key (hex of
# alg(1) | Ed25519(32) | ML-DSA-65(1952)). Exit 0 if both halves verify under one of the
# keys, 1 if not, 2 on a usage or format error.
#
# This is the installer's own check: it does not run the binary it is about to install.
# The same statement is verified by ct-agent (native/src/wrap/release.rs, libcrux) from
# then on; scripts/tests/test-release-verify.sh holds the two against each other.
# ML-DSA-65 as in FIPS 204 (ML-DSA.Verify with a context string), Ed25519 as in RFC 8032.
import hashlib
import sys

FRAME_DOMAIN = b"ct-hybrid-sig-v1"
FINGERPRINT_DOMAIN = b"ct-hybrid-pk-v1"
RELEASE_DOMAIN = b"ct-agent-release-manifest-v1"
ALG_HYBRID = 1

# ---------------------------------------------------------------------- ML-DSA-65 (FIPS 204)
Q = 8380417
D = 13
K, L = 6, 5
TAU = 49
CTILDE = 48
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
BETA = 196
OMEGA = 55
PK_LEN = 32 + K * 320
SIG_LEN = CTILDE + L * 640 + OMEGA + K


def _brv8(x):
    return int("{:08b}".format(x)[::-1], 2)


ZETAS = [pow(1753, _brv8(i), Q) for i in range(256)]


def _ntt(a):
    a = list(a)
    k, ln = 0, 128
    while ln >= 1:
        for start in range(0, 256, 2 * ln):
            k += 1
            z = ZETAS[k]
            for j in range(start, start + ln):
                t = z * a[j + ln] % Q
                a[j + ln] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        ln //= 2
    return a


def _intt(a):
    a = list(a)
    k, ln = 256, 1
    while ln < 256:
        for start in range(0, 256, 2 * ln):
            k -= 1
            z = -ZETAS[k]
            for j in range(start, start + ln):
                t = a[j]
                a[j] = (t + a[j + ln]) % Q
                a[j + ln] = z * (t - a[j + ln]) % Q
        ln *= 2
    return [x * 8347681 % Q for x in a]


def _bits(data, width, count):
    value = int.from_bytes(data, "little")
    mask = (1 << width) - 1
    return [(value >> (width * i)) & mask for i in range(count)]


def _rej_ntt_poly(seed):
    out, n = [], 1024
    while True:
        stream = hashlib.shake_128(seed).digest(n)
        out = []
        for i in range(0, n - 2, 3):
            c = stream[i] | (stream[i + 1] << 8) | ((stream[i + 2] & 0x7F) << 16)
            if c < Q:
                out.append(c)
                if len(out) == 256:
                    return out
        n *= 2


def _sample_in_ball(ctilde):
    n = 512
    while True:
        stream = hashlib.shake_256(ctilde).digest(n)
        signs = int.from_bytes(stream[:8], "little")
        c, pos, short = [0] * 256, 8, False
        for i in range(256 - TAU, 256):
            while True:
                if pos >= n:
                    short = True
                    break
                j = stream[pos]
                pos += 1
                if j <= i:
                    break
            if short:
                break
            c[i] = c[j]
            c[j] = Q - 1 if signs & 1 else 1
            signs >>= 1
        if not short:
            return c
        n *= 2


def _use_hint(h, r):
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r - r0 == Q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (r - r0) // (2 * GAMMA2)
    if h:
        return (r1 + 1) % 16 if r0 > 0 else (r1 - 1) % 16
    return r1


def mldsa65_verify(pk, message, context, sig):
    if len(pk) != PK_LEN or len(sig) != SIG_LEN or len(context) > 255:
        return False
    rho = pk[:32]
    t1 = [_bits(pk[32 + 320 * i:32 + 320 * (i + 1)], 10, 256) for i in range(K)]
    ctilde = sig[:CTILDE]
    z = []
    for i in range(L):
        packed = sig[CTILDE + 640 * i:CTILDE + 640 * (i + 1)]
        z.append([GAMMA1 - v for v in _bits(packed, 20, 256)])
    if any(abs(c) >= GAMMA1 - BETA for poly in z for c in poly):
        return False
    y = sig[CTILDE + 640 * L:]
    hints, index = [[0] * 256 for _ in range(K)], 0
    for i in range(K):
        end = y[OMEGA + i]
        if end < index or end > OMEGA:
            return False
        first = index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return False
            hints[i][y[index]] = 1
            index += 1
    if any(y[i] for i in range(index, OMEGA)):
        return False

    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + bytes([0, len(context)]) + context + message).digest(64)
    c_hat = _ntt(_sample_in_ball(ctilde))
    z_hat = [_ntt([c % Q for c in poly]) for poly in z]
    w1 = bytearray()
    for i in range(K):
        acc = [0] * 256
        for s in range(L):
            a = _rej_ntt_poly(rho + bytes([s, i]))
            zs = z_hat[s]
            for n in range(256):
                acc[n] += a[n] * zs[n]
        t_hat = _ntt([(c << D) % Q for c in t1[i]])
        w = _intt([(acc[n] - c_hat[n] * t_hat[n]) % Q for n in range(256)])
        packed = 0
        for n in range(256):
            packed |= _use_hint(hints[i][n], w[n]) << (4 * n)
        w1 += packed.to_bytes(128, "little")
    return hashlib.shake_256(mu + bytes(w1)).digest(CTILDE) == ctilde


# ------------------------------------------------------------------------ Ed25519 (RFC 8032)
P = 2 ** 255 - 19
ORDER = 2 ** 252 + 27742317777372353535851937790883648493
D_ED = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _pt_add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % P
    B = (a[1] + a[0]) * (b[1] + b[0]) % P
    C = 2 * a[3] * b[3] * D_ED % P
    Dd = 2 * a[2] * b[2] % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def _pt_mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _pt_add(q, p)
        p = _pt_add(p, p)
        s >>= 1
    return q


def _pt_eq(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def _pt_decode(s):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D_ED * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else (0, y, 1, 0)
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return (x, y, 1, x * y % P)


_GY = 4 * pow(5, P - 2, P) % P
BASE = _pt_decode(_GY.to_bytes(32, "little"))


def ed25519_verify(pk, message, sig):
    if len(pk) != 32 or len(sig) != 64:
        return False
    a, r = _pt_decode(pk), _pt_decode(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= ORDER:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pk + message).digest(), "little") % ORDER
    return _pt_eq(_pt_mul(s, BASE), _pt_add(r, _pt_mul(h, a)))


# ------------------------------------------------------------------- the hybrid signature
def _var(b):
    return len(b).to_bytes(4, "little") + b


def hybrid_verify(pubkey, domain, message, signature):
    """Both halves over the same framed message (ct_common::ctwrap::hybrid_sig)."""
    if len(pubkey) != 1 + 32 + PK_LEN or len(signature) != 1 + 64 + SIG_LEN:
        return False
    if pubkey[0] != ALG_HYBRID or signature[0] != ALG_HYBRID:
        return False
    fingerprint = hashlib.sha256(_var(FINGERPRINT_DOMAIN) + pubkey).digest()
    framed = _var(FRAME_DOMAIN) + bytes([pubkey[0]]) + fingerprint + _var(domain) + _var(message)
    ed = ed25519_verify(pubkey[1:33], framed, signature[1:65])
    pq = mldsa65_verify(pubkey[33:], framed, FRAME_DOMAIN, signature[65:])
    return ed and pq


def main(argv):
    if len(argv) < 4:
        sys.stderr.write("usage: ct-release-verify.py MANIFEST SIGNATURE PUBKEY_HEX [PUBKEY_HEX...]\n")
        return 2
    try:
        with open(argv[1], "rb") as f:
            manifest = f.read()
        with open(argv[2], "rb") as f:
            signature = bytes.fromhex(f.read().decode("ascii").strip())
        keys = [bytes.fromhex(k.strip()) for k in argv[3:]]
    except (OSError, ValueError) as e:
        sys.stderr.write("ct-release-verify: %s\n" % e)
        return 2
    if any(hybrid_verify(key, RELEASE_DOMAIN, manifest, signature) for key in keys):
        return 0
    sys.stderr.write("ct-release-verify: not signed (Ed25519 and ML-DSA-65) by a pinned release key\n")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
# <<< ct-release-verify.py
CT_RELEASE_VERIFY_PY
}

# The hybrid manifest (release-manifest.hybrid: every asset's size and digest under an Ed25519
# AND an ML-DSA-65 signature) must be there, must list this download with exactly its size and
# digest, and its two signatures must verify against the key pinned above.
#
# The signatures are checked by this script's own verifier (python3), never by the file that
# was just downloaded: a binary that vouches for itself proves nothing, and with Ed25519 and
# the TLS of the download taken as breakable (order 30) the ML-DSA-65 half checked here is
# what is left. Without a checker the install is refused -- there is no "checksum only".
#   CT_AGENT_PYTHON                 the Python 3 to use (default: python3)
#   CT_AGENT_VERIFIER               instead: a ct-agent already on this machine (not the
#                                   download) whose pinned key checks the manifest
#   CT_AGENT_ALLOW_CLASSIC_RELEASE  1: install a release that has no hybrid manifest and is
#                                   not v0.8.1, v0.8.2 or v0.8.3 (pinned below) on its classic checks: for a
#                                   private mirror, said by whoever runs this script
# The releases from before the hybrid signature, by the SHA-256 of their assets: v0.8.1, and
# v0.8.2 and v0.8.3 (built from the maintenance branches of 0.8). A release without a hybrid
# manifest is installed only if the download is one of these files: leaving the manifest away
# gets an attacker nothing but v0.8.1, v0.8.2 or v0.8.3 itself. Lines are "<sha256>  <asset>".
PRE_HYBRID_SHA256="
93ca1a3e9a30cbc7871faf1dcf1a8e9346aba9092c5d4ea9e654416d7a56f829  ct-agent-darwin-aarch64
e485749c8a1c7adcf237e844657f8d77a151e0b850d97e251dd1e06f264498b3  ct-agent-darwin-x86_64
c9a5a7466d1c1e21e210bf2a46ba0419ee6732c3ede55116e5e76719ba5f66b1  ct-agent-linux-aarch64
73668cf7295e89ccd8841865dc52f380dd8a6e419e742a85b79d93c269d874fe  ct-agent-linux-i686
75b2d323b3c433a2b7eff9ae2c5017776eaeb9f40db9de88ed9a9ab9b0dbd88a  ct-agent-linux-x86_64
"
# v0.8.2, by the SHA-256 of its assets (release build of tag v0.8.2).
PRE_HYBRID_SHA256_V0_8_2="
f40bca12374545a4c6241f6a73e65f06c05e78ca708989580608d7baa584c2da  ct-agent-darwin-aarch64
7d1eefc2dd1bffec90d2e6cc657f541e222a8c5ee8c6b74af764cc21ddac21a0  ct-agent-darwin-x86_64
951269b69c8e181c1cf3c5cf9793ce49ebbc5a8b813861fdf0a8a3cf33ac3a6c  ct-agent-linux-aarch64
84bb960a14668b106bc8fef296d6d92c9f3095a60480db2b7a3af24994787d83  ct-agent-linux-i686
dbf64748abbc9eb178ccb9aaefc66841a1fb5c166776a10babb876c8405ab976  ct-agent-linux-x86_64
"
# v0.8.3, by the SHA-256 of its assets (release build of tag v0.8.3).
PRE_HYBRID_SHA256_V0_8_3="
76e3ae798c116f738ecef5b5ccb07a77c4551141c152fa963ae81d0ac52d9737  ct-agent-darwin-aarch64
4a908b85117c791fe9b8931f3e57bdbb5f229fbfc6722faf99fda3b5d348af35  ct-agent-darwin-x86_64
a373a36bdfb10d8630742c2b0c65f1a01c5842465a30867718f7d28ee61ae251  ct-agent-linux-aarch64
08d591f86bce6e05c54fd8e9fa03cff3e4cc70a392ca71fd8477d6e64c9ed4a2  ct-agent-linux-i686
f2244d02fd0026e1e958535c5da97df0a063d9b20d39c97053f62d5ecc905215  ct-agent-linux-x86_64
"
pre_hybrid_digest() { # <asset> <sha256 of the download>
  printf '%s\n%s\n%s\n' "$PRE_HYBRID_SHA256" "$PRE_HYBRID_SHA256_V0_8_2" "$PRE_HYBRID_SHA256_V0_8_3" | grep -qxF "$2  $1"
}
# The versions that are pinned above (0.8.1, 0.8.2, 0.8.3) and no others.
pre_hybrid_version() { # <version without v>
  case "$1" in 0.8.1|0.8.2|0.8.3) return 0 ;; esac
  return 1
}

# Compare two release versions (MAJOR.MINOR.PATCH[-PRE], an optional leading v): prints -1, 0 or 1.
# A pre-release is older than its release; pre-release parts compare part by part, numbers as
# numbers and numbers below words -- the order `ct-agent update` uses.
version_cmp() {
  awk -v a="${1#v}" -v b="${2#v}" '
    function cmp_id(x, y,   nx, ny) {
      nx = (x ~ /^[0-9]+$/); ny = (y ~ /^[0-9]+$/)
      if (nx && ny) return (x + 0 < y + 0) ? -1 : ((x + 0 > y + 0) ? 1 : 0)
      if (nx) return -1
      if (ny) return 1
      return (x < y) ? -1 : ((x > y) ? 1 : 0)
    }
    function cmp(v, w,   cv, pv, cw, pw, i, n, av, aw, nv, nw, r) {
      i = index(v, "-"); cv = i ? substr(v, 1, i - 1) : v; pv = i ? substr(v, i + 1) : ""
      i = index(w, "-"); cw = i ? substr(w, 1, i - 1) : w; pw = i ? substr(w, i + 1) : ""
      nv = split(cv, av, "."); nw = split(cw, aw, ".")
      n = (nv > nw) ? nv : nw
      for (i = 1; i <= n; i++) { r = cmp_id(av[i] == "" ? 0 : av[i], aw[i] == "" ? 0 : aw[i]); if (r) return r }
      if (pv == "" && pw == "") return 0
      if (pv == "") return 1
      if (pw == "") return -1
      nv = split(pv, av, "."); nw = split(pw, aw, ".")
      n = (nv < nw) ? nv : nw
      for (i = 1; i <= n; i++) { r = cmp_id(av[i], aw[i]); if (r) return r }
      return (nv < nw) ? -1 : ((nv > nw) ? 1 : 0)
    }
    BEGIN { print cmp(a, b) }'
}

# R2-2: without --version the release is whatever "latest" answers when the download runs, and a
# validly signed OLDER release (binary, checksum, manifest, signature) is a perfectly good answer
# for whoever serves the mirror. So a bare install does not go back: if a ct-agent is already
# here (./ct-agent, where this script puts it) and the release's manifest names an older version,
# it is refused. Naming a version (--version) is the operator's decision and always allowed;
# CT_AGENT_ALLOW_DOWNGRADE=1 is the same decision for a bare install. Pure data check, so it is
# done on the manifest before its signature -- a forged "older" can only make this refuse.
refuse_older_than_installed() { # <release-manifest.hybrid>
  local have want
  [ -z "$VERSION" ] || return 0
  case "${CT_AGENT_ALLOW_DOWNGRADE:-}" in 1|true|yes|on) return 0 ;; esac
  [ -x ./ct-agent ] || return 0
  have="$(./ct-agent --version 2>/dev/null | sed -n 's/^ct-agent \([0-9][0-9A-Za-z.+-]*\).*$/\1/p' | head -1)"
  want="$(sed -n 's/^version \([0-9][0-9A-Za-z.+-]*\)$/\1/p' "$1" | head -1)"
  [ -n "$have" ] && [ -n "$want" ] || return 0
  [ "$(version_cmp "$want" "$have")" = "-1" ] || return 0
  warn "the latest release answers v$want, but ct-agent $have is installed here: not going back to an older release"
  warn "install it on purpose with --version $want, or set CT_AGENT_ALLOW_DOWNGRADE=1"
  return 1
}

# $5 is 1 when the Ed25519 release-manifest.json signature was verified, 0 when it was skipped.
verify_hybrid_manifest() {
  local tmp="$1" file="$2" asset="$3" expected="$4" ed25519="${5:-0}" base="${RELEASE_BASE%/}" size py keys
  if ! curl -fsSL "$base/release-manifest.hybrid" -o "$tmp/release-manifest.hybrid" 2>/dev/null; then
    if pre_hybrid_digest "$asset" "$expected"; then
      ok "release from before the hybrid signature (v0.8.1, v0.8.2 or v0.8.3): this file is the one this script pins by SHA-256"
      return 0
    fi
    case "${CT_AGENT_ALLOW_CLASSIC_RELEASE:-}" in
      1|true|yes|on)
        if [ "$ed25519" != 1 ]; then
          case "${CT_AGENT_UPDATE_SKIP_VERIFY:-}" in
            1|true|yes|on) ;;
            *) warn "this release has no hybrid manifest and its Ed25519 signature could not be verified (OpenSSL >= 3 missing): only a same-origin checksum would remain"
               warn "install OpenSSL >= 3, or set CT_AGENT_UPDATE_SKIP_VERIFY=1 to accept the checksum alone"
               return 1 ;;
          esac
        fi
        warn "this release has no hybrid manifest: installed on its classic checks alone (CT_AGENT_ALLOW_CLASSIC_RELEASE)"
        return 0 ;;
    esac
    warn "the release publishes no release-manifest.hybrid (Ed25519 and ML-DSA-65 signature)"
    warn "without it only v0.8.1, v0.8.2 and v0.8.3 install (pinned by SHA-256); a private mirror of an older build needs CT_AGENT_ALLOW_CLASSIC_RELEASE=1"
    return 1
  fi
  curl -fsSL "$base/release-manifest.hybrid.sig" -o "$tmp/release-manifest.hybrid.sig" 2>/dev/null \
    || { warn "the release publishes release-manifest.hybrid without its signature"; return 1; }
  size="$(wc -c < "$file" | tr -d '[:space:]')"
  grep -qxF "artifact $expected $size $asset" "$tmp/release-manifest.hybrid" \
    || { warn "release-manifest.hybrid does not list $asset with this size and digest"; return 1; }
  if [ -n "$VERSION" ] && ! grep -qxF "version $VERSION" "$tmp/release-manifest.hybrid"; then
    warn "release-manifest.hybrid is not the one of release v$VERSION"; return 1
  fi
  refuse_older_than_installed "$tmp/release-manifest.hybrid" || return 1
  if [ -n "${CT_AGENT_VERIFIER:-}" ]; then
    if [ ! -x "$CT_AGENT_VERIFIER" ] || [ "$CT_AGENT_VERIFIER" -ef "$file" ]; then
      warn "CT_AGENT_VERIFIER must be a ct-agent already on this machine, not the download"; return 1
    fi
    "$CT_AGENT_VERIFIER" release-manifest verify --pinned "$tmp/release-manifest.hybrid" >/dev/null 2>"$tmp/hybrid.err" \
      || { warn "the hybrid release signature does not verify: $(head -1 "$tmp/hybrid.err")"; return 1; }
    ok "hybrid release signature verified (Ed25519 and ML-DSA-65, by the installed ct-agent $CT_AGENT_VERIFIER)"
    return 0
  fi
  py="${CT_AGENT_PYTHON:-python3}"
  if ! have_python; then
    python_missing "the download was discarded, nothing was installed"
    return 1
  fi
  keys="${CT_AGENT_RELEASE_HYBRID_PUBKEY:-$RELEASE_HYBRID_PUBKEYS}"
  write_release_verifier "$tmp/ct-release-verify.py"
  # shellcheck disable=SC2086  # one argument per pinned key
  "$py" -I "$tmp/ct-release-verify.py" "$tmp/release-manifest.hybrid" "$tmp/release-manifest.hybrid.sig" $keys 2>"$tmp/hybrid.err" \
    || { warn "the hybrid release signature does not verify: $(head -1 "$tmp/hybrid.err")"; return 1; }
  ok "hybrid release signature verified (Ed25519 and ML-DSA-65, by this script's own verifier)"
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
# The Python 3 the script's verifier runs with (CT_AGENT_PYTHON names another one).
have_python() {
  "${CT_AGENT_PYTHON:-python3}" -I -c 'import hashlib, sys; hashlib.shake_256; sys.exit(0 if sys.version_info >= (3, 6) else 1)' >/dev/null 2>&1
}

# What is missing, why it is needed, where to get it.
PYTHON_HELP_URL="https://www.python.org/downloads/"
python_missing() { # <what happened to the installation>
  {
    printf "${C_R}error:${C_0} Python 3 is missing (looked for: %s)\n" "${CT_AGENT_PYTHON:-python3}"
    printf '  why: this installer checks the hybrid release signature (Ed25519 and ML-DSA-65) of the\n'
    printf '       download itself, with its own verifier; without Python 3 it cannot check the hybrid release signature\n'
    printf '  how to install Python 3: %s\n' "$PYTHON_HELP_URL"
    printf '       Debian/Ubuntu: sudo apt install python3    macOS: brew install python    Windows: winget install Python.Python.3\n'
    printf '  or name a ct-agent that is already on this machine as the checker: CT_AGENT_VERIFIER=/path/to/ct-agent\n'
    printf '  %s\n' "$1"
  } >&2
}

# Before anything is downloaded: a release that is named (--version) carries a hybrid
# manifest, and this script needs Python 3 to check it. Without one it stops here, not
# after the download. Not asked for: v0.8.1, v0.8.2 and v0.8.3 (pinned by SHA-256, no hybrid manifest), an
# installed ct-agent as the checker (CT_AGENT_VERIFIER), a private mirror installed on its
# classic checks (CT_AGENT_ALLOW_CLASSIC_RELEASE), and the Docker mode, which downloads no
# binary. Without --version the release is whatever "latest" is when the download answers;
# if that one carries a hybrid manifest, verify_hybrid_manifest says the same thing then.
require_release_checker() {
  [ "$MODE" = "docker" ] && return 0
  [ -n "${CT_AGENT_VERIFIER:-}" ] && return 0
  [ "$VERSION_GIVEN" -eq 1 ] || return 0
  pre_hybrid_version "$VERSION" && return 0
  case "${CT_AGENT_ALLOW_CLASSIC_RELEASE:-}" in 1|true|yes|on) return 0 ;; esac
  have_python && return 0
  python_missing "nothing was downloaded, nothing was installed"
  exit 1
}

client_only() {
  detect_env
  download_binary
  echo
  log "done — ct-agent CLI${VERSION:+ v$VERSION} installed at $(pwd)/ct-agent (no serving agent was started)"
  echo "  move it onto your PATH, e.g.:  sudo install -m 0755 ./ct-agent /usr/local/bin/ct-agent"
  echo "  then see:  ct-agent --help"
}

main() {
  require_release_checker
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
