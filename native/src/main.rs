//! CADS Tunnel Agent daemon (M5.4c).
//!
//! Waits for the Edge cert on a shared path, mints a Capability (written to the
//! shared volume for the Client), registers its tunnel, and serves the Origin.

// ct-agent#176: the data plane is panic-free by construction. Every `unwrap`/`expect`/
// `panic!`/`unreachable!`/`todo!`/`unimplemented!` in NON-test code is a build error
// (CI runs clippy with -D warnings); a provably-infallible site may carry a scoped
// `#[allow(clippy::expect_used)]` with a one-line proof. Tests keep their unwraps.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented
    )
)]

use std::time::Duration;
use tokio::time::Instant;

use ct_agent::capability::{parse_routing_token_hex, resolve_serving_identity_with_token};
use ct_agent::config::AgentConfig;
use ct_agent::onboard::{onboard_or_restore, OnboardEnv};
use ct_agent::serve::run_agent;
use ct_agent::transport::load_cert;

const EDGE_CERT_WAIT_LOG_THROTTLE_SECS: u64 = 5;

/// #239: a bare `ct-agent --help`/`-h`, or any unrecognized first argument, used to
/// fall straight through every subcommand check below into the default onboard/serve
/// path -- a typo'd subcommand didn't fail loudly, it started serving. Three separate
/// docs pages ended up independently documenting "don't rely on --help, read this
/// page instead" as a workaround. This is the actual reference now; keep it in sync
/// with the subcommand checks below when one is added, removed, or renamed.
const USAGE: &str = "\
ct-agent -- CADS Tunnel agent daemon

USAGE:
    ct-agent                    Serve using CT_AGENT_* env config (the default; no
                                 subcommand needed if you already have a routing token)
    ct-agent onboard            Redeem CT_AGENT_JOIN_TOKEN, then serve
    ct-agent rotate             Rotate the origin key, keeping the routing token
    ct-agent login              Log in via OIDC device grant (RFC 8628); the token is stored
                                 locally and used automatically by `channel register`/`allowlist`
    ct-agent signup <name>      Self-service tunnel creation (CT_AGENT_CP_URL), authenticated via
                                 the stored `login` token; prints CT_AGENT_TOKEN for the next run
    ct-agent update             Check for and install the latest release in place (host-native
                                 installs only -- Docker installs update via a fresh image build)
                                 Set CT_AGENT_AUTO_UPDATE=1 to do this automatically in the
                                 background while serving (see below) -- requires a process
                                 supervisor to actually restart into a newer build after a swap
    ct-agent update --version V | --channel C | --rollback | --check
                                 Install a named release (also a candidate such as
                                 0.9.0-ctwrap.rc.1), the newest of a channel (stable, ct-wrap), or
                                 put back the binary the last update replaced; see
                                 `ct-agent update --help`
    ct-agent expose <cmd>       Offer local TCP/UDP services over an end-to-end encrypted
                                 channel (hybrid suite ct-e2e/1); see `ct-agent expose --help`
    ct-agent wrap <cmd>         Reach the services of such a channel on local ports; see
                                 `ct-agent wrap --help`
    ct-agent channel open       Open a channel of this agent's MCP tools and print an invite
                                 code; the member runs `ct-agent channel join <code>`
                                 (`ct-agent channel open --help`)
    ct-agent mcp                MCP server on stdin/stdout with the tools of the joined
                                 channels: `claude mcp add ct-agent -- ct-agent mcp`
    ct-agent mcp --manifest     ... plus the manifest tools (plan, up, reconcile, audit verify),
                                 configured by this process's CT_MANIFEST_* environment
    ct-agent status             Show a running agent's live status (needs CT_AGENT_METRICS_LISTEN
                                 set to the same value the agent serves on), else the last 20
                                 recorded events from the state dir's events.jsonl ring (see below)
    ct-agent local-auth set <user> [-]   Set the local-auth gate credential explicitly; the
                                password comes from stdin (prompted without echo on a
                                terminal) or CT_LOCAL_AUTH_PASSWORD -- never from argv
                                (an argv password still works for one release, with a warning)
    ct-agent local-auth reset   Generate a fresh local-auth gate credential, printed once
    ct-agent local-auth rotate  Alias for `reset` -- same operation, the name an operator
                                 reaches for after a suspected leak
    ct-agent local-auth link --ttl <1h|24h|7d|<n>s> [--once] [--label <text>]
                                Mint a time-boxed share link for the gate: the token is
                                 printed once; `?ct_link=<token>` on any URL sets a session
                                 cookie for the link's lifetime (--once: the URL redeems once)
    ct-agent local-auth links   List share links (ids, labels, expiry, state -- never tokens)
    ct-agent local-auth link-revoke <id>   Revoke a share link (its cookie stops working too)
    ct-agent certificate        Run the ACME DNS-01 certificate renewal loop
    ct-agent relay-node         Run a Circuit-Relay v2 / DCUtR relay node
    ct-agent mesh-pq keygen               Create this node's ML-KEM key file (CT_MESH_PQ_KEY) for the
                                           hybrid suite ct-e2e/1 (CT_MESH_E2E / CT_TUNNEL_E2E)
    ct-agent mesh-pq status [--json]      Show the end-to-end mode of channel sessions and tunnels as
                                          this environment configures it: pq-required by default
                                          once peers or clients are pinned; pq-accept / pq-prefer
                                          are transitions with an end (CT_MESH_E2E_UNTIL,
                                          CT_TUNNEL_E2E_UNTIL).
    ct-agent mesh-pq descriptor [<noise-public-hex> | <capability file>]
                                          Print this node's ct-mesh-pq-peer:v1 line for a peer's
                                           CT_MESH_PQ_PEERS or a client's CT_CLIENT_PQ_ORIGIN: for the
                                           given Noise public key, for the Origin Identity of the
                                           capability file, or for the key of CT_CHANNEL_NOISE_KEY
    ct-agent channel init                 Mint a fresh channel member identity
    ct-agent channel operator-init        Mint a fresh channel operator identity
    ct-agent channel member-material      Derive this member's channel_id/attestation
    ct-agent channel join-pipeline-role   Derive a published pipeline role's channel_id
    ct-agent channel grant                As operator, sign a member's channel grant
    ct-agent channel grant-revoke         As operator, revoke one issued channel grant at the control plane
    ct-agent channel invite               As operator, sign a cross-account channel invitation
    ct-agent channel bind-topology        As operator, sign a Topology Editor operator-binding proof
    ct-agent channel register [--rekey]   Register a channel authority with the CP (--rekey: rotate it)
    ct-agent channel allowlist add|remove|list   Manage a channel's self-service allow-list
    ct-agent channel agent-card           Write (and optionally register) this agent's card
    ct-agent channel agent-card --verify <file>  Verify a card file's signature/expiry
    ct-agent channel super-peer           Run as an opt-in LAN-local relay for same-network members
    ct-agent channel health [readyz|healthz]
                                Ask this container's running member on CT_CHANNEL_HEALTH_LISTEN;
                                 exit 0 on 200, 1 otherwise, 2 on a usage error (an exec probe
                                 without curl or python)
    ct-agent channel                      Join a channel (CT_CHANNEL_* env config)
    ct-agent manifest create              Print an UNSIGNED service manifest skeleton
    ct-agent manifest sign                Sign a manifest skeleton with the holder key
    ct-agent manifest publish             PUT a signed manifest to an object-storage URL
    ct-agent manifest activate            Fetch, verify and install a signed manifest
    ct-agent manifest plan                Dry-run: what `activate` would do on this host, and why it would refuse
    ct-agent manifest approve             Sign a one-time approval of exactly one manifest and bundle
    ct-agent manifest reconcile           Re-check running activations against expiry and the trust allowlist
    ct-agent manifest up '<link>'         Plan, then activate, what a manifest link names -- one step
    ct-agent manifest link [--plan]       Print the manifest link for CT_MANIFEST_URL, _PROJECT_NAME, _APPROVAL
    ct-agent harness run                  Run a signed task against an installed manifest's bundle
    ct-agent harness run --plan           Dry-run: the plan for the task's bundle, no model call
    ct-agent harness backends             List installed agent CLIs usable via CT_HARNESS_BACKEND
    ct-agent doctor sandbox [--json]      Can THIS host run sandboxed Binary activations (bwrap)? If not, what to fix
    ct-agent ssh <hostname> [--port <n>] [--ca <pem-file>] [--connect-timeout <secs>] [--owner-key-file <file>]
                                OpenSSH ProxyCommand: SSH over TLS through the tunnel (see below)
    ct-agent ssh-config <hostname> [--user <name>] [--port <n>] [--ca <pem-file>] [--owner-key-file <file> | --owner-key <hex>]
                                Print the ~/.ssh/config stanza that makes `ssh <hostname>` use it
    ct-agent ssh-owner show|init  On the agent host: print / create the SSH owner key
    ct-agent topology <command>  Signed topologies (preview, not usable yet); see `ct-agent topology --help`
    ct-agent node <command>      Run a machine of a signed topology (preview, not usable yet); see `ct-agent node --help`

Every subcommand is configured entirely via CT_*/CT_AGENT_*/CT_CHANNEL_* environment
variables, not flags -- see docs.bunsenbrenner.org for the full reference per command.

`ct-agent channel` (joining a channel) ends on SIGTERM or SIGINT after a drain: it takes no new
peers or connections, waits up to CT_CHANNEL_SHUTDOWN_DRAIN_SECS (default 5) for the sessions --
for a forward, the forwarded streams -- still in flight, then exits with status 0 (a one-shot
pipe or call whose transfer the drain cut: 143 for SIGTERM, 130 for SIGINT). Another signal 1 s
or more after the first exits at once. CT_CHANNEL_HEALTH_LISTEN=<ip:port> (opt-in) serves GET
/healthz (200 while the process runs) and GET /readyz (200 while a session is established or, on
the accept side, while parked at the edge, and briefly after either; 503 otherwise and while
shutting down) for probes.

`login` (RFC 8628 OAuth 2.0 Device Authorization Grant, against the same Keycloak realm the
portal login uses) reads CT_OIDC_ISSUER (the realm URL, e.g.
https://auth.bunsenbrenner.org/realms/ct-demo) and optional CT_OIDC_CLI_CLIENT_ID (default
ct-agent-cli, the realm's public device-grant-enabled CLI client -- no client secret). Prints a
verification URL and code to open in any browser, waits for you to authorize, then stores the
token at CT_AGENT_LOGIN_TOKEN_FILE (default <CT_AGENT_STATE_DIR>/oidc-token.json, or
$HOME/.ct-agent/oidc-token.json with neither set). `channel register`/`channel allowlist` use
this automatically whenever CT_OIDC_TOKEN is NOT set in the environment, refreshing it
transparently when it is close to expiry -- CT_OIDC_TOKEN explicitly set always takes priority,
so no existing script/CI usage changes. For an UNATTENDED agent (a sidecar nobody can re-login
on), CT_OIDC_TOKEN_FILE names a file holding one long-lived bearer token (a service-account
credential): it takes priority over the stored login, is re-read on every use so a rotated file
is picked up without a restart, and an empty file counts as unset. `bridge/config` reports the
stored login's state as oidc_credential (env | stored | stored-expired-refreshable |
stored-expired | none); once it is expired and not refreshable the agent logs one line saying so.

Operator forensics (ct-agent#178): the agent emits one structured event per state change
that matters on call -- registered {edge, transport}, registration_failed {error},
disconnected {reason}, transport_switch {from, to}, fallback_exhausted, direct_refused
{reason}, channel_session {state, peer}, bridge_call {tool, ok}, manifest_install {status},
manifest_plan {would_refuse, backend}, update_check {result}, update_applied {version},
credential_degraded, doctor_sandbox {available, os}, origin_tls_terminated {sni} -- each stamped with
ts, a per-process session id and a per-connection counter (conn). On stderr an event is one
`ct-agent event: <kind> k=v ...` line next to the usual human line, or, with
CT_AGENT_LOG_FORMAT=json, one JSON object per line (for a log shipper). Independently of the
stderr format every event is appended as a JSON line to the ring file
<CT_AGENT_STATE_DIR>/events.jsonl ($HOME/.ct-agent/events.jsonl with no state dir; no file
with neither), mode 0600, rotated to events.jsonl.1 at 1 MiB -- so `ct-agent status` can show
what happened after the fact. With CT_AGENT_METRICS_LISTEN set the metrics listener also
serves GET /status (JSON: version, session, uptime_secs, transport, registered,
registered_since, last_seen_secs_ago, reconnects, last_error, tasks_live, update_state,
oidc_credential, masque_dropped_datagrams), GET /healthz (200 `ok` when registered and the
edge was heard from within 90 s, else 503 with the reason -- a container/systemd probe
target) and GET /events?n=100 (the last n ring lines as NDJSON, n in 1..=1000); /metrics
gains ct_agent_registered, ct_agent_reconnects_total, ct_agent_transport{transport} and
ct_agent_events_total{kind}.

`CT_AGENT_AUTO_UPDATE` (2026-09-01, operator ask -- see ct_agent::self_update's module doc for
the full rationale): set to 1/true to background-check for a newer release every
CT_AGENT_AUTO_UPDATE_INTERVAL_SECS (default 86400 = daily, floored at 300 to protect the
releases API from a misconfigured near-zero value) while the default (no-subcommand) serve
path is running. On finding one, downloads it and swaps the on-disk binary, then exits(0) --
this ONLY results in the new build actually running if something restarts the process on
exit (ct-agent-supervisor, systemd Restart=always, Docker --restart=always). Off by default;
enabling it without a supervisor trades \"silently stale forever\" for \"silently stopped
after the next release,\" so pair it with one. Every download (manual `update` too) is checked
against the release's published <asset>.sha256 before it is written, under a 60 s timeout and a
256 MiB size cap; a mismatch or a missing checksum file refuses the update. Set
CT_AGENT_UPDATE_SKIP_VERIFY=1 to skip ONLY the checksum check for a private build that has
none -- never on a fleet.

Release provenance (#184): each release also publishes release-manifest.json (every asset's
sha256 under one signed statement) and, once the maintainer's signing key exists, its
ed25519 signature release-manifest.sig. This build pins the release public key(s) in
self_update.rs's RELEASE_SIGNING_PUBKEYS; with a key pinned, `update` and auto-update
REQUIRE a manifest that verifies and matches the asset (the per-asset .sha256 alone no
longer suffices). While no key is pinned (the state until the maintainer creates one), a
manifest is fetched and logged as \"unverified: no release key pinned\" and the per-asset
check decides, exactly as before. CT_AGENT_RELEASE_PUBKEY=<64 hex> pins a private build's
own key instead (it replaces the compiled-in list). CT_AGENT_UPDATE_SKIP_VERIFY=1 bypasses
the manifest check as well, loudly.

Hybrid release signature: a build that pins a hybrid release key (native/release-keys/hybrid.pub)
additionally REQUIRES release-manifest.hybrid with release-manifest.hybrid.sig -- one statement
of every asset's size and sha256 under an Ed25519 AND an ML-DSA-65 signature, both of which must
verify -- and refuses a release without it. CT_AGENT_RELEASE_HYBRID_PUBKEY=<hex> pins a private
build's own hybrid key instead; CT_AGENT_RELEASES_API and CT_AGENT_RELEASE_ROOT point `update`
at a private release stream (what it serves is still held to the pinned keys). An update keeps
the binary it replaces as <binary>.previous; `ct-agent update --rollback` exchanges the two.
Neither happens without the command.

`manifest` (CADS-agent-marketplace: Compose services since Phase 1, Binary executables since
Phase 5 -- K8s remains a reserved, unexecuted schema slot) reads:
    create    CT_MANIFEST_NAME, CT_MANIFEST_VERSION, CT_MANIFEST_BUNDLE_URL,
              CT_MANIFEST_BUNDLE_SHA256 (64 hex), CT_MANIFEST_COMPOSE_FILE (path inside the
              bundle to the compose file for Compose kind, or the executable for Binary kind),
              CT_MANIFEST_VERIFY_SCRIPT, CT_MANIFEST_VERIFY_TIMEOUT_SECS; optional
              CT_MANIFEST_KIND (compose|binary|k8s, default compose), CT_MANIFEST_ENV_VARS
              (`;`-separated NAME:required:description, NAMES only -- never a secret value),
              CT_MANIFEST_EXPIRES_IN_SECS (default 31536000) and CT_MANIFEST_ENVIRONMENT_JSON
              (the manifest's environment contract as JSON, every field optional, `{}` = the
              strictest profile: private loopback, no egress, 1 CPU / 1 GiB / 300 s; it is
              validated here and signed by `sign` -- absent means that same strictest profile,
              never \"unrestricted\"; #183).
              Writes the unsigned JSON to stdout; needs no key and no network.
    sign      CT_MANIFEST_HOLDER_KEY (64 hex ed25519 private key, same format as
              CT_CHANNEL_HOLDER_KEY); manifest JSON from CT_MANIFEST_IN or stdin.
              Writes the signed JSON to stdout; no network.
    publish   Exactly one of: CT_MANIFEST_PUBLISH_URL (https:// object-storage PUT) or
              CT_MANIFEST_REGISTRY_URL (Phase 3 registry POST -- also needs
              CT_MANIFEST_BUNDLE_PATH, the local bundle tarball, and
              CT_MANIFEST_REGISTRY_WRITE_TOKEN). Signed JSON from CT_MANIFEST_IN or stdin.
    activate  CT_MANIFEST_URL (https:// URL or local path), CT_MANIFEST_PROJECT_NAME,
              CT_MANIFEST_WORK_DIR, and exactly one of CT_MANIFEST_TRUST_ALLOWLIST
              (comma-separated 64-hex publisher pubkeys) / CT_MANIFEST_TRUST_ALLOWLIST_FILE
              (one per line); optional CT_MANIFEST_ENV_FILE (KEY=value secrets, supplied
              locally, never from the manifest) and CT_MANIFEST_PROTECTED_NAMES (comma-
              separated substrings this install must never collide with).
              An env_template entry the env file does not set is read from the process
              environment only if its name starts with CT_APP_ or is listed in
              CT_MANIFEST_ENV_PASSTHROUGH (comma-separated, operator-set); other CT_* names
              never. A manifest location on a private/loopback address is refused unless
              CT_MANIFEST_ALLOW_PRIVATE_FETCH=1; a local bundle path named by the manifest must lie
              inside the directory the manifest itself was loaded from (an https:// manifest
              may only name an https:// bundle).
              CT_MANIFEST_WORK_DIR is the PARENT directory: each activation unpacks into
              <CT_MANIFEST_WORK_DIR>/<CT_MANIFEST_PROJECT_NAME>, which must not exist yet or
              must be empty -- a bundle is never unpacked over existing files (#165) -- and
              a successful activation leaves a .ct-agent-activation.json marker there naming
              the manifest it came from. Writes the install report JSON (plus install_dir) to
              stdout and exits non-zero unless the status is \"ok\". Optional Phase 3 registry
              ledger mode: if CT_MANIFEST_REGISTRY_URL is set, a successful activation
              additionally POSTs a ledger-only activation event (also needs
              CT_MANIFEST_REGISTRY_WRITE_TOKEN and CT_MANIFEST_ACTIVATOR_PUBKEY, this agent's
              own 64-hex holder pubkey). Binary kind (#183, phase 1): FAIL CLOSED -- when no
              sandbox backend (bwrap) is usable on this host the activation is refused, naming
              the probe's own failure; CT_ALLOW_UNSANDBOXED=1 is the operator's explicit opt-out
              (the executable then runs unconfined behind a loud warning). The old
              CT_REQUIRE_BINARY_SANDBOX=1 is still accepted and is a no-op. On Windows, binary
              manifests are refused (decision B3); use compose manifests or `manifest plan`.
    plan      The same variables as `activate` (nothing is installed, no directory is created,
              the bundle is not fetched -- only the manifest), plus optional
              CT_MANIFEST_COMPOSE_FILE: for `plan` a LOCAL path to the compose file's text, so
              the static guardrail scan runs against it (absent: the scan is skipped and the
              plan says so). Prints the plan JSON -- backend (the sandbox backend a Binary run
              would use), argv_preview (secret values redacted), compose_overrides (the
              hardening every service must carry) and refusals (EVERY reason `activate` would
              reject it, signature/allowlist first) -- and exits 1 when refusals is non-empty,
              so `manifest plan && manifest activate` means what it looks like it means.
    Run-time controls (CADS-agent-marketplace ADR-0006), for activate/plan/approve/reconcile:
              every activation appends a hash-chained record to CT_MANIFEST_AUDIT_LOG (default
              <CT_MANIFEST_WORK_DIR>/.ct-agent-audit.jsonl) BEFORE anything runs, naming
              CT_MANIFEST_PRINCIPAL (default the OS user); a record that cannot be written refuses
              the activation. CT_MANIFEST_AUDIT_FORWARD_URL (https://, or http:// to loopback)
              also POSTs every record off the host, with the bearer token from
              CT_MANIFEST_AUDIT_FORWARD_TOKEN_FILE; a pre-execution record that cannot be
              forwarded refuses too. CT_MANIFEST_APPROVERS (comma-separated 64-hex pubkeys) turns
              approvals on; CT_MANIFEST_APPROVAL_SCOPE=all|risky is then required,
              CT_MANIFEST_APPROVALS_REQUIRED=N (default 1) asks for N distinct approvers, and
              CT_MANIFEST_APPROVAL lists the approval files (comma-separated), each consumed
              once. CT_MANIFEST_STRICT=1 refuses unknown manifest keys, the deprecated
              CT_REQUIRE_BINARY_SANDBOX, switches set to anything but 1, and (reconcile)
              activations of unknown state.
    approve   CT_MANIFEST_URL, the trust allowlist, CT_MANIFEST_APPROVER_KEY (64-hex private key)
              and CT_MANIFEST_APPROVAL_VALID_SECS (at most a week). Prints the approval JSON.
    reconcile CT_MANIFEST_WORK_DIR, the trust allowlist and CT_MANIFEST_ON_EXPIRY=stop|flag.
              Prints one outcome per activation (valid|stopped|flagged|retry|unknown|not_running);
              exits 1 if a stop failed, 3 if CT_MANIFEST_STRICT=1 refuses an activation of
              unknown state (strict_refused in the JSON says why; the stops it lists happened),
              2 if anything is flagged or unknown, else 0. Run it from a timer:
              deploy/systemd/ct-agent-manifest-reconcile.{service,timer}.
    up        '<link>': https://.../manifest.json#project=NAME&approval=BASE64URL&plan=1 --
              project overrides CT_MANIFEST_PROJECT_NAME, each approval (at most 8, base64url of
              the `approve` JSON) replaces CT_MANIFEST_APPROVAL, plan=1 stops after the plan;
              every other setting is read as for `activate`, and a link naming one (allowlist,
              approvers, scope, work_dir, unsandboxed, strict, ...) is refused. Plans first:
              exits 1 with the plan JSON if it refuses, else activates and prints the report.
    link      CT_MANIFEST_URL, CT_MANIFEST_PROJECT_NAME, optional CT_MANIFEST_APPROVAL
              (comma-separated files, inlined); --plan adds plan=1. Prints the link.

`harness run` (CADS-agent-marketplace Phase 2, bounded local-LLM bundle maintenance) reads:
    CT_HARNESS_TASK_URL_OR_PATH, CT_HARNESS_MANIFEST_URL_OR_PATH (the same manifest reference
    used at `manifest activate` time), CT_HARNESS_BUNDLE_DIR (that manifest's activation
    directory, <CT_MANIFEST_WORK_DIR>/<project_name>; its .ct-agent-activation.json marker
    must name this manifest -- an unmarked directory is refused unless
    CT_HARNESS_ALLOW_UNMARKED_BUNDLE=1, #165), CT_HARNESS_LITELLM_URL,
    CT_HARNESS_LITELLM_KEY_FILE (a budget-capped LiteLLM virtual key, in a file, never inline),
    CT_HARNESS_ALLOWED_MODELS (comma-separated), and exactly one of CT_HARNESS_TRUST_ALLOWLIST /
    CT_HARNESS_TRUST_ALLOWLIST_FILE. The harness may only read/write files inside
    CT_HARNESS_BUNDLE_DIR and rebuild that bundle's own compose file -- no shell access, no
    host-wide filesystem access. Writes the run report JSON to stdout and exits non-zero unless
    the status is \"ok\". The run's transcript goes to <CT_AGENT_STATE_DIR>/harness/
    <manifest_id>.transcript.jsonl ($HOME/.ct-agent with no state dir; refused with neither) --
    outside the bundle, so the audit record is not among the files a task can edit (#183).
    Every run (not --plan) is recorded before the agent loop starts in CT_MANIFEST_AUDIT_LOG
    (default <parent of CT_HARNESS_BUNDLE_DIR>/.ct-agent-audit.jsonl, the activation's own),
    forwarded like an activation's; a record that cannot be written or forwarded refuses it.
    `harness run --plan` (or CT_HARNESS_PLAN=1) performs every pre-flight check, then prints the
    plan for the bundle -- the same JSON as `manifest plan`, scanning the bundle's CURRENT
    compose file -- and exits 1 if it lists a refusal, without calling the model.
    CT_HARNESS_BACKEND=litellm|claude|codex|gemini|ollama|auto (default litellm = everything
    above, unchanged) selects who runs the prompt. claude/codex/gemini launch the agent CLI the
    customer installed and logged in themselves (their own subscription; no credential is read,
    copied or sent -- only PATH lookup and `--version`; CT_HARNESS_LITELLM_* are then not needed,
    and CT_HARNESS_ALLOWED_MODELS is optional); codex/gemini are experimental (explicit choice only). Every CLI runs inside the OS sandbox
    (Seatbelt/bwrap; refused when none is available) with a throw-away HOME holding only that CLI's
    login, outbound only; claude additionally runs --restricted. No host-side rebuild. The macOS
    keychain is unreachable from the sandbox: for claude run `claude setup-token` once, store the
    token in a 0600 file and set CT_HARNESS_CLAUDE_TOKEN_FILE=<that file> (Linux may instead use the
    file-based ~/.claude/.credentials.json login). ollama talks to a
    loopback server (CT_HARNESS_OLLAMA_URL, default http://127.0.0.1:11434/v1; needs
    CT_HARNESS_ALLOWED_MODELS). auto = the first installed supported CLI. `harness backends`
    prints what is detected.

`doctor sandbox` (scimbe/ct-agent#183, decision C1) runs the same sandbox probe `manifest
    activate` runs for a Binary manifest (bwrap: `--version`, then a real sandboxed exec with
    user/pid/net namespaces) and prints `sandbox: available (bwrap)` or `sandbox: UNAVAILABLE`
    with each candidate's failure reason. On Linux it then checks, one ok/FAIL line each with the
    fix attached: bwrap on PATH, /proc/sys/kernel/apparmor_restrict_unprivileged_userns (Ubuntu
    24.04+), /proc/sys/kernel/unprivileged_userns_clone (older Debian) and
    /proc/sys/user/max_user_namespaces; a set CT_ALLOW_UNSANDBOXED=1 is shown as a WARNING. Exit
    0 available, 1 unavailable, 2 on an OS without a Binary-manifest sandbox (compose manifests
    and `manifest plan` only, decision B3). `--json` prints {sandbox_available, backend, tried,
    findings, allow_unsandboxed, os} instead. No configuration; nothing is installed or changed.

SSH through the tunnel (scimbe/ct-agent#204), like cloudflared's `access ssh`. Two halves:
    Origin host: run the agent with CT_AGENT_MODE=browser, CT_AGENT_HOSTNAME=<hostname>,
        CT_AGENT_ORIGIN=127.0.0.1:22 and CT_AGENT_ORIGIN_TLS=terminate. The agent then terminates
        the client's TLS ITSELF with the hostname's own certificate (an sshd cannot) and forwards
        the SSH plaintext to sshd. The pair is read from CT_AGENT_TLS_CERT / CT_AGENT_TLS_KEY,
        defaulting to <CT_ACME_CERT_OUT_DIR or /shared/acme-cert>/fullchain.pem and privkey.pem
        -- exactly what `ct-agent certificate` renews -- and reloaded when either file changes
        (checked at most every 30 s; a failed reload keeps the previous pair and logs once). The
        agent fails at startup if terminate is set and the pair cannot be loaded. Only a stream
        that starts with a TLS ClientHello is terminated; plain bytes (an Edge that already
        stripped TLS) are forwarded raw as before, so `passthrough` (the default) and an HTTPS
        Origin are unaffected. Any other CT_AGENT_ORIGIN_TLS value is an error.
    Owner authentication (scimbe/ct-agent#214) is ON by default: before any SSH byte reaches
        sshd, the client must answer the agent's challenge with the owner key. The terminate-mode
        agent keeps that key in <CT_AGENT_STATE_DIR>/ssh-owner.key, creating it on first start
        (without a state dir it refuses to start); `ct-agent ssh-owner show` prints it, `init`
        creates it if absent. CT_AGENT_SSH_OWNER_AUTH=off disables the check, leaving sshd's own
        authentication as the only gate.
    Client: `ct-agent ssh-config <hostname> [--user <name>] --owner-key <hex> >> ~/.ssh/config`
        (the hex key from `ssh-owner show`; stored as ~/.ssh/ct-agent-<hostname>.owner, mode 0600;
        or point at an existing file with --owner-key-file, or set CT_AGENT_SSH_OWNER_KEY), then
        plain `ssh <hostname>`. ssh runs `ct-agent ssh <hostname>` as its ProxyCommand: TLS to
        <hostname>:443 (SNI = hostname, TLS 1.3/1.2, no ALPN) trusting the public roots plus
        every certificate in --ca, piping ssh's stdin/stdout through the session. Diagnostics go
        to stderr prefixed `ct-agent ssh:`; stdout is the SSH byte stream and carries nothing else.
    Agent key (scimbe/ct-agent#524): an edge that holds issuer keys can require that whoever registers
        a tunnel proves it holds the key an issuer bound to that routing token (role 'V'); knowing the
        token is then not enough. The key is in CT_AGENT_KEY_FILE and the issuer's signed binding in
        CT_AGENT_KEY_BINDING_FILE (defaults <CT_AGENT_STATE_DIR>/agent-key.key and agent-key.binding;
        both are re-read at every registration, so a renewed binding needs no restart). Without a key
        the agent registers exactly as before. `ct-agent agent-key init` creates the key and prints its
        public key (hex), which the issuer binds to the token; `agent-key show` prints it again;
        `agent-key install <binding-file>` checks a binding against the key (and CT_AGENT_TOKEN, when
        set) and stores it. An edge that does not know the proof, or does not trust the binding's
        issuer, is served the old registration for 5 minutes before the proof is tried again.
        After the owner resets the tunnel's key in the portal the old key is burned for good and the
        portal shows a one-time code: `agent-key init --force` makes a new key (the old file is kept
        beside it), then `agent-key enrol --reset-code-file <file>` (or `--reset-code-stdin`) binds
        it with the code -- never a code on the command line. A container sets
        CT_AGENT_KEY_RESET_CODE_FILE to a mounted file instead; the running agent uses it when its
        plain request is refused.
        Redundant agents of one token share one key file: the edge pins one key per tunnel.
";


/// ct-agent#175: `local-auth set` reading its password from an interactive terminal -- echo is
/// switched off around the read (via libc `tcgetattr`/`tcsetattr`, no new dependency) and
/// restored afterwards, whatever the outcome. The resolution order itself is
/// `ct_agent::local_auth::resolve_password`; this only wraps the stdin read.
#[cfg(unix)]
fn read_password_without_echo(
    argv: Option<&str>,
    env: Option<String>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    struct EchoOff(libc::termios);
    impl Drop for EchoOff {
        fn drop(&mut self) {
            // SAFETY: restoring the exact termios we read from the same fd; a failure here is
            // ignored on purpose (nothing more to do about it at exit).
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0);
            }
        }
    }
    // SAFETY: termios is a plain C struct that tcgetattr fully initialises on success; both
    // calls only touch our own stdin fd.
    let restore = unsafe {
        let mut term: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(libc::STDIN_FILENO, &mut term) != 0 {
            return Err(format!("local-auth set: cannot read terminal attributes: {}", std::io::Error::last_os_error()).into());
        }
        let saved = term;
        term.c_lflag &= !libc::ECHO;
        if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &term) != 0 {
            return Err(format!("local-auth set: cannot disable terminal echo: {}", std::io::Error::last_os_error()).into());
        }
        EchoOff(saved)
    };
    eprint!("Password (input hidden): ");
    let result = ct_agent::local_auth::resolve_password(argv, env, std::io::stdin().lock());
    drop(restore);
    eprintln!();
    Ok(result?)
}

/// ct-agent#175, non-Unix: std has no portable echo control and libc's termios is Unix-only,
/// so the prompt says the input stays visible (documented limitation, no silent claim of
/// hiding it).
#[cfg(not(unix))]
fn read_password_without_echo(
    argv: Option<&str>,
    env: Option<String>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    eprint!("Password (WARNING: input is NOT hidden on this platform): ");
    Ok(ct_agent::local_auth::resolve_password(argv, env, std::io::stdin().lock())?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Post-quantum hybrid TLS key exchange (X25519MLKEM768) for every rustls config of this
    // process, before anything builds one: with libp2p-tls in the build, rustls has two
    // providers compiled and no implicit default. CT_TLS_PQ_ONLY=1 drops the classical
    // fallback (ct_common::tls_provider).
    ct_common::tls_provider::install_default();
    // #248-follow: opt-in only -- quinn and libp2p already emit their own `tracing`
    // spans/events (DCUtR handshake attempts, QUIC connection state, etc.), but with no
    // subscriber installed they go nowhere no matter what env var is set. `RUST_LOG`
    // absent -> zero behavior change (no subscriber installed at all), same off-by-default
    // pattern as `CT_DEBUG_A2A_TIMING`.
    if let Some(warning) = ct_agent::events::blank_state_dir_warning(|k| std::env::var(k).ok()) {
        eprintln!("{warning}");
    }
    if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .init();
    }
    // #248: mark actual process start before anything else, so the always-on
    // uptime/bytes status line (ct_agent::channel_run::traffic_status_line) reports
    // real process uptime even for a long-lived --serve process's first session.
    ct_agent::channel_run::mark_process_start();
    if matches!(std::env::args().nth(1).as_deref(), Some("--help") | Some("-h")) {
        print!("{USAGE}");
        return Ok(());
    }
    // scimbe/ct-agent#14: no way to ask a binary what it is was the second, bigger cost in a
    // real version-skew debugging session (see #12) -- the first thing anyone types to check
    // whether they have the right build now actually works, instead of falling through to the
    // default serve path and hanging.
    if matches!(std::env::args().nth(1).as_deref(), Some("--version") | Some("-V")) {
        println!("ct-agent {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    // `mesh-pq` subcommand (profile mesh-pq, mesh_pq.rs): key file and descriptor for the hybrid
    // suite ct-e2e/1. Pure local compute; the key file is the only secret and is never printed.
    if std::env::args().nth(1).as_deref() == Some("mesh-pq") && std::env::args().nth(2).as_deref() == Some("status") {
        // What CT_MESH_E2E / CT_TUNNEL_E2E (and their deadlines) of this environment mean now.
        let json = match std::env::args().nth(3).as_deref() {
            None => false,
            Some("--json") if std::env::args().nth(4).is_none() => true,
            Some(other) => return Err(format!("unrecognized `ct-agent mesh-pq status` option {other:?} -- expected `--json`").into()),
        };
        match ct_agent::mesh_pq::status(json)? {
            Some(text) => println!("{text}"),
            None if json => println!("{}", serde_json::json!({ "channel_sessions": { "configured": "classic", "effective": "classic", "answers_classic": true }, "tunnels": { "configured": "classic", "effective": "classic", "answers_classic": true } })),
            None => println!("channel sessions  classic\ntunnels           classic"),
        }
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("mesh-pq") {
        let key_path = std::env::var("CT_MESH_PQ_KEY").map_err(|_| "mesh-pq requires CT_MESH_PQ_KEY (the key file)")?;
        match std::env::args().nth(2).as_deref() {
            Some("keygen") if std::env::args().nth(3).is_none() => {
                ct_agent::mesh_pq::keygen(&key_path)?;
                eprintln!("ct-agent mesh-pq: wrote {key_path}");
                return Ok(());
            }
            Some("descriptor") if std::env::args().nth(4).is_none() => {
                let noise_public = match std::env::args().nth(3) {
                    // 64 hex characters: the Noise public key itself. Anything else: the path of a
                    // capability file, whose Origin Identity is the Noise key a client pins.
                    Some(arg) => match ct_common::hex::decode_array::<32>(arg.trim()) {
                        Some(key) => key,
                        None => {
                            let bytes = std::fs::read(&arg)
                                .map_err(|e| format!("mesh-pq descriptor: {arg} is neither 64 hex nor a readable capability file ({e})"))?;
                            ct_common::Capability::decode(&bytes)
                                .map_err(|_| format!("mesh-pq descriptor: {arg} is not a capability file"))?
                                .origin
                                .0
                        }
                    },
                    None => {
                        let private = std::env::var("CT_CHANNEL_NOISE_KEY").map_err(|_| {
                            "mesh-pq descriptor: give the Noise public key (64 hex) or set CT_CHANNEL_NOISE_KEY"
                        })?;
                        let private = ct_common::hex::decode_array::<32>(private.trim())
                            .ok_or("CT_CHANNEL_NOISE_KEY is 64 hex characters")?;
                        ct_agent::mesh_pq::noise_public_of(&private, &key_path)?
                    }
                };
                let descriptor = ct_agent::mesh_pq::descriptor(&key_path, noise_public)?;
                println!("{}", descriptor.encode());
                eprintln!("ct-agent mesh-pq: fingerprint {}", descriptor.fingerprint_display());
                return Ok(());
            }
            other => {
                return Err(format!(
                    "unrecognized `ct-agent mesh-pq` invocation ({other:?}) -- expected `keygen`, \
                     `status [--json]` or `descriptor [<noise-public-hex> | <capability file>]`"
                )
                .into())
            }
        }
    }
    // Profile mesh-pq: validate CT_MESH_E2E / CT_TUNNEL_E2E before anything opens a session. A
    // value that cannot be honoured stops the process here; it never ends in a classic session.
    if let Some(line) = ct_agent::mesh_pq::startup_line()? {
        eprintln!("{line}");
    }
    // `rotate` subcommand (#12 K4): rotate the origin key while KEEPING the
    // routing token, then exit. Re-mints the capability (same token, new origin),
    // retires the old key into CT_AGENT_ORIGIN_KEY_DIR, and promotes the new key.
    // Restart the agent (with that dir set) to serve both identities.
    if std::env::args().nth(1).as_deref() == Some("rotate") {
        let key_path = std::env::var("CT_AGENT_ORIGIN_KEY")
            .map_err(|_| "rotate requires CT_AGENT_ORIGIN_KEY (the primary key path)")?;
        let cap_out = std::env::var("CT_AGENT_CAPABILITY_OUT")
            .unwrap_or_else(|_| "/shared/capability.bin".to_string());
        let dir = std::env::var("CT_AGENT_ORIGIN_KEY_DIR")
            .map_err(|_| "rotate requires CT_AGENT_ORIGIN_KEY_DIR (the retired-key dir)")?;
        let new_cap = ct_agent::capability::rotate_origin_key(&key_path, &cap_out, &dir)?;
        eprintln!(
            "ct-agent: rotated origin key — new capability at {cap_out} (same token, new origin); \
             old key retired to {dir}. Restart the agent to serve both, then distribute the new \
             capability and remove the retired key once the window closes."
        );
        let _ = new_cap;
        return Ok(());
    }

    // `login` subcommand: RFC 8628 OAuth 2.0 Device Authorization Grant against the
    // realm's public `ct-agent-cli` client (device grant enabled, no client secret),
    // so an operator no longer has to open the portal in a browser and hand-copy a
    // bearer token into CT_OIDC_TOKEN. Prints a verification URL + code, polls until
    // authorized, and stores the token locally (see `ct_agent::login`'s doc comment
    // for exactly where) -- `channel register`/`channel allowlist` pick it up
    // automatically via `ct_agent::login::resolve_oidc_token` whenever CT_OIDC_TOKEN
    // is not explicitly set in the environment.
    if std::env::args().nth(1).as_deref() == Some("login") {
        let cfg = ct_agent::login::LoginConfig::from_env()?;
        ct_agent::login::run_login(cfg).await?;
        return Ok(());
    }

    // `signup <name>` (anti-abuse repeat-signup mitigation): self-service tunnel
    // creation against CADS-Tunnel's `POST /me/signup`, authenticated with the
    // OIDC token `login` already obtained -- see `ct_agent::signup`'s own doc for
    // why this deliberately does NOT chain into serving in this same process
    // (unlike `onboard`, below, whose join-token flow this codebase already has
    // deep serve-bootstrap wiring for).
    if std::env::args().nth(1).as_deref() == Some("signup") {
        let name = std::env::args()
            .nth(2)
            .ok_or("ct-agent signup requires a tunnel name: ct-agent signup <name>")?;
        let cp_url = std::env::var("CT_AGENT_CP_URL")
            .map_err(|_| "ct-agent signup requires CT_AGENT_CP_URL (the control-plane base URL)")?;
        let result = ct_agent::signup::run_signup(&cp_url, &name).await?;
        eprintln!(
            "ct-agent: signed up -- set CT_AGENT_TOKEN={} and run `ct-agent` to start serving{}",
            result.routing_token,
            result
                .hostname
                .as_deref()
                .map(|h| format!(" (hostname: {h})"))
                .unwrap_or_default(),
        );
        return Ok(());
    }

    // `update` subcommand (operator-directed hardening pass, Q7): check GitHub's
    // releases API for a newer tag than this binary's own CARGO_PKG_VERSION and,
    // if one exists, download the matching platform asset and replace the
    // running binary with it. Independent of (and complementary to)
    // `scripts/setup.sh`'s install_docker(), which resolves the latest release
    // tag at INSTALL time for a fresh Docker build -- this is the host-native
    // counterpart for an already-running install updating itself in place.
    // With arguments (`--version`, `--channel`, `--rollback`, `--check`) the same command
    // installs a named release or puts the replaced binary back; a bare `update` is the
    // check against the latest release it has always been. `self-update` is the same command.
    if matches!(std::env::args().nth(1).as_deref(), Some("update") | Some("self-update")) {
        let argv: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(ct_agent::self_update::command(env!("CARGO_PKG_VERSION"), &argv).await);
    }

    // ct-wrap (profile legacy-forward): `expose` offers local services over a channel with
    // the hybrid suite ct-e2e/1, `wrap` reaches them on local ports. Commands of their own;
    // nothing below this block is touched by them.
    {
        let argv: Vec<String> = std::env::args().skip(1).collect();
        let code = match argv.first().map(String::as_str) {
            Some("expose") => Some(ct_agent::wrap::cli::expose_command(&argv[1..]).await),
            Some("wrap") => Some(ct_agent::wrap::cli::wrap_command(&argv[1..]).await),
            Some("release-manifest") => Some(ct_agent::wrap::release::command(&argv[1..])),
            // The first channel with one command per side (`channel open|join|call|tools`) and
            // its tools in an MCP client (`mcp`); every other `channel` subcommand falls through.
            Some("channel" | "mcp") => ct_agent::wrap::cli::first_channel_command(&argv).await,
            _ => None,
        };
        if let Some(code) = code {
            std::process::exit(code);
        }
    }

    // Signed topologies (preview, scaffold): `topology` and `node`. Each answers for itself --
    // the command table lives in `ct_agent::topology`, so no later package edits this file.
    {
        let argv: Vec<String> = std::env::args().skip(1).collect();
        let code = match argv.first().map(String::as_str) {
            Some("topology") => Some(ct_agent::topology::topology_command(&argv[1..]).await),
            Some("node") => Some(ct_agent::topology::node_command(&argv[1..]).await),
            _ => None,
        };
        if let Some(code) = code {
            std::process::exit(code);
        }
    }

    // `status` (ct-agent#178): the live /status document from a running agent's metrics
    // listener, or -- without one configured -- the tail of the on-disk event ring.
    if std::env::args().nth(1).as_deref() == Some("status") {
        ct_agent::status::run_status_command().await?;
        return Ok(());
    }

    // `doctor sandbox` (scimbe/ct-agent#183, decision C1): can THIS host run a sandboxed Binary
    // activation, and if not, what to fix. The probe spawns bwrap, so it runs on the blocking
    // pool like `manifest plan`'s does; the exit code is the verdict (0/1/2, see USAGE) and an
    // unknown argument prints the doctor's own usage and exits 2 (#239 discipline, in `doctor`).
    if std::env::args().nth(1).as_deref() == Some("doctor") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let code = tokio::task::spawn_blocking(move || ct_agent::doctor::run_doctor(&args))
            .await
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { format!("doctor task failed: {e}").into() })?;
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }

    // `ssh` (scimbe/ct-agent#204): the OpenSSH ProxyCommand. stdout IS the SSH byte stream, so
    // every diagnostic goes to stderr with the `ct-agent ssh:` prefix (ssh shows it to the user)
    // and the exit code is 1 -- never tokio-main's `Error: ..` rendering, never a usage dump on
    // stdout. An argument error prints the subcommand's own usage (stderr) above the message.
    if std::env::args().nth(1).as_deref() == Some("ssh") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let parsed = match ct_agent::ssh_access::parse_ssh_args(&args) {
            Ok(p) => p,
            Err(e) => {
                eprint!("{}", ct_agent::ssh_access::SSH_USAGE);
                eprintln!("{} {e}", ct_agent::ssh_access::STDERR_PREFIX);
                std::process::exit(1);
            }
        };
        if let Err(e) = ct_agent::ssh_access::run_ssh(&parsed).await {
            eprintln!("{} {e}", ct_agent::ssh_access::STDERR_PREFIX);
            std::process::exit(1);
        }
        return Ok(());
    }

    // `ssh-config` (scimbe/ct-agent#204): print the stanza for ~/.ssh/config. The stanza is the
    // whole stdout so `>> ~/.ssh/config` works; errors follow the `ssh` conventions above.
    if std::env::args().nth(1).as_deref() == Some("ssh-config") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        match ct_agent::ssh_access::parse_ssh_config_args(&args) {
            Ok(mut parsed) => {
                // ct-agent#379: `--owner-key <hex>` on the command line is visible in `ps` and
                // shell history -- deprecated, kept for one release, same reasoning as #175's
                // argv password. `--owner-key -` (stdin) and CT_AGENT_SSH_OWNER_KEY are not.
                if ct_agent::ssh_access::owner_key_is_from_argv(parsed.owner_key.as_deref()) {
                    eprintln!(
                        "ct-agent: WARNING: passing --owner-key as a command-line argument is deprecated \
                         (visible in `ps` and shell history) -- use `--owner-key -` (reads stdin) or set \
                         {} instead; the argv form will be removed in a later release (ct-agent#379)",
                        ct_agent::ssh_owner::OWNER_KEY_ENV
                    );
                }
                // scimbe/ct-agent#214: the resolved key is stored as a 0600 file next to the
                // user's ssh config and referenced from the stanza; the stanza never carries it.
                if parsed.owner_key_file.is_none() {
                    let env_key = std::env::var(ct_agent::ssh_owner::OWNER_KEY_ENV).ok();
                    if let Some(hex) =
                        ct_agent::ssh_access::resolve_ssh_config_owner_key(parsed.owner_key.as_deref(), env_key, std::io::stdin())
                            .map_err(|e| format!("ct-agent ssh-config: {e}"))?
                    {
                        let home = std::env::var("HOME").map_err(|_| "ct-agent ssh-config --owner-key: HOME is not set")?;
                        let path = ct_agent::ssh_access::default_owner_key_file(std::path::Path::new(&home), &parsed.hostname);
                        let key = ct_agent::ssh_owner::OwnerKey::from_hex(&hex).map_err(|e| format!("ct-agent ssh-config: {e}"))?;
                        key.save(&path).map_err(|e| format!("ct-agent ssh-config: {e}"))?;
                        eprintln!("ct-agent ssh-config: owner key stored in {} (0600)", path.display());
                        parsed.owner_key_file = Some(path);
                    }
                }
                parsed.owner_key = None;
                print!("{}", ct_agent::ssh_access::render_ssh_config(&parsed));
            }
            Err(e) => {
                eprint!("{}", ct_agent::ssh_access::SSH_USAGE);
                eprintln!("ct-agent ssh-config: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    // `agent-key init|show|install` (scimbe/ct-agent#524): manage the key the agent proves to the
    // edge. `init` creates it if there is none and prints its public key (hex, stdout) -- the
    // value an issuer binds to the routing token; `show` prints the same and what is installed;
    // `install <file>` stores a binding after checking it against the key (and CT_AGENT_TOKEN).
    if std::env::args().nth(1).as_deref() == Some("agent-key") {
        let sub = std::env::args().nth(2).unwrap_or_default();
        let files = ct_agent::agent_key::AgentKeyFiles::from_env_with(&|k| std::env::var(k).ok())?.ok_or(
            "ct-agent agent-key: set CT_AGENT_STATE_DIR, or CT_AGENT_KEY_FILE and CT_AGENT_KEY_BINDING_FILE",
        )?;
        match sub.as_str() {
            "init" => {
                if std::env::args().skip(3).any(|a| a == "--force") {
                    // After an owner's reset: the old key is burned for this tunnel; make a new one.
                    let (id, moved) = ct_agent::agent_key::replace_key(&files.key).map_err(|e| format!("ct-agent agent-key: {e}"))?;
                    if let Some(old) = moved {
                        eprintln!("ct-agent agent-key: the previous key was kept as {}", old.display());
                    }
                    eprintln!("ct-agent agent-key: generated {}", files.key.display());
                    println!("{}", ct_agent::agent_key::public_key_hex(&id));
                } else {
                    let (id, created) = ct_agent::agent_key::init_key(&files.key).map_err(|e| format!("ct-agent agent-key: {e}"))?;
                    eprintln!("ct-agent agent-key: {} {}", if created { "generated" } else { "already present at" }, files.key.display());
                    println!("{}", ct_agent::agent_key::public_key_hex(&id));
                }
            }
            "enrol" => {
                // The owner's one-time reset code comes from a file or from standard input -- never
                // from the command line (it would sit in the process list and the shell history).
                let args: Vec<String> = std::env::args().skip(3).collect();
                let mut code: Option<String> = None;
                let mut it = args.iter();
                while let Some(a) = it.next() {
                    match a.as_str() {
                        "--reset-code-file" => {
                            let path = it.next().ok_or("ct-agent agent-key enrol: --reset-code-file needs a path")?;
                            code = Some(ct_agent::agent_key_enrol::read_reset_code_file(std::path::Path::new(path))?);
                        }
                        "--reset-code-stdin" => {
                            let mut text = String::new();
                            std::io::Read::read_to_string(&mut std::io::Read::take(std::io::stdin(), 1024), &mut text)?;
                            code = Some(ct_agent::agent_key_enrol::code_from_text(&text).ok_or("ct-agent agent-key enrol: no reset code on standard input")?);
                        }
                        other => return Err(format!("ct-agent agent-key enrol: unknown option '{other}' (expected --reset-code-file <path> or --reset-code-stdin)").into()),
                    }
                }
                if code.is_none() {
                    if let Some(p) = std::env::var_os(ct_agent::agent_key_enrol::RESET_CODE_FILE_ENV).filter(|p| !p.is_empty()) {
                        code = Some(ct_agent::agent_key_enrol::read_reset_code_file(std::path::Path::new(&p))?);
                    }
                }
                let token = std::env::var("CT_AGENT_TOKEN")
                    .ok()
                    .and_then(|s| parse_routing_token_hex(&s))
                    .ok_or("ct-agent agent-key enrol: set CT_AGENT_TOKEN to the tunnel's routing token")?;
                let cp_url = ct_agent::agent_key_enrol::cp_url_from_env_with(&|k| std::env::var(k).ok())
                    .ok_or("ct-agent agent-key enrol: set CT_AGENT_CP_URL to the control plane's address")?;
                let done = ct_agent::agent_key_enrol::enrol_once(&files, &cp_url, &token, code.as_deref())
                    .await
                    .map_err(|e| format!("ct-agent agent-key enrol: {e}"))?;
                eprintln!("ct-agent agent-key: {done}");
            }
            "show" => {
                let id = ct_agent::identity::AgentIdentity::load_secret_from(&files.key)
                    .map_err(|e| format!("ct-agent agent-key: {}: {e} (`ct-agent agent-key init` creates it)", files.key.display()))?;
                println!("{}", ct_agent::agent_key::public_key_hex(&id));
                match std::fs::read(&files.binding).ok().and_then(|b| ct_common::agent_binding::SignedAgentBinding::decode(&b).ok()) {
                    Some(b) => eprintln!(
                        "ct-agent agent-key: binding {} for tunnel '{}', issued at {}, expires at {} (unix time)",
                        files.binding.display(),
                        b.binding.tunnel_id,
                        b.binding.issued_at,
                        b.binding.expires_at
                    ),
                    None => eprintln!("ct-agent agent-key: no usable binding at {}", files.binding.display()),
                }
            }
            "install" => {
                let source = std::env::args().nth(3).ok_or("ct-agent agent-key install: give the binding file")?;
                let token = match std::env::var("CT_AGENT_TOKEN") {
                    Ok(s) if !s.trim().is_empty() => Some(parse_routing_token_hex(&s).ok_or("CT_AGENT_TOKEN is not a valid routing token")?),
                    _ => None,
                };
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
                let b = ct_agent::agent_key::install_binding(&files, std::path::Path::new(&source), token.as_ref(), now)
                    .map_err(|e| format!("ct-agent agent-key install: {e}"))?;
                eprintln!("ct-agent agent-key: installed {} (expires at unix time {})", files.binding.display(), b.binding.expires_at);
            }
            other => {
                eprintln!("ct-agent agent-key: unknown subcommand '{other}' (expected init [--force]|show|install <binding-file>|enrol [--reset-code-file <path>|--reset-code-stdin])");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    // `ssh-owner show|init` (scimbe/ct-agent#214): the agent host's owner key. `show` prints the
    // key the serve loop uses (hex, one line, stdout); `init` creates it if there is none yet, so
    // the key can be handed to the client before the agent's first start in terminate mode.
    if std::env::args().nth(1).as_deref() == Some("ssh-owner") {
        let sub = std::env::args().nth(2).unwrap_or_default();
        let dir = ct_agent::events::state_dir().ok_or("ct-agent ssh-owner: set CT_AGENT_STATE_DIR (or HOME)")?;
        let path = ct_agent::ssh_owner::OwnerKey::path_in(&dir);
        match sub.as_str() {
            "show" => match ct_agent::ssh_owner::OwnerKey::load(&path).map_err(|e| format!("ct-agent ssh-owner: {e}"))? {
                Some(k) => println!("{}", k.to_hex()),
                None => {
                    eprintln!(
                        "ct-agent ssh-owner: no owner key at {} yet (the agent generates one at its first start in \
                         terminate mode; `ct-agent ssh-owner init` creates it now)",
                        path.display()
                    );
                    std::process::exit(1);
                }
            },
            "init" => {
                let (k, generated) = ct_agent::ssh_owner::OwnerKey::load_or_generate(&dir).map_err(|e| format!("ct-agent ssh-owner: {e}"))?;
                eprintln!("ct-agent ssh-owner: {} {}", if generated { "generated" } else { "already present at" }, path.display());
                println!("{}", k.to_hex());
            }
            other => {
                eprint!("{}", ct_agent::ssh_access::SSH_USAGE);
                eprintln!("ct-agent ssh-owner: unknown subcommand '{other}' (expected show|init)");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    // `local-auth set|reset|rotate` (operator-directed hardening pass, Kali-
    // inspired generic credential gate): manage the credential CT_AGENT_LOCAL_AUTH
    // checks against, without starting the serve loop. `set` takes an explicit
    // user/password (provisioning option C -- an operator-chosen credential);
    // `reset`/`rotate` are the same operation under two names, generating a
    // fresh random one and printing it exactly once (the same shape as
    // first-boot generation in `run_agent`'s startup path) -- `rotate` is the
    // name an operator reaches for after a suspected leak, `reset` after
    // losing the original. Both need CT_AGENT_STATE_DIR (or, for `set`, any
    // writable dir -- but CT_AGENT_STATE_DIR is what the live serve path
    // reads back, so anywhere else silently would not take effect).
    if std::env::args().nth(1).as_deref() == Some("local-auth") {
        let state_dir = ct_agent::events::configured_state_dir()
            .ok_or("ct-agent local-auth requires CT_AGENT_STATE_DIR")?;
        let state_dir = std::path::Path::new(&state_dir);
        match std::env::args().nth(2).as_deref() {
            Some("set") => {
                let user = std::env::args()
                    .nth(3)
                    .ok_or("usage: ct-agent local-auth set <user> [-]  (password from stdin or CT_LOCAL_AUTH_PASSWORD)")?;
                // ct-agent#175: the password no longer belongs on the command line (visible in
                // `ps` and shell history). Resolution order: an explicit argv password (kept for
                // one release, with a warning), `-`/no argument -> CT_LOCAL_AUTH_PASSWORD, else
                // one line from stdin (prompted without echo when stdin is a terminal).
                let argv_password = std::env::args().nth(4);
                let env_password = std::env::var(ct_agent::local_auth::PASSWORD_ENV).ok();
                if ct_agent::local_auth::password_is_from_argv(argv_password.as_deref()) {
                    eprintln!(
                        "ct-agent: WARNING: passing the password as a command-line argument is deprecated \
                         (visible in `ps` and shell history) -- pipe it on stdin (`local-auth set <user> -`) \
                         or set {} instead; the argv form will be removed in a later release (ct-agent#175)",
                        ct_agent::local_auth::PASSWORD_ENV
                    );
                }
                let prompt = ct_agent::local_auth::password_needs_stdin(argv_password.as_deref(), env_password.is_some())
                    && std::io::IsTerminal::is_terminal(&std::io::stdin());
                let password = if prompt {
                    read_password_without_echo(argv_password.as_deref(), env_password)?
                } else {
                    ct_agent::local_auth::resolve_password(argv_password.as_deref(), env_password, std::io::stdin().lock())?
                };
                ct_agent::local_auth::set_credential(state_dir, &user, &password)?;
                eprintln!("ct-agent: local-auth credential set for user '{user}'");
            }
            Some("reset") | Some("rotate") => {
                let printed = ct_agent::local_auth::reset_credential(state_dir)?;
                eprintln!(
                    "ct-agent: local-auth credential regenerated -- shown ONCE, not \
                     recoverable after this:\n\n{printed}\n"
                );
            }
            // Share links (#185): a time-boxed, revocable way in that is NOT the
            // credential -- see ct_agent::local_auth's module doc. The serving
            // agent re-reads the links file on every check, so these take effect
            // without a restart.
            Some("link") => {
                let args: Vec<String> = std::env::args().skip(3).collect();
                let parsed = ct_agent::local_auth::parse_link_args(&args)?;
                let store = ct_agent::local_auth::LinkStore::new(state_dir);
                let minted = store.mint(parsed.ttl, parsed.single_use, &parsed.label)?;
                eprintln!("{}\n", minted.announcement(parsed.ttl));
            }
            Some("links") => {
                let store = ct_agent::local_auth::LinkStore::new(state_dir);
                let links = store.list()?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                eprintln!("ct-agent: {} share link(s) in {:?}:", links.len(), store.path());
                for l in &links {
                    eprintln!(
                        "  {}  {:<26}  expires_at={}  once={}  used_at={}  label={:?}",
                        l.id,
                        l.status(now),
                        l.expires_at,
                        if l.single_use { "yes" } else { "no" },
                        l.used_at.map(|t| t.to_string()).unwrap_or_else(|| "-".to_string()),
                        l.label,
                    );
                }
            }
            Some("link-revoke") => {
                let id = std::env::args().nth(3).ok_or("usage: ct-agent local-auth link-revoke <id>")?;
                let store = ct_agent::local_auth::LinkStore::new(state_dir);
                let revoked = store.revoke(&id)?;
                eprintln!(
                    "ct-agent: local-auth share link {} revoked (label {:?}) -- its URL and its cookie no longer work",
                    revoked.id, revoked.label
                );
            }
            _ => {
                return Err("usage: ct-agent local-auth set <user> [<password>|-] | reset | rotate | \
                            link --ttl <duration> [--once] [--label <text>] | links | link-revoke <id>"
                    .into())
            }
        }
        return Ok(());
    }

    // `relay-node` subcommand (#136): run the Circuit-Relay v2 + DCUtR relay node --
    // the internal-only counterpart to CADS-Tunnel's edge `:443` relay-gate leg
    // (`crates/edge/src/relay_gate.rs`), which pre-authorizes every connection (grant +
    // possession) BEFORE ever splicing a byte here. This relay's own protocol-level
    // acceptance stays deliberately unguarded (see `ct_agent::p2p::nat_lab_relay`'s doc
    // comment) -- network isolation, not anything checked in this process, is the gate.
    // Never bind CT_RELAY_LISTEN to a publicly reachable address directly.
    if std::env::args().nth(1).as_deref() == Some("relay-node") {
        // ct-agent#100: the example here used to show a bind-all address
        // (/ip4/0.0.0.0/tcp/4437), contradicting the "never bind this to a publicly
        // reachable address" warning immediately above -- an operator skimming past the
        // comment to just copy the error message's example could bind exactly the wrong
        // thing. A loopback/internal-only placeholder can't be misread as guidance to
        // expose this port.
        let listen = std::env::var("CT_RELAY_LISTEN")
            .map_err(|_| "relay-node requires CT_RELAY_LISTEN (an internal-only address, e.g. /ip4/127.0.0.1/tcp/4437 -- never a publicly reachable one)")?;
        // ct-agent#173: the warning above is now enforced. A non-internal listen address is
        // refused unless CT_RELAY_ALLOW_PUBLIC_BIND=1 says the operator meant it; either way
        // the decision is logged so a public relay never appears by accident.
        let allow_public = ct_agent::envflag::env_flag(ct_agent::p2p::RELAY_ALLOW_PUBLIC_BIND_ENV, false);
        match ct_agent::p2p::relay_listen_policy(&listen, allow_public) {
            Ok(true) => eprintln!("ct-agent relay-node: binding {listen} (internal address, ct-agent#173 policy: ok)"),
            Ok(false) => eprintln!(
                "ct-agent relay-node: WARNING binding {listen}, which is NOT an internal address -- allowed only \
                 because {}=1 is set; this relay is unguarded and is now reachable by anyone who can reach that \
                 address (ct-agent#173)",
                ct_agent::p2p::RELAY_ALLOW_PUBLIC_BIND_ENV
            ),
            Err(reason) => {
                eprintln!("ct-agent relay-node: {reason}");
                return Err(reason.into());
            }
        }
        ct_agent::p2p::nat_lab_relay(&listen).await?;
        return Ok(());
    }

    // `certificate` subcommand (ADR-0003): obtain (and keep renewed) a real,
    // publicly-trusted certificate for this tunnel's hostname via ACME DNS-01 --
    // the agent's own private key never leaves this machine; the operator only
    // ever sees the DNS-01 challenge value, via the control plane's
    // /agent/dns01-challenge (proven by this tunnel's own routing token, never
    // a DNS credential). Writes fullchain.pem/privkey.pem where the origin's own
    // webserver (Caddy) already expects a static cert pair, and re-checks every
    // few hours, only actually contacting the ACME server once renewal is due.
    if std::env::args().nth(1).as_deref() == Some("certificate") {
        let config = ct_agent::acme_orchestrate::AcmeCertConfig::from_env()?;
        ct_agent::acme_orchestrate::run_renewal_loop(config).await;
    }

    // `channel` subcommand (#72 AF4 / #98/#100): bring this agent up as one side of
    // an Agent-Fabric A2A channel and pipe stdin/stdout over the encrypted Noise_IK
    // tunnel to the paired peer. Config comes from CT_CHANNEL_* so it fits a one-liner.
    if std::env::args().nth(1).as_deref() == Some("channel") {
        // #117 `ct-agent channel init`: mint a fresh channel identity LOCALLY and print
        // the copy-pasteable env block (private keys never leave this machine — the
        // self-service, provider-blind alternative to hand-crafted keys / central
        // provisioning). The participant `eval`s it, hands the public keys to the
        // operator, then runs `ct-agent channel` with the operator-supplied grant.
        if std::env::args().nth(2).as_deref() == Some("init") {
            print!("{}", ct_agent::channel_run::ChannelIdentity::generate().env_block());
            return Ok(());
        }
        // #117 `ct-agent channel operator-init`: mint a channel OPERATOR key locally and
        // print its env block (the operator authorizes a channel + signs member grants).
        if std::env::args().nth(2).as_deref() == Some("operator-init") {
            print!("{}", ct_agent::channel_run::OperatorIdentity::generate().operator_env_block());
            return Ok(());
        }
        // #207 `ct-agent channel member-material`: compute the (holder_pubkey, noise_pubkey,
        // channel_id, noise_attestation) a MEMBER hands its operator/central to be admitted to a link
        // channel — so a member never hand-rolls channel_id_for_link / member_noise_attest_bytes.
        // Reads CT_CHANNEL_OPERATOR_PUBKEY + CT_CHANNEL_BRIDGE_HOLDER (from central) + the member's
        // CT_CHANNEL_HOLDER_KEY (private) + CT_CHANNEL_NOISE_PUBKEY. Pure local compute.
        if std::env::args().nth(2).as_deref() == Some("member-material") {
            let req = ct_agent::channel_run::MemberMaterialRequest::from_env()
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            print!("{}", req.render());
            return Ok(());
        }
        // #214 follow-up `ct-agent channel join-pipeline-role`: the generic-provisioning analogue
        // of `member-material` — derives a PUBLISHED PIPELINE's role channel_id (from
        // CT_CHANNEL_OPERATOR_PUBKEY + CT_PIPELINE_ID + CT_PIPELINE_ROLE, all public/discoverable
        // via GET /registry/pipelines/:id) instead of a pairwise link, so a bridge and a
        // role-serving agent never need to exchange keys before either can compute the same id.
        if std::env::args().nth(2).as_deref() == Some("join-pipeline-role") {
            let req = ct_agent::channel_run::PipelineRoleMaterialRequest::from_env()
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            print!("{}", req.render());
            return Ok(());
        }
        // #117 `ct-agent channel grant`: as the operator, sign a member's grant (from
        // CT_CHANNEL_OPERATOR_KEY + CT_GRANT_*) and print the CT_CHANNEL_GRANT hex the
        // member uses — self-service admission, no central provisioning.
        if std::env::args().nth(2).as_deref() == Some("grant") {
            // 2026-09-01 `ct-agent channel grant --interactive`: the raw CT_GRANT_* env
            // interface (each a 64-hex value, plus a hand-computed CT_GRANT_EXPIRES unix
            // timestamp) was error-prone enough that an operator wrote a wrapper shell
            // script around it -- this walks the same fields with validation/retry and a
            // relative expiry ("30d" instead of `date -d ... +%s`), then self-verifies the
            // issued grant before printing it. The operator's OWN private key still comes
            // from CT_CHANNEL_OPERATOR_KEY (never typed interactively/echoed to a
            // terminal) -- only the per-member fields are prompted.
            if std::env::args().nth(3).as_deref() == Some("--interactive") {
                use std::io::Write;
                let operator = ct_agent::channel_run::operator_key_from_env()
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                let grant = ct_agent::channel_run::issue_grant_interactively(operator, |label| {
                    eprint!("{label}");
                    std::io::stderr().flush().ok();
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
                    Ok(line)
                })
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                println!("{grant}");
                return Ok(());
            }
            let req = ct_agent::channel_run::OperatorGrantRequest::from_env()
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            println!("{}", req.issue());
            return Ok(());
        }
        // `ct-agent channel grant-revoke`: as the operator, put ONE issued grant on the control
        // plane's revocation list (CT_REVOKE_GRANT=<its hex>, or the CT_GRANT_* fields it was
        // issued with). The edge then refuses it and cuts live relays carrying it; a running
        // forward ends at its next re-check. Reads CT_AGENT_CP_URL + CT_CHANNEL_OPERATOR_KEY.
        if std::env::args().nth(2).as_deref() == Some("grant-revoke") {
            let req = ct_agent::channel_run::GrantRevokeRequest::from_env()
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            let out = req
                .send()
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { format!("ct-agent channel grant-revoke: {e}").into() })?;
            println!("{}", req.describe(&out));
            return Ok(());
        }
        // scimbe/ct-agent#9 `ct-agent channel invite`: as the operator, sign an invitation for
        // an identity you don't already have holder/noise material for (the cross-account case
        // `channel grant` can't cover). Reads CT_CHANNEL_OPERATOR_KEY + CT_INVITE_*, pure local
        // compute, mirrors `grant`.
        if std::env::args().nth(2).as_deref() == Some("invite") {
            let req = ct_agent::channel_run::OperatorInviteRequest::from_env()
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            println!("{}", req.issue());
            return Ok(());
        }
        // #698 `ct-agent channel bind-topology`: as the operator, sign the proof of
        // possession the Topology Editor's operator-binding step needs (PUT
        // /me/topologies/:id/operator's `proof` field). Reads CT_CHANNEL_OPERATOR_KEY +
        // CT_TOPOLOGY_ID, pure local compute, mirrors `grant`/`invite`.
        if std::env::args().nth(2).as_deref() == Some("bind-topology") {
            let req = ct_agent::channel_run::OperatorTopologyBindRequest::from_env()
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            print!("{}", req.issue());
            return Ok(());
        }
        // #276 piece 2 `ct-agent channel super-peer`: run this process as an opt-in LAN-local
        // relay for other same-network channel members, turning N edge-relay connections into
        // 1 (this process) + N-1 local hops. LISTEN is what LAN-local members point their own
        // CT_CHANNEL_BROKER/CT_CHANNEL_RELAY at instead of the real edge; UPSTREAM is this
        // super-peer's own real edge broker/relay address. Deliberately protocol-unaware --
        // see super_peer.rs's module doc for why a plain byte-transparent relay is the right
        // (and simplest correct) design, preserving the same end-to-end Noise_IK trust
        // boundary as the edge relay itself.
        if std::env::args().nth(2).as_deref() == Some("super-peer") {
            let listen: std::net::SocketAddr = std::env::var("CT_CHANNEL_SUPER_PEER_LISTEN")
                .map_err(|_| "CT_CHANNEL_SUPER_PEER_LISTEN required (host:port LAN clients dial)")?
                .parse()
                .map_err(|e| format!("CT_CHANNEL_SUPER_PEER_LISTEN invalid: {e}"))?;
            let upstream: std::net::SocketAddr = std::env::var("CT_CHANNEL_SUPER_PEER_UPSTREAM")
                .map_err(|_| "CT_CHANNEL_SUPER_PEER_UPSTREAM required (this super-peer's real edge host:port)")?
                .parse()
                .map_err(|e| format!("CT_CHANNEL_SUPER_PEER_UPSTREAM invalid: {e}"))?;
            ct_agent::super_peer::run(listen, upstream).await?;
            return Ok(());
        }
        // `ct-agent channel health [readyz|healthz]`: ask the health listener of the member running
        // in this container (CT_CHANNEL_HEALTH_LISTEN, same environment) and exit 0 on 200, 1
        // otherwise, 2 on a usage error -- a Kubernetes exec probe that needs no curl or python
        // and works on a loopback-only listener.
        if std::env::args().nth(2).as_deref() == Some("health") {
            let which = std::env::args().nth(3);
            let code = ct_agent::channel_run::run_health_probe(which.as_deref()).await;
            if code != 0 {
                std::process::exit(code);
            }
            return Ok(());
        }
        // #117 `ct-agent channel register`: register the operator's channel authority with
        // the control plane (POST /me/channels, owner = the OIDC subject) so the edge
        // accepts the grants that operator signs — the last CP round-trip that makes an
        // Agent-Fabric channel fully self-service. Reads CT_AGENT_CP_URL + CT_GRANT_CHANNEL
        // + the operator key (CT_CHANNEL_OPERATOR_KEY / _PUBKEY). The OIDC bearer token is
        // CT_OIDC_TOKEN if explicitly set, else whatever `ct-agent login` stored locally
        // (transparently refreshed if stale) — see `ct_agent::login::resolve_oidc_token`.
        if std::env::args().nth(2).as_deref() == Some("register") {
            let token = ct_agent::login::resolve_oidc_token()
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            let mut req = ct_agent::channel_run::ChannelRegisterRequest::from_lookup_with_token(
                |k| std::env::var(k).ok(),
                token,
            )
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            // CADS-Tunnel#747: `--rekey` is the CLI spelling of CT_CHANNEL_REKEY=1 -- confirm
            // an operator-key ROTATION for a channel this subject already registered with a
            // different key. Without it the control plane answers 409 and says why; the
            // 409's body is printed verbatim below (it rides in the client error's Display).
            // Any other third argument is refused outright (#239 discipline): a mistyped
            // flag must not silently degrade into a plain re-register.
            match std::env::args().nth(3).as_deref() {
                None => {}
                Some("--rekey") => req.rekey = true,
                Some(other) => {
                    return Err(format!(
                        "ct-agent channel register: unrecognized argument '{other}' (the only flag is --rekey)"
                    )
                    .into())
                }
            }
            ct_control_plane::client::ControlPlaneClient::new(req.cp_url.clone())
                .register_channel(&req.channel_hex, &req.operator_pubkey_hex, &req.token, req.rekey)
                .await
                // `main` reports its error with `Debug`; wrapping the client error's Display
                // text keeps the control plane's plain-text reason (the #747 409 hint) readable.
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> {
                    format!("ct-agent channel register: {e}").into()
                })?;
            eprintln!("registered channel {} with the control plane", req.channel_hex);
            if req.rekey {
                eprintln!("operator rotated; every grant signed by the previous operator stops verifying");
            }
            return Ok(());
        }
        // #248-follow `ct-agent channel allowlist add|remove|list`: manage a channel's
        // self-service e-mail allow-list from the CLI (owner-scoped, same
        // CT_AGENT_CP_URL/CT_GRANT_CHANNEL as `register`, same CT_OIDC_TOKEN-or-stored-login
        // resolution) — the CLI counterpart to the portal web UI, so an operator never has
        // to leave the terminal to grant a teammate self-service channel access.
        if std::env::args().nth(2).as_deref() == Some("allowlist") {
            let token = ct_agent::login::resolve_oidc_token()
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            let req = ct_agent::channel_run::ChannelAllowlistRequest::from_lookup_with_token(
                |k| std::env::var(k).ok(),
                token,
            )
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            let client = ct_control_plane::client::ControlPlaneClient::new(req.cp_url.clone());
            match std::env::args().nth(3).as_deref() {
                Some("add") => {
                    let email = std::env::args()
                        .nth(4)
                        .ok_or("usage: ct-agent channel allowlist add <email>")?;
                    client
                        .channel_allowlist_add(&req.channel_hex, &email, &req.token)
                        .await
                        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
                    eprintln!("allow-listed {email} on channel {}", req.channel_hex);
                }
                Some("remove") => {
                    let email = std::env::args()
                        .nth(4)
                        .ok_or("usage: ct-agent channel allowlist remove <email>")?;
                    client
                        .channel_allowlist_remove(&req.channel_hex, &email, &req.token)
                        .await
                        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
                    eprintln!("removed {email} from channel {}'s allow-list", req.channel_hex);
                }
                Some("list") => {
                    let emails = client
                        .channel_allowlist_list(&req.channel_hex, &req.token)
                        .await
                        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
                    if emails.is_empty() {
                        eprintln!("channel {} has no allow-listed emails", req.channel_hex);
                    } else {
                        for email in emails {
                            println!("{email}");
                        }
                    }
                }
                _ => return Err("usage: ct-agent channel allowlist <add|remove|list> [email]".into()),
            }
            return Ok(());
        }
        // #144 ①-wiring `ct-agent channel agent-card`: assemble + sign this agent's holder
        // AgentCard from CT_CHANNEL_HOLDER_KEY + CT_AGENT_CARD_* claims and write it to
        // <CT_AGENT_CARD_OUT>/.well-known/agent-card.json for the origin to serve — the runnable
        // path that closes the discovery chain (no hand-rolled ed25519). Prints the written path.
        if std::env::args().nth(2).as_deref() == Some("agent-card") {
            // `agent-card --verify <file>`: the fetcher/operator self-check — parse the card and
            // re-verify its holder signature + expiry, exiting non-zero on any failure so it
            // scripts cleanly. No key needed; the trust anchor is the signature in the file.
            if std::env::args().nth(3).as_deref() == Some("--verify") {
                let file = std::env::args()
                    .nth(4)
                    .ok_or("usage: ct-agent channel agent-card --verify <file>")?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?
                    .as_secs();
                let card = ct_agent::well_known::read_and_verify_agent_card(
                    std::path::Path::new(&file),
                    now,
                )
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                let holder: String =
                    card.holder_pubkey.iter().map(|b| format!("{b:02x}")).collect();
                println!(
                    "valid  holder={holder}  role_tags={:?}  expires_at={}",
                    card.role_tags, card.expires_at
                );
                return Ok(());
            }
            let cfg = ct_agent::channel_run::AgentCardCliConfig::from_env()
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?
                .as_secs();
            let path = cfg.write_card(now)?;
            println!("{}", path.display());
            // #214 follow-up: fold "tell the registry" into the same command when the operator
            // supplied CT_AGENT_CP_URL/CT_AGENT_CARD_URL/CT_CP_EDGE_ADMIN_TOKEN — the empty "AI
            // agents" list on the operator landing page was exactly this manual step never
            // having been run. Absent -> unchanged behavior, just a note that it CAN be automatic.
            match ct_agent::channel_run::AgentCardAutoRegister::from_env() {
                Some(reg) => {
                    let holder_hex: String =
                        cfg.build_card(now).holder_pubkey.iter().map(|b| format!("{b:02x}")).collect();
                    let cp_url = reg.cp_url.clone();
                    ct_control_plane::client::ControlPlaneClient::new(reg.cp_url)
                        .with_admin_token(reg.admin_token)
                        .register_agent(&holder_hex, &reg.card_url, &cfg.role_tags, &cfg.skill_ids())
                        .await
                        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
                    eprintln!("registered at {cp_url}/registry/agents (card_url={})", reg.card_url);
                }
                None => eprintln!(
                    "ct-agent: not auto-registered with /registry/agents — set CT_AGENT_CP_URL, \
                     CT_AGENT_CARD_URL (the https:// URL this card will be served at), and \
                     CT_CP_EDGE_ADMIN_TOKEN to do this automatically next time."
                ),
            }
            return Ok(());
        }
        // scimbe/ct-agent#14: every recognized `channel <subcommand>` above already
        // returned. A THIRD positional arg that isn't one of them is almost certainly a
        // typo'd subcommand (reported live: `channel invite` against a pre-#9 binary that
        // didn't have it fell through here silently and produced a confusing, unrelated
        // "CT_CHANNEL_ROLE must be initiate|accept" error -- indistinguishable from a real
        // env-config mistake). Only `channel` with NO third arg is the legitimate "join a
        // channel via CT_CHANNEL_* env config" mode below; fail loudly otherwise, same
        // #239 discipline already applied to unrecognized top-level subcommands.
        if let Some(sub) = std::env::args().nth(2) {
            const KNOWN: &[&str] = &[
                "init", "operator-init", "member-material", "join-pipeline-role", "grant", "grant-revoke",
                "invite", "bind-topology", "super-peer", "health", "register", "allowlist", "agent-card",
            ];
            if !KNOWN.contains(&sub.as_str()) {
                eprintln!("ct-agent: unrecognized channel subcommand '{sub}'\n");
                eprint!("{USAGE}");
                std::process::exit(1);
            }
        }
        // Configuration that can never work is refused here, before any network is set up.
        if let Err(e) = ct_agent::channel_run::check_revocation_config() {
            eprintln!("ct-agent channel: {e}");
            std::process::exit(1);
        }
        ct_agent::channel_run::warn_peer_grant_check_off();
        ct_agent::channel_run::warn_unauthenticated_broker();
        // SIGTERM/SIGINT end this process after a bounded drain, with status 0 unless the drain
        // cut a one-shot transfer -- without a handler, a container's PID 1 ignored SIGTERM and
        // every pod stop waited for SIGKILL -- and CT_CHANNEL_HEALTH_LISTEN serves /healthz and
        // /readyz. A bad value of either, or of CT_CHANNEL_FORWARD_SESSION_WINDOW_KIB, is refused
        // here like the check above.
        if let Err(e) = ct_agent::channel_run::start_channel_lifecycle().await {
            eprintln!("ct-agent channel: {e}");
            std::process::exit(1);
        }
        // Plane-brokered flow (#98/#103) when an edge rendezvous is configured: present
        // the grant, learn the peer via the broker (keys relayed), connect
        // direct-then-relay. Otherwise the direct-address path (CT_CHANNEL_ADDR).
        if std::env::var("CT_CHANNEL_BROKER").map(|v| !v.is_empty()).unwrap_or(false) {
            let cfg = ct_agent::channel_run::ChannelJoinCliConfig::from_env()
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            let ran = ct_agent::channel_run::run_channel_join_command(cfg).await;
            // ct-agent#308: the forward initiator or the persistent serve loop stopped because
            // this member's own grant ended. The grant is read once per process, so a restart
            // with the same configuration cannot help: say so with a status of its own (77,
            // EX_NOPERM) that a supervisor can tell from a crash.
            if let Err(e) = &ran {
                if ct_agent::channel_run::is_own_grant_end(e.as_ref()) {
                    let status = ct_agent::channel_run::OWN_GRANT_ENDED_EXIT;
                    eprintln!(
                        "ct-agent channel: {e} -- this member's own channel grant ended; exiting with \
                         status {status} (a restart with the same grant cannot help, #308)"
                    );
                    std::process::exit(status);
                }
            }
            return ran;
        }
        let cfg = ct_agent::channel_run::ChannelRunConfig::from_env()
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
        let ran = ct_agent::channel_run::run_channel_command(cfg).await;
        // Profile mesh-pq: a ct-e2e/1 session that reached its rekey limit ended on purpose,
        // and the next one has to be a fresh handshake. Leave at once and with a status of
        // its own: returning would wait for the pending stdin read before the process ends,
        // and a quiet stdin would keep a finished session's process around.
        if let Err(e) = &ran {
            if ct_agent::mesh_pq::is_rekey_end(e.as_ref()) {
                let status = ct_agent::mesh_pq::REKEY_EXIT;
                eprintln!("ct-agent channel: {e} -- exiting with status {status}; start again for the next session");
                std::process::exit(status);
            }
        }
        return ran;
    }

    // `manifest` subcommand (CADS-agent-marketplace Phase 1): author, sign, publish and install
    // a signed ServiceManifest describing ONE docker-compose service. The three authoring steps
    // are split so the holder key is needed exactly once and never alongside the network:
    // `create` (no key, no network) -> `sign` (key, no network) -> `publish` (network, no key).
    // `activate` is the consuming side and delegates the whole fetch/verify/guardrail/compose/
    // verify pipeline to installer-engine -- nothing here decides whether a publisher is trusted.
    // Config comes from CT_MANIFEST_* (see USAGE); every parser fails loudly on a missing or
    // malformed value rather than guessing a default.
    if std::env::args().nth(1).as_deref() == Some("manifest") {
        match std::env::args().nth(2).as_deref() {
            Some("create") => {
                let cfg = ct_agent::manifest_run::CreateConfig::from_env()
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                let now = ct_agent::manifest_run::unix_now()
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                let json = cfg
                    .unsigned(now)
                    .to_json()
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                println!("{json}");
                return Ok(());
            }
            Some("sign") => {
                let json = ct_agent::manifest_run::run_sign()
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                println!("{json}");
                return Ok(());
            }
            Some("publish") => {
                ct_agent::manifest_run::run_publish()
                    .await
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                return Ok(());
            }
            Some("plan") => {
                // #183: the dry run. Same config as `activate`, nothing executed; the exit
                // code carries the verdict exactly like `activate`'s does.
                let cfg = ct_agent::manifest_run::PlanCliConfig::from_env()
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                let planned = ct_agent::manifest_run::run_plan(cfg)
                    .await
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                println!("{}", planned.plan.to_json());
                let code = ct_agent::manifest_run::plan_exit_code(&planned.plan);
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            Some("approve") => {
                let json = tokio::task::spawn_blocking(|| {
                    ct_agent::manifest_run::run_approve_blocking(|k| std::env::var(k).ok())
                })
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.to_string().into() })?
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                println!("{json}");
                return Ok(());
            }
            Some("reconcile") => {
                use ct_agent::manifest_run::reconcile;
                let cfg = reconcile::ReconcileConfig::from_env()
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                let run = tokio::task::spawn_blocking(move || {
                    reconcile::run_reconcile(&cfg, &reconcile::docker_compose_down)
                })
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.to_string().into() })?
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                // Strict mode's refusal comes after the stops it did not prevent: print every
                // outcome first, then say why the run is refused (exit 3).
                println!(
                    "{}",
                    serde_json::to_string_pretty(&run.to_json())
                        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?
                );
                if let Some(refused) = &run.strict_refused {
                    eprintln!("ct-agent manifest reconcile: {refused}");
                }
                let code = run.exit_code();
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            // One link, one step: `up` plans and activates what a link names; `link` builds one.
            Some("up") => {
                let argv: Vec<String> = std::env::args().skip(3).collect();
                std::process::exit(ct_agent::manifest_run::link::up_command(&argv).await);
            }
            Some("link") => {
                let argv: Vec<String> = std::env::args().skip(3).collect();
                std::process::exit(ct_agent::manifest_run::link::link_command(&argv));
            }
            Some("activate") => {
                let cfg = ct_agent::manifest_run::ActivateCliConfig::from_env()
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                let activation = ct_agent::manifest_run::run_activate(cfg)
                    .await
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                // The report is the product of the command -- print it either way (with the
                // per-activation install_dir added, #165), then let the exit code carry the
                // verdict so `manifest activate && …` scripts correctly.
                let json = ct_agent::manifest_run::report_json_with_install_dir(&activation);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json)
                        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?
                );
                if !ct_agent::manifest_run::report_is_ok(&activation.report) {
                    std::process::exit(1);
                }
                return Ok(());
            }
            // Same #239/#14 discipline as `channel` above: a typo'd subcommand must never fall
            // through to the default serve path.
            Some(other) => {
                eprintln!("ct-agent: unrecognized manifest subcommand '{other}'\n");
                eprint!("{USAGE}");
                std::process::exit(1);
            }
            None => {
                eprintln!("ct-agent: `manifest` requires a subcommand (create|sign|publish|activate|plan|approve|reconcile|up|link)\n");
                eprint!("{USAGE}");
                std::process::exit(1);
            }
        }
    }

    // `harness` subcommand (CADS-agent-marketplace Phase 2): run a signed task against ONE
    // already-activated manifest's own bundle directory, via a bounded local-LLM agent loop that
    // can only read/write inside that directory and rebuild its own compose file. Same
    // fail-loudly-on-typo discipline (#239/#14) as `channel`/`manifest` above.
    if std::env::args().nth(1).as_deref() == Some("harness") {
        match std::env::args().nth(2).as_deref() {
            Some("run") => {
                let mut cfg = ct_agent::harness_run::HarnessCliConfig::from_env()
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                // `--plan` is the one flag (#183); anything else after `run` is a typo and must
                // not be ignored (#239/#14) -- a misspelt `--plna` would otherwise run the loop.
                for arg in std::env::args().skip(3) {
                    if arg == "--plan" {
                        cfg.plan = true;
                    } else {
                        eprintln!("ct-agent: unrecognized `harness run` argument '{arg}' (only --plan is accepted)\n");
                        eprint!("{USAGE}");
                        std::process::exit(1);
                    }
                }
                match ct_agent::harness_run::run_harness(cfg)
                    .await
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?
                {
                    ct_agent::harness_run::HarnessRun::Report(report) => {
                        println!("{}", report.to_json());
                        if !matches!(report, harness_core::HarnessReport::Ok { .. }) {
                            std::process::exit(1);
                        }
                    }
                    ct_agent::harness_run::HarnessRun::Plan(planned) => {
                        println!("{}", planned.plan.to_json());
                        let code = ct_agent::manifest_run::plan_exit_code(&planned.plan);
                        if code != 0 {
                            std::process::exit(code);
                        }
                    }
                }
                return Ok(());
            }
            Some("backends") => {
                if let Some(arg) = std::env::args().nth(3) {
                    eprintln!("ct-agent: unrecognized `harness backends` argument '{arg}'\n");
                    eprint!("{USAGE}");
                    std::process::exit(1);
                }
                println!("{}", ct_agent::harness_run::backends_json(&harness_core::detect_backends()));
                return Ok(());
            }
            Some(other) => {
                eprintln!("ct-agent: unrecognized harness subcommand '{other}'\n");
                eprint!("{USAGE}");
                std::process::exit(1);
            }
            None => {
                eprintln!("ct-agent: `harness` requires a subcommand (run, backends)\n");
                eprint!("{USAGE}");
                std::process::exit(1);
            }
        }
    }

    // #239: every recognized subcommand above already returned. `onboard` is the
    // one remaining valid arg1 (checked just below); no other value belongs here at
    // all -- serving via env config alone means arg1 is simply *absent*, never some
    // other word. Anything else is almost certainly a typo'd subcommand, and used to
    // silently fall through to the default serve path instead of failing loudly.
    if let Some(arg) = std::env::args().nth(1) {
        if arg != "onboard" {
            eprintln!("ct-agent: unrecognized argument '{arg}'\n");
            eprint!("{USAGE}");
            std::process::exit(1);
        }
    }

    // One-command onboarding: if a join token is present (env or `onboard`
    // subcommand), auto-enroll against the control plane before serving. This
    // is the "install -> enroll -> tunnel" single step — the operator supplies
    // only a control-plane URL and a single-use join token.
    let onboarding = std::env::args().nth(1).as_deref() == Some("onboard")
        || ct_agent::envflag::env_value_nonempty("CT_AGENT_JOIN_TOKEN").is_some();
    let config = if onboarding {
        let env = OnboardEnv::from_env()?;
        let edge = env.config.edge;
        let cp_url = env.cp_url.clone();
        // Onboarding redeems a SINGLE-USE join token. A timeout here that fires
        // after the token is already spent server-side would, on restart, re-onboard
        // with a dead token and never recover (#36). So the timeout is OPT-IN: unset
        // ⇒ wait indefinitely (prior behaviour, resilient); set only where a bounded
        // fail-fast is wanted (CI / the e2e smoke script).
        //
        // #141 restart-safety: with CT_AGENT_STATE_DIR set (a persistent volume), the
        // FIRST boot redeems + persists the bound identity/tenant there and every
        // later boot RESTORES it — so a container restart never replays the spent
        // token into a crash-loop (the help-agent outage). Unset ⇒ prior always-redeem.
        let state_dir = ct_agent::events::configured_state_dir();
        let run = async move {
            match state_dir.as_deref() {
                Some(dir) => onboard_or_restore(
                    &env.cp_url,
                    &env.join_token,
                    env.agent_id,
                    env.config,
                    std::path::Path::new(dir),
                )
                .await
                .map_err(|e| e.to_string()),
                None => env.onboard().await.map_err(|e| e.to_string()),
            }
        };
        let onboarded = match std::env::var("CT_AGENT_ONBOARD_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
        {
            Some(secs) => tokio::time::timeout(Duration::from_secs(secs), run)
                .await
                .map_err(|_| format!("ct-agent: onboarding timed out after {secs}s"))??,
            None => run.await?,
        };
        eprintln!(
            "ct-agent: onboarded agent={} tenant={} via {} (edge={})",
            onboarded.agent_id.0, onboarded.tenant.0, cp_url, edge
        );
        onboarded.config
    } else {
        AgentConfig::from_env()?
    };
    // CADS-Tunnel#795: a hostname that will never be bound is worth one loud line
    // at startup, not two hours of "no tunnel registered for host".
    if let Some(notice) = config.hostname_unbound_notice() {
        eprintln!("{notice}");
    }

    // scimbe/ct-agent#204: Agent-side TLS termination for raw-TCP Origins. Built ONCE here
    // (it owns the reloading certificate state) and threaded down to the raw-forward paths.
    // Fails fast, naming both paths, before the edge-cert wait below can hide the problem
    // behind a "waiting for edge cert" log line for minutes.
    let terminator = match &config.origin_tls {
        ct_agent::config::OriginTls::Passthrough => None,
        ct_agent::config::OriginTls::Terminate { cert, key } => {
            let t = ct_agent::serve::OriginTerminator::load(cert, key).map_err(|e| {
                format!(
                    "ct-agent: {}=terminate: {e} (certificate {}, key {}; set {} / {} or {} to point at \
                     the pair)",
                    ct_agent::config::ORIGIN_TLS_ENV,
                    cert.display(),
                    key.display(),
                    ct_agent::config::TLS_CERT_ENV,
                    ct_agent::config::TLS_KEY_ENV,
                    ct_agent::config::ACME_CERT_OUT_DIR_ENV,
                )
            })?;
            eprintln!(
                "ct-agent: origin TLS termination ON -- a stream starting with a TLS ClientHello is \
                 terminated here with {} / {} and forwarded in plaintext to {} (scimbe/ct-agent#204)",
                t.cert_path().display(),
                t.key_path().display(),
                config.origin
            );
            // scimbe/ct-agent#214: SSH owner authentication, ON by default. Resolved here so a
            // missing state dir fails the start (fail closed) with the way out in the message.
            let state_dir = ct_agent::events::state_dir();
            let (policy, generated) = ct_agent::ssh_owner::owner_auth_from_env(&|k| std::env::var(k).ok(), state_dir.as_deref())
                .map_err(|e| format!("ct-agent: {e}"))?;
            let t = match &policy {
                ct_agent::ssh_owner::OwnerAuth::Required(_key) => {
                    let path = state_dir.as_deref().map(ct_agent::ssh_owner::OwnerKey::path_in);
                    eprintln!(
                        "ct-agent: SSH owner authentication ON (scimbe/ct-agent#214): every terminated stream must \
                         answer the owner-key challenge before sshd sees a byte; key at {}",
                        path.as_deref().map(|p| p.display().to_string()).unwrap_or_default()
                    );
                    if generated {
                        eprintln!(
                            "ct-agent: SSH owner key GENERATED -- not shown in this log; run \
                             `ct-agent ssh-owner show` on this host to print it to your own terminal, \
                             then set it up on the client with: ct-agent ssh-config <hostname> --owner-key-file <file>"
                        );
                    }
                    t.with_owner_auth(policy.clone())
                }
                ct_agent::ssh_owner::OwnerAuth::Off => {
                    eprintln!(
                        "ct-agent: WARNING: SSH owner authentication is OFF ({}=off): anyone reaching this hostname \
                         talks to sshd directly; only sshd's own authentication protects it (scimbe/ct-agent#214)",
                        ct_agent::ssh_owner::OWNER_AUTH_ENV
                    );
                    t
                }
            };
            if !config.browser_forward {
                eprintln!(
                    "ct-agent: WARNING: {}=terminate only applies to raw-forwarded streams \
                     (CT_AGENT_MODE=browser with CT_AGENT_HOSTNAME); this agent is in Noise mode, so \
                     the setting has no effect",
                    ct_agent::config::ORIGIN_TLS_ENV
                );
            }
            Some(std::sync::Arc::new(t))
        }
    };

    let cert_path =
        std::env::var("CT_AGENT_EDGE_CERT").unwrap_or_else(|_| "/shared/edge-cert.der".to_string());
    let cap_out = std::env::var("CT_AGENT_CAPABILITY_OUT")
        .unwrap_or_else(|_| "/shared/capability.bin".to_string());

    // Obtain the Edge CA root. With CT_AGENT_EDGE_CERT_URL set, fetch it from the
    // control plane's published /pki/ca (#11 C2) — self-serve cross-host, no
    // out-of-band copy. Otherwise wait for it on the shared-volume path.
    let edge_cert = if let Some(url) = ct_agent::envflag::env_value_nonempty("CT_AGENT_EDGE_CERT_URL") {
        // F22: the trust root is fetched here, not by the control-plane client: https only (loopback
        // and the lab opt-out excepted), no leaving the origin, a size cap, a parse check and an
        // optional SHA-256 pin. See edge_cert.rs.
        let der = ct_agent::edge_cert::fetch(&url)
            .await
            .map_err(|e| format!("ct-agent: fetch edge cert from {url}: {e}"))?;
        eprintln!(
            "ct-agent: fetched edge cert from {url} ({} bytes)",
            der.len()
        );
        rustls::pki_types::CertificateDer::from(der)
    } else {
        // This wait runs AFTER onboarding has spent the single-use token, so the
        // bound is OPT-IN too: unset ⇒ wait indefinitely for the edge to publish its
        // cert on the shared volume (prior behaviour — an agent that can't re-onboard
        // must not give up), set only for fail-fast (CI / smoke). Log throttling is
        // always on so a long wait doesn't spam the log twice a second.
        let cert_deadline = std::env::var("CT_AGENT_EDGE_CERT_WAIT_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .map(|secs| (Instant::now() + Duration::from_secs(secs), secs));
        let cert_log_interval_secs = std::env::var("CT_AGENT_EDGE_CERT_LOG_INTERVAL_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(EDGE_CERT_WAIT_LOG_THROTTLE_SECS);
        let mut next_log_at = Instant::now();
        loop {
            let now = Instant::now();
            match load_cert(&cert_path) {
                Ok(cert) => break cert,
                Err(_) => {
                    if let Some((deadline, secs)) = cert_deadline {
                        if now >= deadline {
                            return Err(format!(
                                "ct-agent: edge cert not available within {secs}s at {cert_path}"
                            )
                            .into());
                        }
                    }
                    if now >= next_log_at {
                        eprintln!("ct-agent: waiting for edge cert at {cert_path} ...");
                        next_log_at = now + Duration::from_secs(cert_log_interval_secs);
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    };

    // Resolve the serving identity (Capability + Origin static key). The Agent is
    // custodian of the Origin static Noise keypair; only its public half travels
    // in the Capability. The private half stays here to terminate the E2E
    // handshake (M8.3). With CT_AGENT_ORIGIN_KEY set, the key + capability are
    // persisted/shared so multiple agents can serve one tunnel (redundancy, #8).
    // With CT_AGENT_ORIGIN_KEY_DIR set, additional (retired) origin keys in that
    // directory are also served, so old capabilities keep working during a key
    // rotation window (#12).
    let origin_key_path = std::env::var("CT_AGENT_ORIGIN_KEY").ok();
    let origin_key_dir = std::env::var("CT_AGENT_ORIGIN_KEY_DIR").ok();
    // #27 RB2b: if the portal supplied the tunnel's routing token (CT_AGENT_TOKEN,
    // set by the install one-liner), register at the edge under THAT token so a
    // revocation can find and drop this tunnel. Otherwise mint a random token.
    let forced_token = match std::env::var("CT_AGENT_TOKEN") {
        Ok(s) if !s.trim().is_empty() => Some(parse_routing_token_hex(&s).ok_or_else(|| -> Box<dyn std::error::Error + Send + Sync> {
            format!("CT_AGENT_TOKEN is set but not a valid routing token (expected 64 hex characters, got {} characters)", s.trim().chars().count()).into()
        })?),
        _ => None,
    };
    let identity = resolve_serving_identity_with_token(
        origin_key_path.as_deref(),
        &cap_out,
        &config.edge.to_string(),
        origin_key_dir.as_deref(),
        forced_token,
    )?;
    eprintln!(
        "ct-agent: edge={} origin={} capability -> {} (serving {} origin identit{}){}",
        config.edge,
        config.origin,
        cap_out,
        identity.origin_keys.len(),
        if identity.origin_keys.len() == 1 {
            "y"
        } else {
            "ies"
        },
        match &origin_key_path {
            Some(p) => format!(", shared origin key {p}"),
            None => String::new(),
        }
    );

    // Local-auth gate (operator-directed hardening pass, Kali-inspired):
    // resolved once here, alongside every other piece of serving state, and
    // shared across the whole reconnect loop. `state_dir` re-reads
    // CT_AGENT_STATE_DIR directly rather than reusing the onboarding branch's
    // local (out of scope here) -- both reads are the same env var and this
    // one is the only copy needed post-onboarding.
    let state_dir = ct_agent::events::configured_state_dir().map(std::path::PathBuf::from);
    let (local_auth_gate, local_auth_notice) =
        ct_agent::local_auth::LocalAuthGate::from_env(state_dir.as_deref(), |k| std::env::var(k).ok())
            .map_err(|e| format!("ct-agent: CT_AGENT_LOCAL_AUTH config error: {e}"))?;
    if let Some(notice) = &local_auth_notice {
        eprintln!("{notice}");
    }
    if let Some(warning) = ct_agent::local_auth::unenforced_gate_warning(
        local_auth_gate.mode,
        config.origin_proto == ct_agent::config::OriginProto::Udp,
        config.browser_forward,
    ) {
        eprintln!("{warning}");
    }

    // Auto-update (2026-09-01 operator ask): opt-in only -- see
    // ct_agent::self_update's module doc for why the exit it performs on a
    // successful swap needs a process supervisor to mean anything.
    if let Some(auto_update_config) = ct_agent::self_update::AutoUpdateConfig::from_env() {
        eprintln!(
            "ct-agent: auto-update enabled, checking every {:?} -- requires a process \
             supervisor (ct-agent-supervisor, systemd Restart=always, Docker \
             --restart=always) to actually restart into a newer build after a swap",
            auto_update_config.interval
        );
        tokio::spawn(ct_agent::self_update::run_auto_update_loop(
            auto_update_config,
            env!("CARGO_PKG_VERSION").to_string(),
        ));
    }

    run_agent(
        &config,
        edge_cert,
        identity.cap.token,
        std::sync::Arc::new(identity.origin_keys),
        std::sync::Arc::new(local_auth_gate),
        terminator,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::USAGE;

    /// scimbe/ct-agent#300: `--help` drifted from the ssh subcommands' own usage text. Every
    /// flag and subcommand named in `SSH_USAGE` must also appear in the top-level `USAGE`.
    #[test]
    fn help_names_every_ssh_flag_and_subcommand_300() {
        let ssh_usage = ct_agent::ssh_access::SSH_USAGE;
        let mut checked = 0;
        for word in ssh_usage.split(|c: char| c.is_whitespace() || "[]|(),`".contains(c)) {
            let word = word.trim_end_matches(':');
            if word.starts_with("--") || word.starts_with("ssh-") {
                checked += 1;
                assert!(USAGE.contains(word), "`ct-agent --help` does not mention {word}");
            }
        }
        assert!(checked >= 8, "SSH_USAGE parsing found only {checked} names");
        assert!(USAGE.contains("CT_AGENT_SSH_OWNER_AUTH=off"));
    }
}
