# ct-agent

Customer-run, outbound-only agent for [CADS-Tunnel](https://github.com/scimbe/CADS-Tunnel)
— a zero-knowledge tunnel. `ct-agent` is the custodian of your Origin's private key; the
tunnel operator never sees it. It dials out to a CADS-Tunnel edge, maintains the tunnel,
and (via the `certificate` subcommand) drives self-service ACME certificate issuance
across the Rot → Gelb → Grün tiers, using its own account key end to end.

> **The one opt-in exception:** an Agent-Fabric channel member normally only ever dials
> *out* — the edge broker/relay is the only thing it ever reaches, and it never accepts
> a connection from the open internet. `CT_CHANNEL_ADVERTISE` (see `ct-agent channel`)
> lets an operator running **directly on a host they control** (not this project's own
> managed/containerized deployments) advertise a real, directly-dialable address for a
> peer-to-peer data path instead. It is off by default — unset, nothing changes — and
> using it means *you* deliberately opened that port on *your own* box; nobody upstream
> of `ct-agent` does it for you. Once open, the socket is technically reachable by
> anyone, but only the channel's own operator-signed grant + Noise_IK possession
> challenge admits a session — an unauthenticated peer that reaches the port gets
> nothing. This platform's own hosted demos/agents never set it and stay relay-only.

This repo is its own related project, extracted from the
[CADS-Tunnel](https://github.com/scimbe/CADS-Tunnel) monorepo (the core system: control
plane + edge) and published separately so it can be downloaded and installed without
cloning the whole tunnel/edge/control-plane workspace. See that repo's docs (`docs/adr`,
`docs/agent-onboarding.md`) for the full system design — and **[docs/channel.md](docs/channel.md)**
for the `ct-agent channel` reference (modes incl. the persistent call mode that is the default
since v0.5.0, transport ladders, the front-door-only pairing guidance, the opt-in TCP forward, and
what each failure message actually means). Step-by-step paths are in
**[docs/quickstarts.md](docs/quickstarts.md)**; `scripts/quickstart.sh` (Linux, macOS) and
`scripts/quickstart.ps1` (Windows) walk through them as guided scripts.

## Tunnel or channel?

`ct-agent` does two different jobs. Pick by who has to reach whom.

| | **Tunnel** | **Channel** |
|---|---|---|
| What it is | Publishes one service of yours under a public hostname | An end-to-end encrypted session between two members of an Agent-Fabric channel |
| Who can reach it | Anyone who can reach the hostname (browser, `curl`, `ssh`) | Only the two paired members, admitted by an operator-signed grant |
| Path | Agent dials out to the edge; the edge relays clients to it (QUIC first, TLS over TCP `:443` as fallback) | Both members dial out to the edge's broker and relay, which only see ciphertext (Noise_IK); QUIC first, then the `:443` front door |
| Login / credentials | Routing token from the portal (bootstrap token for the first start); a certificate for Grün | Member keys and a grant; an OIDC login (`ct-agent login`) for the operator only |
| Command | `ct-agent` (serve) | `ct-agent channel …` |
| Use it for | Websites and services for the public or for your own users | Agent-to-agent calls, pipes, and private TCP access that must not be public |

| | Over a tunnel | Over a channel |
|---|---|---|
| **SSH** | `ssh <hostname>`; `ct-agent ssh` is the ProxyCommand and speaks TLS to the edge on `:443`. The agent terminates TLS with the hostname's certificate and checks an owner key before sshd sees a byte. Needs tier Grün. | No `ssh` subcommand: the opt-in TCP forward (`CT_CHANNEL_FORWARD`) maps a loopback port on the client to `127.0.0.1:22` of the accepting member. Nothing is published; access is limited to the paired member. |

Quickstarts: [Tunnel](docs/quickstarts.md#1-tunnel) ·
[Channel](docs/quickstarts.md#2-channel) ·
[SSH over a tunnel](docs/quickstarts.md#3-ssh-over-a-tunnel) ·
[SSH over a channel](docs/quickstarts.md#4-ssh-over-a-channel)

## Install and first tunnel (recommended)

A guided setup script that checks your environment, walks you through a `.env`
file, optionally grabs a starter site template, installs + onboards the agent
(directly on this host, or as a Docker container), and reports your tunnel's
certificate tier (Rot/Gelb/Grün) with the exact commands to stop/reset it or go
from Gelb to Grün:

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/scimbe/ct-agent/main/scripts/setup.sh | bash
```

```powershell
# Windows
irm https://raw.githubusercontent.com/scimbe/ct-agent/main/scripts/setup.ps1 | iex
```

Add `--docker`/`-Docker` to run as a container instead of directly on the host (the
direct-host path is meant for an isolated VM/container/dedicated host — the script
warns about this before proceeding). See `scripts/setup.sh --help` for all flags.

**CLI only** (`ct-agent ssh`, `ssh-config`, `login`, `channel …`): these take everything
via flags and need no `.env`, tunnel config or running agent. Install just the binary:

```bash
curl -fsSL https://raw.githubusercontent.com/scimbe/ct-agent/main/scripts/setup.sh | bash -s -- --client-only
```

**A named release** (`--version`, PowerShell `-Version`): the commands above install the
latest release. A candidate — such as the ct-wrap candidates `0.9.0-ctwrap.rc.N`, which carry
`ct-agent expose` and `ct-agent wrap` — is published as a pre-release, is never the latest
release, and is installed only where it is named:

```bash
curl -fsSL https://raw.githubusercontent.com/scimbe/ct-agent/main/scripts/setup.sh | bash -s -- --client-only --version 0.9.0-ctwrap.rc.3
```

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/scimbe/ct-agent/main/scripts/setup.ps1))) -ClientOnly -Version 0.9.0-ctwrap.rc.3
```

(Until the ct-wrap branch is merged, take `setup.sh` / `setup.ps1` from the tag of the
candidate instead of `main`: `.../ct-agent/v0.9.0-ctwrap.rc.3/scripts/setup.sh`.)

For a release of this line the installer checks the hybrid release signature (Ed25519
and ML-DSA-65) itself and needs Python 3 for it. It looks for Python 3 before it downloads
anything; without it, it says what is missing and why, and installs nothing. Install it
with `sudo apt install python3`, `brew install python` or `winget install Python.Python.3`
(any other system: <https://www.python.org/downloads/>), or name an agent that is already
on the machine as the checker: `CT_AGENT_VERIFIER=/path/to/ct-agent`.

This is the one supported way to install `ct-agent` — it downloads the right
[prebuilt release binary](https://github.com/scimbe/ct-agent/releases) for your
OS/arch itself, so there's no separate manual-download path to keep in sync. If
you're contributing to `ct-agent` itself, `cargo build --release` (Rust 1.89+) works
as usual from a clone of this repo.

Releases ship `ct-agent` and `ct-agent-supervisor` for Linux (x86_64, i686, aarch64), macOS
(x86_64, aarch64) and Windows (x86_64, i686, aarch64). Binary activations of `ct-agent manifest`
are refused on Windows (compose manifests and `manifest plan` work there).

## Subcommands

`ct-agent --help` is the reference; every subcommand is configured through `CT_*` environment
variables, and a mistyped subcommand fails instead of starting the agent.

| Group | Subcommands |
|---|---|
| Serve a tunnel | `ct-agent` (default), `onboard`, `rotate`, `certificate` (ACME DNS-01 renewal loop) |
| Account | `login` (OIDC device grant), `signup <name>` (self-service tunnel creation) |
| Operate | `status`, `update`, `doctor sandbox`, `local-auth set\|reset\|rotate\|link\|links\|link-revoke`, `relay-node` |
| SSH | `ssh <hostname>`, `ssh-config <hostname>`, `ssh-owner show\|init` |
| Channels | `channel` (join), `channel init`, `operator-init`, `member-material`, `join-pipeline-role`, `grant`, `invite`, `bind-topology`, `register [--rekey]`, `allowlist`, `agent-card`, `super-peer`, `health [readyz\|healthz]` |
| Marketplace | `manifest create\|sign\|publish\|activate\|plan`, `harness run [--plan]` |

`ct-agent update` replaces the binary in place and checks every download against the release's
published checksum (and its signed manifest, once a release key is pinned in the build). `CT_AGENT_AUTO_UPDATE=1` does this in the background while
serving; it only takes effect if something restarts the process (see `ct-agent-supervisor` below).

| Command | What it installs |
|---|---|
| `ct-agent update` | the latest release, if it is newer (never a candidate) |
| `ct-agent update --version 0.9.0-ctwrap.rc.1` | exactly that release, also a candidate, also an older one |
| `ct-agent update --channel ct-wrap` | the newest of the releases and the ct-wrap candidates |
| `ct-agent update --check ...` | nothing: says what would be installed |
| `ct-agent update --rollback` | the binary the last update replaced (kept as `<binary>.previous`) |

Nothing is installed without one of these commands; the background check follows the latest
release only. A build that pins a hybrid release key (`native/release-keys/hybrid.pub`) installs
a release only if its `release-manifest.hybrid` verifies under an Ed25519 **and** an ML-DSA-65
signature and lists the downloaded asset with exactly its size and SHA-256; a release without
that manifest is refused. The swap is one rename, so the path of the binary always names a
complete binary; the replaced one stays beside it until the next update, and `--rollback`
exchanges the two (a second `--rollback` goes forward again). `ct-agent update --help` has the
details, including the variables for a private release stream.

## Agent key (#524)

Knowing a tunnel's routing token is enough to register for it, and the newest registration gets the
traffic. The **agent key** closes that: the agent holds its own key pair, the control plane binds the
*first* public key it sees to your tunnel, and from then on registering needs a proof signed with
that key. The token alone stops being enough.

* **You do nothing to start.** With a control-plane address (`CT_AGENT_CP_URL`) and a state
  directory, the agent creates its key (`agent-key.key`, owner-only) on first start, enrols it by
  itself and renews the binding (`agent-key.binding`, valid 14 days by default) well before it
  expires. Where the control plane or the edge does not know agent keys, nothing changes and the
  agent registers as before. Edges only start to *require* the proof tunnel by tunnel, once the
  operator enforces it.
* **Back up `<state dir>/agent-key.key`** (32 bytes, the same kind of file as `identity.key`). The
  binding is issued again at any time; the key is not. Keep it as private as the routing token.
* **Lost the key, or think it leaked?** On the tunnel's "Agent key" page in the portal press *Reset the
  agent key*: the old key is burned for good and a one-time code appears (shown once, valid 24
  hours). Then, on the agent's machine:

  ```sh
  ct-agent agent-key init --force                       # a new key; the old file is kept beside it
  ct-agent agent-key enrol --reset-code-file <file>     # the code from the portal, in a file (or --reset-code-stdin)
  ```

  Never put the code on a command line. A container mounts the file and sets
  `CT_AGENT_KEY_RESET_CODE_FILE`; the running agent uses it when its plain request is refused.
* **Redundant agents of one token share one key file.** The tunnel pins one key; a second agent with a
  key of its own stays on the old registration. Mount the same `agent-key.key` into every agent of
  the token (or set `CT_AGENT_KEY_FILE`).
* **A container's state directory must persist** (`CT_AGENT_STATE_DIR` on a volume). A directory that
  is empty after every restart makes a new key each time, and only the first key a tunnel ever
  sees is accepted: the tunnel keeps registering without the proof until you reset the key.

`ct-agent agent-key show` prints the public key and the binding's validity; `ct-agent --help` lists
every `agent-key` subcommand and variable.

## `ct-agent-supervisor` (#331)

A second binary ships beside `ct-agent`: a thin external wrapper that spawns the real agent
as a child, classifies **why** it exited, restarts it with backoff on a crash loop, and keeps
a short crash history. `ct-agent` itself is unchanged by it.

Usage is identical to `ct-agent` — `ct-agent-supervisor <subcommand> [args...]`, same
environment — so it drops in wherever the agent is invoked today (a systemd unit, a launch
script). Two variables are its own:

| variable | default | meaning |
|---|---|---|
| `CT_AGENT_SUPERVISOR_BIN` | `ct-agent` (resolved via `PATH`) | the binary to supervise |
| `CT_AGENT_SUPERVISOR_STATUS_LISTEN` | unset | `host:port` serving `GET /crashes`, the crash history as JSON, for live debugging |

It observes only what a parent process can see from outside: a panic printed by Rust's
default hook, an explicit `exit(1)` after whatever was logged, and an OS-level kill (OOM,
`docker stop`, `kill -9`) as a signal on the child's wait status.

**What it cannot repair:** an agent that exits after exhausting its reconnect budget. The
single-use join token is already spent by then, so restarting the same process just fails to
re-onboard. That is why `CT_AGENT_RECONNECT_MAX_ATTEMPTS` defaults to retry-forever — the
supervisor handles crashes, not give-ups.

## Versioning

`ct-agent`'s dependency on CADS-Tunnel's shared crates (`ct-common`, `ct-control-plane`,
`ct-dns`) is pinned to a specific CADS-Tunnel git tag in `Cargo.toml`, bumped deliberately
on each release rather than tracking `main` — this keeps the wire protocol between
`ct-agent` and a deployed edge/control-plane from drifting apart silently.

## License

PolyForm Noncommercial License 1.0.0 — see [LICENSE](LICENSE). Noncommercial use
(research, personal, educational, nonprofit) is freely permitted; commercial use requires
a separate license (contact scimbe@gmail.com).

## Support the project

Bunsenbrenner (the live CADS-Tunnel deployment this agent talks to) is free to use and
runs on donated time and server costs. If it helped you get something live, a small
contribution keeps it going:

- [Support as a member](https://steady.page/plans/77a32d9c-c399-4ca1-9515-7a628c7a9413)
- [Buy me a coffee](https://buymeacoffee.com/bunsenbrenner)
