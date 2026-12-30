# `ct-agent channel` — reference

The Agent-Fabric channel subsystem: end-to-end encrypted (Noise_IK) sessions between two
members, brokered and — when neither side is dialable — relayed by a CADS-Tunnel edge, which
only ever sees ciphertext. This page collects the operational knowledge that otherwise lives in
code comments and incident issues. Where behavior was learned from a real incident, the issue is
linked — those threads carry the full evidence.

## Modes

| Mode | Selected by | Behavior |
|---|---|---|
| **Persistent call mode — the DEFAULT since v0.5.0** ([#19](https://github.com/scimbe/ct-agent/issues/19); opt-in `=1` since v0.4.9) | `CT_CHANNEL_CALL_SERVICE=<slug>` | **One held session** for the process's life; each stdin **line** is one call, each response is one NDJSON envelope line: `{"ok":true,"output":…}` or `{"ok":false,"error":…}` as the structured last line before a non-zero exit. stdin EOF = clean teardown. Measured effect on the sort arena: per-round faults 12–15% → 0%, ~85 ms/round steady state, transport overhead ×27 lower. **Reconnects internally on a mid-run session death since v0.6.0** ([#47], default on): the process no longer exits when the network session drops — it redials, backing off exponentially on repeated near-instant failures (reusing the same [#250] flapping-backoff policy the SERVE side already uses), and any stdin line queued during a reconnect is answered once the new session is up rather than lost with the whole process. Previously (through v0.5.x) a mid-run death called `exit(1)` immediately, and the calling application was responsible for detecting the dead process and respawning it with its own backoff — see `CT_CHANNEL_CALL_RECONNECT` below to restore that exact behavior if your integration still wants to own the retry itself. Once this member's own grant has ended it stops redialling and exits with status 77 ([#308], see [exit status 77](#when-this-members-own-grant-ends-exit-status-77-308)). |
| One-shot service call (opt-out) | `CT_CHANNEL_CALL_SERVICE=<slug>` **+** `CT_CHANNEL_CALL_PERSISTENT=0` | The pre-v0.5.0 default: join → pair → Noise → **one** `service/<slug>` call (stdin = input, stdout = **bare** output) → exit. The historical crew-bridge `CREW_*_CMD` contract — **a caller still expecting bare one-shot output must set `=0` when upgrading to v0.5.0** (migration note in the release; only explicit `0`/`false`/`no` opts out). |
| One-shot raw MCP call | `CT_CHANNEL_CALL=<method>` (+ `CT_CHANNEL_CALL_PARAMS`) | One JSON-RPC request/response, prints the whole envelope, exits. |
| Persistent serve | `CT_CHANNEL_ROLE=accept` + `CT_CHANNEL_SERVE=1` | Parks at the broker, serves each paired peer's session **concurrently** (up to `CT_CHANNEL_SERVE_CONCURRENCY`, default 8, [#200]) — a JSON-RPC request loop per session, any number of calls per session. `CT_AGENT_SERVICE_HANDLER_CMD` spawns a fresh handler per request (the handler stays stateless even under a held session). |
| Raw pipe | neither | stdin/stdout spliced over the channel. stdin end-of-file is a **half-close**: it ends only the direction towards the peer, the peer's bytes keep arriving on stdout until the peer ends too. On the `:443` front door that needs an edge with CADS-Tunnel v0.5.0 or later; an older edge drops the receive direction as well ([#299]). **`ok=true` in the `channel_session` close event, and exit status 0, mean "the transport closed cleanly", not "the peer received everything"**: a relay that cuts the stream can produce the same clean close, and there is no end-to-end delivery acknowledgement. Check delivery in the application (a reply, a checksum) when it matters. |
| **Direct address (no broker at all)** | `CT_CHANNEL_ADDR` + `CT_CHANNEL_PEER_NOISE_KEY` (+ `CT_CHANNEL_PEER_CERT` when initiating) | Dials the peer **directly**; the edge is not involved in pairing. This is the `first-channel` tutorial's path. Every other row in this table goes through the broker — this one is the reason not to read "channel" as "always via the edge". |

**Every row above except Direct address needs the control plane, not just a valid grant.** Source-verified
against `CADS-Tunnel`'s `crates/edge/src/channel_authorize.rs`: any broker-mediated join calls
`POST {control-plane}/internal/channel/authorize`, and the CP's durable `channel_members` table is the
sole source of truth for admission — the edge holds no membership state of its own. A correctly-signed
`CT_CHANNEL_GRANT` is necessary but not sufficient; without `ct-agent channel register` (`POST
/me/channels`) **and** the member added (`POST /me/channels/:channel/members`), every join is refused
with `edge broker refused the channel join` regardless of grant validity. Setting up persistent serve
solo, with no counterpart's `holder_pubkey` known yet? See [Serve your own service,
solo](https://docs.bunsenbrenner.org/how-to/serve-your-own-service-solo/) — `CT_CHANNEL_BRIDGE_HOLDER`
can validly be your own holder pubkey when deriving the channel id, since nothing in
`channel_id_for_link`/`verify_member_noise_attestation` requires a distinct second party.

## Getting the OIDC bearer token (`ct-agent login`)

`ct-agent channel register` and `ct-agent channel allowlist` both need an OIDC bearer token
proving who the channel owner is (`CT_OIDC_TOKEN`, checked against the control plane's Keycloak
realm — `sub`+`iss` only, see the control plane's own `CT_OIDC_ISSUER`). **`ct-agent login` is
now the preferred way to obtain it** — it replaces logging into the portal in a browser and
hand-copying a bearer token out of dev tools:

```
CT_OIDC_ISSUER=https://auth.bunsenbrenner.org/realms/ct-demo ct-agent login
```

This runs an [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) OAuth 2.0 Device Authorization
Grant against the realm's public `ct-agent-cli` client (device grant enabled, no client secret —
a CLI can't keep one confidential): it prints a short code and a URL to open in **any** browser
(does not have to be on the same machine — handy for a headless box), waits for you to
authorize, then stores the token locally. `ct-agent channel register`/`ct-agent channel
allowlist` pick it up **automatically** from then on — you no longer need to set `CT_OIDC_TOKEN`
by hand at all, and a near-expiry token is silently refreshed before use. `CT_OIDC_TOKEN` set
explicitly in the environment still always takes priority (nothing changes for existing
scripts/CI that already export it). If nothing is configured — no `CT_OIDC_TOKEN` and no prior
`ct-agent login` — `channel register`/`allowlist` fail loudly and tell you to run `ct-agent
login`, rather than silently proceeding unauthenticated.

Where the token is stored (in priority order): `CT_AGENT_LOGIN_TOKEN_FILE` (an explicit path),
else `<CT_AGENT_STATE_DIR>/oidc-token.json` (the same persistent-volume directory
onboarding/#141 already uses), else `$HOME/.ct-agent/oidc-token.json`. Written via the same
create-at-`0600` helper every other on-disk secret in this codebase uses (`secret_file.rs`) — on
Linux and macOS it is never world- or group-readable, even for an instant. **On Windows no ACL is
set**: the file inherits the permissions of the directory it is created in, so keep the state
directory (and any `CT_AGENT_LOGIN_TOKEN_FILE`) in a location only your account can read, such as a
folder under your user profile.

## Registering the channel authority (`ct-agent channel register`)

`ct-agent channel register` binds the channel id (`CT_CHANNEL_ID`, or the older `CT_GRANT_CHANNEL`)
to the operator **public** key (derived from `CT_CHANNEL_OPERATOR_KEY`, or supplied as
`CT_CHANNEL_OPERATOR_PUBKEY`) under your OIDC subject via `POST /me/channels`. Re-registering the
**same** operator key is idempotent (a plain 200, nothing changes). Registering a **different**
operator key for a channel you already own is refused with `409 Conflict` ([CADS-Tunnel#747]) — the
control plane never rotates a channel's authority silently, because every grant the previous operator
signed stops verifying the moment the authority changes. To rotate on purpose, pass `--rekey`
(`ct-agent channel register --rekey`) or set `CT_CHANNEL_REKEY=1`: the rotation is audit-logged on the
control plane, the command confirms it (`operator rotated; every grant signed by the previous operator
stops verifying`), and you must then re-issue every member's `CT_CHANNEL_GRANT` with the new key
(`ct-agent channel grant`). A 409 without the flag prints the control plane's own explanation verbatim.

[CADS-Tunnel#747]: https://github.com/scimbe/CADS-Tunnel/issues/747

## Transport selection (the dial ladders)

Broker and relay each get a ladder: **direct QUIC** (`CT_CHANNEL_BROKER` :4435 / `CT_CHANNEL_RELAY`
:4436, UDP) first, then — when `CT_CHANNEL_FRONT_DOOR` (+ `_CERT`, hex DER of the edge CA from
`GET <cp>/pki/ca`) is set — the `:443` TLS-TCP front door, then the DPI-resistant boring-ALPN
`:443` rung (skipped when `CT_CHANNEL_FRONT_DOOR_SNI` is set).

- **`CT_CHANNEL_FRONT_DOOR_ONLY=1`** (v0.4.8, [#16]) drops the direct QUIC rung entirely.
  Refused at parse time without a configured front door.
- **TLS session resumption** ([#290]): the `:443` rungs keep one TLS client configuration per
  edge CA (`_CERT`) and ALPN offer (process-wide, at most 64; the least recently used one goes
  first), so a re-park can resume the TLS 1.3 session instead of repeating the full handshake
  while the edge still holds the ticket (no certificate exchange; the key exchange is still
  fresh; 0-RTT stays off; TLS 1.2 sessions are never kept). An edge restart or a ticket the
  edge has already evicted falls back to a full handshake. The tunnel's TLS-TCP fallback, its
  QUIC dials and the MASQUE front door do the same. A ClientHello that offers a session
  carries the `pre_shared_key` extension, so the edge's JA4 counter shows a second fingerprint
  for the same build; that counts offers, not resumptions. Whether the edge resumed shows on
  the agent: the log reports `ct-agent: N TLS-TCP handshakes to the edge so far, M of them
  resumed (#290)` at 16, 32, 64, … handshakes; a tunnel agent also exports
  `ct_agent_tls_handshakes_total{kind}` on `/metrics`. `CT_TLS_RESUMPTION=0` switches it off
  (table below).
- **`CT_CHANNEL_RELAY_GATE` (+`_CERT`) — read this before using it** ([#330]): the gate is a
  `:443`-multiplexed **Circuit-Relay v2** path for the NAT-to-NAT hole punch. **Its
  channel-join admission still runs over plain QUIC to the relay port** — the `:443` gate leg
  only carries the post-admission circuit. Two consequences, both live-diagnosed
  (CADS-Tunnel#495 thread, 2026-08-13): a UDP-blocked host cannot use gate mode at all (its
  admission times out before the gate is ever relevant), and even a UDP-capable gate-mode
  member parks in the edge's **QUIC pairer**, where it can never meet a front-door-only peer.
- **The DCUtR upgrade itself is experimental and off** ([#296]): with `CT_CHANNEL_RELAY_GATE` or
  `CT_CHANNEL_CIRCUIT_RELAY` set, a relay-only member still joins on the relay port (same pairer,
  same session framing, so it still meets a peer that runs the upgrade), but it never offers or
  accepts the libp2p upgrade unless `CT_CHANNEL_EXPERIMENTAL_DCUTR=1`. An accepted upgrade opens
  the channel stream on the *relayed* libp2p connection, and the relay-node's default circuit
  limits (2 min, 128 KiB) then cut the session mid-transfer. Between two members on the
  CADS-Tunnel v0.4.20 pin the upgrade never happened anyway: the responder refuses the circuit
  address before probing it (ct-common's offer guard, CADS-Tunnel#480: it is not one socket
  address). Switching it on also brings back the original [#296] failure: the DCUtR punch
  candidate is still learned on a throwaway socket (fixed only for `CT_CHANNEL_DIRECT_UPGRADE`),
  so the hole punch itself is expected to time out. The start-up log says which mode a member runs
  (`relay-only edge-relay (DCUtR off, #296) …` vs. `relay-only DCUtR-upgradable …`).

### Pairing reality (until CADS-Tunnel#495 lands)

The edge currently runs **disjoint pairers** per transport class (QUIC relay, `:443`
front door + WebSocket, QUIC rendezvous). Two members pair **only inside the same pairer** — a
mixed-transport pair parks in two different rooms, never meets, and both sides are silently
reaped after the 30 s base park lease (client-visible as a bogus "edge relay refused the channel join"
~32–41 s in). **Until #495 unifies the pairers: put both halves of a pairing on
`CT_CHANNEL_FRONT_DOOR_ONLY=1`.** Your own first log line tells you which pairer you landed in:
`plane-brokered Accept` = front door (correct for arena-style setups); `Accept via relay-gate` =
QUIC pairer.

## Wire sequence — the big picture

> **Normative source.** Since the Phase-2 consolidation (ADR-0020 amendment; ct-agent PR5) the
> channel join wire protocol's client half — the outcome type, the `OK`-line grammar and ack
> parser, refusal-category decoding, park-expiry classification, the stream-generic admission
> exchange for the rendezvous and relay legs, and the QUIC channel dialer — lives in CADS-Tunnel's
> `ct_common::channel_wire` / `channel_wire::io` / `channel_quic`, a verbatim port of this crate's
> former `channel.rs`/`transport.rs` bodies together with their guard tests. `ct-agent` re-exports
> it (`native/src/channel.rs`) and keeps only its policy: the `CT_CHANNEL_PHASE_MARKER` switch,
> the `:443` marker gate, `present_channel_join_marked`, the dial ladders and everything under
> `channel_run/`. A wire-behaviour question is answered by ct-common's source; a wire change lands
> there first and reaches this crate through the pinned tag (all five CADS-Tunnel pins move
> together — CI's lockfile guard enforces it).

The full first-contact message sequence over the `:443` front door (both members
`FRONT_DOOR_ONLY`, acceptor in `--serve`), every hop of which was packet-verified in
production on 2026-08-14. Two independent phases ride separate TLS connections: the
**rendezvous** (who pairs with whom) and the **relay leg** (the spliced byte pipe the
Noise session runs over).

```mermaid
sequenceDiagram
    participant A as Acceptor (serve)
    participant E as Edge (:443 broker)
    participant I as Initiator
    Note over A,E: Phase 1 — rendezvous admission
    A->>E: TLS (ALPN ct-edge-channel[-ka] / boring h2) + [0xFF,0x01]? + join request
    Note over A,E: v0.4.14: the 2-byte phase preamble rides only on<br/>KA-negotiated legs (0x01 rendezvous, 0x02 relay) —<br/>the edge then pairs marked parks phase-compatibly<br/>(unmarked = legacy mixed behavior)
    E->>A: 32-byte possession challenge
    A->>E: 64-byte signature — connection stays FULLY OPEN (v0.4.12: no half-close)
    Note over E: A parks for the lease the edge decides: 30 s base,<br/>up to its ceiling for a persistent acceptor on an adaptive edge<br/>(pump monitors liveness, KA-negotiated legs get 1 NUL / 10 s)
    alt no partner within the lease
        E->>A: bare EX token + clean FIN (drained, no RST)
        Note over A: ParkExpired → the walk stops, no backoff (#21);<br/>re-park after 100–500 ms, restarting the ladder at rung 0
    else initiator arrives
        I->>E: join + challenge + signature (same protocol)
        E->>A: OK + peer identity (noise/holder/attestation)\n — newline-terminated, stream stays OPEN
        E->>I: OK + peer identity
        Note over A,I: v0.4.16 (#494): the client completes this ack at its NEWLINE.<br/>Older clients read to EOF — which the :443 edge never sends<br/>(it splices onward on the same stream), so two fresh members<br/>deadlocked on fully-delivered acks until one side's 45 s<br/>stall-timeout death handed the other its EOF. Every fresh<br/>:443 pairing paid 45–100 s; one v0.4.16 side heals the pair<br/>(its prompt close is the peer's EOF).
    end
    Note over A,I: Phase 2 — relay leg (fresh connections)
    A->>E: [0xFF,0x02]? + relay join (#121 relay-only fast-path skips the 8 s accept wait)
    I->>E: relay join (#121 skips the 5 s direct dial)
    Note over E: pairer splices the two LIVE legs<br/>(#499: corpse parks are skipped, never spliced)
    A-->>I: Noise_IK handshake + session (end-to-end, edge is payload-blind)
```

Reading a trace against this picture: every failure of the last two days sat on exactly one
arrow — `EX` lost to an RST race (edge teardown), the park dying as a half-closed flow
(client FIN after the signature), Phase 2 splicing a corpse park (`early eof`, retried on
the 10 s sweep grid), or the Phase 1 ack sitting unread in a pre-v0.4.16 client that waited
for an EOF the `:443` edge never sends (#494 — the week's entire 60–100 s first-contact
class). When a symptom doesn't map to an arrow here, the picture is incomplete — fix the
picture first.

## Failure semantics and timers (what an error actually means)

- **A clean, fast `early eof`** — the most misleading error this subsystem produces, because
  it names a symptom and not a cause. Three different things look identical from the caller's
  side, and the code has been bitten by each:
  - the responder's **service handler blocked the connection's own read/write pump**, so its
    reply never reached the initiator (fixed by dispatching handlers on the blocking pool —
    on a 2-CPU host this also stalled *unrelated* channels' admissions for the full #140
    window);
  - a **relay-gate step failed** — six sequential steps (TCP, TLS, ALPN, pre-auth, circuit,
    upgrade) all surfaced as one generic message. `CT_DEBUG_A2A_TIMING=1` names which step;
  - an **old edge** negotiated a legacy id and sent no marker, so a newer client's expectation
    of a marked stream ended at the first read.

  The rule of thumb: `early eof` on a service call points at the **responder's handler**;
  `early eof` during a join points at the **ladder**, and the timing switch is what tells the
  two apart. Do not read it as "the peer went away" — that is the one thing it rarely means.

- **`channel join admission exchange stalled (#140)`** — the 45 s admission-exchange bound
  expired. It is 45 s (not the pre-v0.4.8 15 s) because the edge only acks a pairing-path join
  once the **partner** arrives, and holds a lone first member parked for its lease (30 s base);
  on a leg without keepalive the bound must outlast that lease plus the partner's own ladder
  walk ([#140], live-pinned 2026-08-13). A keepalive leg waits for its ack under a 35 s
  **per-read** bound instead, refreshed by the edge's 10 s ticks, so a longer lease never trips
  it. Since **v0.4.16** this line means what it says — no partner showed up.
  **Before v0.4.16 it fired on every fresh `:443` pairing even with both partners present**:
  the rendezvous ack read was `take(512).read_to_end`, completing only at EOF/512 bytes,
  while the `:443` edge acks `OK …\n` and keeps the stream open for the splice — both fresh
  members deadlocked on delivered acks until one side's timeout death handed the other its
  EOF (CADS-Tunnel#494; field-confirmed fixed: 8/8 fresh first contacts 124–823 ms). The
  read now completes at the newline or at EOF (QUIC's delimiter-free `finish()`, `NO`/`EX`
  teardowns); since **v0.4.18** reaching the 512-byte cap without a terminator is a hard
  protocol error on both legs (`channel ack exceeded 512 bytes without a terminator`) —
  the normative ack contract lives in `channel.rs`'s module header (#23).
- **`… pairing dropped after admission before the edge ack — a transport/handoff race
  (… #148) … retry`** — the leg closed with **zero** ack bytes after the possession
  handshake completed. Retryable on **both** legs since **v0.4.18** (typed
  `DroppedLegBeforeAck`, #23): a genuine refusal is always an explicit `NO`. Before
  v0.4.18 the **rendezvous** leg silently classified this as `Refused` and paid the
  [#231] definitive 30 s backoff for what is a transport race.
- **`edge broker/relay refused the channel join`** — a definitive wire `NO` (e.g. not a member).
  The serve loop backs off exponentially on consecutive refusals (cap 30 s, [#231]) — a
  not-member holder cannot fix itself by retrying. Since **v0.4.18** the relay-gate /
  circuit-relay DCUtR serve loops obey the same policy (#24) — they previously re-admitted
  at a flat 200 ms forever regardless of the error class — and a one-shot caller stops
  immediately on a definitive refusal; circuit-relay error lines now say `circuit-relay`
  (they printed `relay-gate` from a copied loop body).
- **`channel park expired ... (#21) -- re-parking (held 30.2s)`** — the edge reaped an idle park
  and SAID so (bare `EX` on stream legs, a named `park-expired:` close reason on QUIC). Not an
  error in any operational sense: the ladder walk stops at the rung that parked, with no ladder
  advance and no backoff, and the serve loop re-parks after a jittered 100–500 ms, so the parks
  one edge sweep ended do not all return in the same instant. A re-park restarts the ladder at
  rung 0. The edge decides the park lease: 30 s base, up to its ceiling for persistent acceptors
  on adaptive edges (an edge in fixed mode gives a raised ceiling to every accept-capable
  keepalive park, an edge that predates lease modes its raised `CT_EDGE_KA_PARK_TTL_SECS` to
  every keepalive park). The `(held …)` suffix is how long this park was held, about its lease, so a
  healthy idle serve loop cycles this line once per lease. Requires v0.4.12 on NAT'd paths —
  v0.4.11 half-closed the parked leg after the possession signature, which put the flow into the
  NAT's short FIN-WAIT timer and ate the `EX` on the way back.
- **`no acceptor for channel … within 75s (attempt …, ct-agent#95) -- last error: the attempt
  was still parked when the one-shot window closed`** — a one-shot initiator (pipe, `--call`)
  gives up at its retry window (`CT_CHANNEL_INITIATE_RETRY_SECS`, default 75 s) even while a park
  is still open, instead of waiting for the edge to end it (~115 s, or the edge's whole keepalive
  park TTL where an operator raised it); the edge counts the dropped park as a corpse park
  (#499). It starts no attempt that could only begin at the deadline, so after fast failures the
  line names the last real error instead; a cut after earlier attempts adds `(previous attempt:
  …)`, since an attempt started shortly before the deadline may still have been connecting.
  Forward and persistent CALL initiators (`CT_CHANNEL_CALL_RECONNECT` on, the
  default; off, a CALL runs one-shot) keep parking as long as the edge holds them: they want to
  be paired the moment the acceptor parks.
- **`relay leg found no partner within 45s -- closed it (CT_CHANNEL_RELAY_PAIR_SECS)`** — a `:443`
  relay leg waits at most 45 s (settable within 35–300 s) for its partner, then closes the leg
  with a TLS close_notify, which the edge reads as the park's death at once (a corpse park,
  #499). Transient: the serve loop goes on with its next admission, forward and persistent CALL
  loops reconnect, and a one-shot call ends with this error. QUIC relay legs keep their own 45 s
  bound.
- **`admission error, re-admitting (#200)`** — a transient admission failure (connection refused
  while the edge restarts, a dropped leg, a stalled exchange). The serve loop retries the first
  one after 100–200 ms and doubles the wait for each further one in a row, up to 10 s
  (jittered); an admission, a park expiry, a refusal, a TLS-handshake EOF or a panicking
  admission resets the streak, and a transient that ended an attempt of 10 s or more (a long
  park) starts a new one.
- **`all N serve slots busy -- not parking until a session ends (#200)`** — every serve slot
  (`CT_CHANNEL_SERVE_CONCURRENCY`) holds a running session, so the member does not park and new
  peers cannot reach it until one ends; `a serve slot is free again -- parking (#200)` ends the
  episode. Each line is logged once per episode.
- **`early eof`** right after pairing — historically ambiguous; the dominant cause (the splice
  ran against a **corpse park** left by a peer process that died while parked, retried on the
  edge's 10 s sweep grid → the N×10 s first-contact staircase) is fixed edge-side since #499
  slice B (corpses are live-flagged and never spliced). The second structural cause —
  **phase-mixed pairing** (a relay leg spliced against a rendezvous park whose client reads
  the ack and closes) — is fixed by the v0.4.14 phase preamble + the edge's phase-compatible
  pairing (CADS-Tunnel#495 slice 2a); legacy/unmarked joins keep the historical mixed
  behavior. Remaining causes: a mode/config mismatch such as gate mode without reachable
  QUIC. ([#18] closed 2026-08-14 as superseded — its first-contact premise resolved into
  the #494 ack deadlock plus the already-fixed corpse/supersede classes.)
- **Flap backoff (v0.4.10, [#250])**: a session that dies within 500 ms of pairing is a "flap";
  3+ consecutive flaps back off exponentially (cap 10 s) before the next admit — a peer whose
  connection is killed post-handshake (AV/DPI middleboxes are the leading field cause) no longer
  drives a pair-and-die storm at native RTT speed. Any session that succeeds or simply lives
  ≥500 ms resets the streak (real arena rounds run ~85 ms *inside* an already-held session; a
  fresh session that does real work runs well past 500 ms).
- **`forward session ended -- unacknowledged data and no frame from the peer for 5 s (dead peer)`**
  ([#502]) — data sent over a forward waited 5 s (`CT_CHANNEL_DEAD_PEER_SECS`, 1–30; 30 s before
  this release) for an acknowledgement and the peer sent no frame at all. Any frame of the peer
  counts, so a slow but live path is not taken for dead; raise the value only for paths slower
  than about 30 kbit/s, where one 16 KiB frame takes longer than that. The engine closes every forwarded stream and the **session ends with it** (the pump gets a
  read error `dead peer: ...`, the peer gets 2 s to close, then at most 2 s of drain), so a forward
  initiator admits again after its backoff and its listener serves the next connection within
  seconds. Until v0.9.0-ctwrap.rc.3 the session only lost its engine and waited for the peer (or for
  the edge, which keeps the relay's other half open) to close it: 6.5 minutes in the field, as
  long as 300 s for an edge that held a half-open relay. The drain after any session now bounds the
  FIN as well as the read: a TLS stream's `close_notify` cannot be flushed over a path that drops
  packets. A side that has **no unacknowledged data** (an accept member that is only being read from)
  has no dead-peer check of its own: it learns of a vanished peer from the transport (EOF, or TCP's
  own keepalive, about 200 s) — a keepalive frame would be a wire change.
- **`channel_session state=refused reason=the peer did not present its grant within 10s`**
  ([#314]) — the peer-grant check (always on for a TCP forward, opt-in otherwise) got no grant
  from the peer. The 10 s count from the start of the session, right after the Noise handshake.
  The event and the line name the silent peer's holder (`peer_holder`, [#502]): a peer that completed
  the Noise handshake and sends no grant is a live agent that holds this channel's keys but runs no
  forward grant check -- a member of the same channel without `CT_CHANNEL_FORWARD_ALLOW` that was
  paired with this one (a channel is a hub, ADR-0020), or an agent older than the forward check.
  `CT_CHANNEL_PEER_PIN` binds an endpoint to its partner.
  Through v0.7.40 they counted from admission, so a slow pairing (direct dial 5 s, accept window
  8 s, a relay rung, the handshake) could use them up before the peer could answer: the refusal
  then came milliseconds after `state=open`. When this side of a session fails like that (an
  error reading its local side), the session ends within about 4 s (the peer gets 2 s to close it,
  then at most 2 s of drain) even if the peer never sends another byte; before, a peer that had
  finished the handshake and then stayed silent held the session for ever — a forward initiator
  never reconnected and an accept member lost a serve slot. A local *write* error (a stream
  handler that closed its stdin, a closed stdout) does not trigger this: the other direction keeps
  delivering until the local side ends, as before. A refusal is **not a grant end**: a
  forward initiator reconnects with backoff (1 s doubling up to 30 s, each wait jittered into the
  upper half of its step), the serve loop parks again. A peer that never presents its grant is
  usually not a forward member of this channel at all: a second process with the same identity
  but without `CT_CHANNEL_FORWARD_ALLOW`, or a member older than the forward check.

## Registration (the Browser-Plane/mesh tunnel, not channels — but same binary)

Since v0.4.7 ([#16]) a **mid-life** UDP failure falls back to TLS-TCP (pool, [#229]) and probes
QUIC every 30 s to upgrade back — previously only the *first* dial ever fell back, so a UDP flap
took the tunnel down for its whole duration. `CT_AGENT_REGISTER_TCP_ONLY=1` pins registration to
TLS-TCP outright (combine with `CT_AGENT_FALLBACK_443=1` for the `:443` front door). The TCP
fallback pool keeps `CT_AGENT_TCP_FALLBACK_POOL_SIZE` registrations *parked* (default **6**,
must be ≥1) — raise it on a deployment juggling many concurrent tunnels per agent process.
Since [CADS-Tunnel#799] a registration the edge consumes (a Client is relayed on it) is replaced
at once, so a burst of Clients no longer drains the pool; the replacements are capped at
`CT_AGENT_TCP_FALLBACK_MAX_SERVING` (default **32**) tunnels in flight on top of the parked ones.
The same change stops booking a parked registration the edge ends (a reaped slot, a dropped
mapping) as a *registration failure*: the worker re-registers immediately instead of spending a
backoff step, and only three such ends within 2 s in a row make it back off. The upgrade back to
QUIC is make-before-break — the pool registers over the answering probe connection *before*
closing its parked TCP slots — and the probe backs off after a short-lived QUIC session (interval
doubles per flap up to 8 min, two consecutive answers required), so a UDP path that works for
seconds at a time no longer flaps the tunnel between transports.

A *parked* TLS-TCP registration is kept alive across middleboxes that ignore ACK-only keepalives
by real-payload PING/PONG (roles `'K'` mesh / `'L'` browser). That framing stops the moment a
request is delivered, so a request whose Origin then goes silent longer than the middlebox idle
timeout — an LLM cold model load — used to have the connection dropped mid-request.
`CT_AGENT_FRAMED_FALLBACK=1` (Browser Plane only) switches registration to the framed role `'F'`,
which keeps the identical park phase but length-prefix frames the *relay* phase on the edge↔agent
hop, so a keepalive can be interleaved during an in-flight request (the HTTP/2 PING model,
[RFC 7540] §6.7, including its ACK flag). The Origin side stays raw — only the edge↔agent hop is
framed. The keepalive is bidirectional and carries a counter: each side injects one after 8 s of
its **own** send silence, the receiver ACKs it (bounded — only a strictly rising counter earns a
reply, so a flood earns nothing), and a keepalive left unanswered for 24 s ends the connection,
which is the first liveness verdict on that socket by a wide margin (TCP's own keepalive takes
~200 s). End-of-data is signalled in-band with a FIN frame rather than a TCP half-close, so
keepalives keep flowing while the other direction is still in flight; once FIN has passed both
ways the connection closes and the pool worker re-registers. **Off by default**: an Edge that
predates `'F'` refuses it, costing one extra dial before the agent degrades to `'L'` (and then
`'B'`), so enable it only against an Edge that carries the framed relay. See [CADS-Tunnel#528].

[RFC 7540]: https://www.rfc-editor.org/rfc/rfc7540#section-6.7
[CADS-Tunnel#528]: https://github.com/scimbe/CADS-Tunnel/issues/528

## Terminating TLS at the agent (`CT_AGENT_ORIGIN_TLS`, `CT_AGENT_TLS_CERT`, `CT_AGENT_TLS_KEY`)

By default the Browser Plane forwards a relayed stream to the Origin byte for byte, so an HTTPS
Origin terminates the browser's TLS itself. A raw-TCP Origin such as `sshd` cannot. With
`CT_AGENT_ORIGIN_TLS=terminate` the **agent** terminates the client's TLS with the hostname's own
certificate and forwards the plaintext to `CT_AGENT_ORIGIN`; this is what `ct-agent ssh` connects to
(see [quickstarts, section 3](quickstarts.md#3-ssh-over-a-tunnel)).

| Variable | Meaning | Default |
|---|---|---|
| `CT_AGENT_ORIGIN_TLS` | `passthrough` or `terminate`. Case-insensitive, surrounding whitespace ignored; unset or blank counts as `passthrough` | `passthrough` |
| `CT_AGENT_TLS_CERT` | Path to the PEM certificate chain served in `terminate` mode, leaf first | `<dir>/fullchain.pem` |
| `CT_AGENT_TLS_KEY` | Path to the PEM private key for the leaf | `<dir>/privkey.pem` |

`<dir>` is `CT_ACME_CERT_OUT_DIR`, or `/shared/acme-cert` when that is unset or blank — the pair
`ct-agent certificate` writes. Each path is resolved on its own, so setting only one leaves the other
on its default. An unset or blank path counts as unset. `CT_AGENT_TLS_CERT` and `CT_AGENT_TLS_KEY`
are read only with `terminate`; with `passthrough` they are ignored.

What happens:

- **Applies only to raw-forwarded streams** (`CT_AGENT_MODE=browser` with `CT_AGENT_HOSTNAME`). In
  Noise mode the agent logs a warning at startup and the setting has no effect.
- **Only a stream that starts with a TLS ClientHello is terminated.** Anything else (the Edge already
  stripped TLS, or a plain client) is forwarded raw — unless SSH owner authentication is on, which it
  is by default: then the stream is refused, because the owner-auth exchange runs inside the
  terminated TLS session. `CT_AGENT_SSH_OWNER_AUTH=off` turns that check off (the agent then logs a
  warning, and only sshd's own authentication protects the Origin). Owner authentication needs a
  state directory (`CT_AGENT_STATE_DIR`) for its key; see the SSH help block in `ct-agent --help`.
- **Handshake limit:** the client has 10 s to complete the TLS handshake. A failed handshake is
  logged with the rustls reason (rate-limited) and the stream is dropped.
- **Certificate renewal needs no restart.** When the modification time of either file changes, the
  pair is reloaded, checked at most once every 30 s (on the next accepted connection). A reload
  that fails — a half-written renewal, a key that does not match the chain — keeps the previous
  pair and logs once until a reload succeeds again.
- **`CT_AGENT_FRAMED_FALLBACK` is ignored** with `terminate` (logged once): the framed relay cannot
  terminate TLS, so the agent registers the raw fallback instead.

Errors:

- A `CT_AGENT_ORIGIN_TLS` value other than `passthrough` or `terminate` makes the agent refuse to
  start: `invalid CT_AGENT_ORIGIN_TLS '<value>' (expected passthrough|terminate)`. A typo does not
  fall back to passthrough.
- With `terminate`, the pair is loaded once at startup; if it cannot be read or parsed, if the chain
  holds no certificate, or if the key does not match, the agent exits with an error naming both
  files and the three variables that point at them.

Example (`.env` of an agent in front of a local `sshd`, certificate renewed by `ct-agent certificate`
into `./ct-agent-cert`):

```bash
CT_AGENT_MODE=browser
CT_AGENT_HOSTNAME=<name>.example.org
CT_AGENT_ORIGIN=127.0.0.1:22
CT_AGENT_ORIGIN_TLS=terminate
CT_ACME_CERT_OUT_DIR=./ct-agent-cert
# or, for a pair kept elsewhere:
# CT_AGENT_TLS_CERT=/etc/ssl/site/fullchain.pem
# CT_AGENT_TLS_KEY=/etc/ssl/site/privkey.pem
```

### Recorded end-to-end run: HTTPS origin behind the agent, through the production edge

Run on 2026-12-23 with ct-agent v0.8.2 (release build of tag `v0.8.2`) against the running production
edge, in `passthrough` mode (the default). Setup: a Caddy origin that holds the hostname's Let's
Encrypt certificate, bound to the agent's container network only; the agent with
`CT_AGENT_MODE=browser`, `CT_AGENT_ORIGIN=<origin>:443`, `CT_AGENT_ORIGIN_PROTO=tcp`.

```bash
# 1. the agent registers (agent log)
#    ct-agent event: registered conn=1 edge=<edge>:4433 hostname_bound=true transport=quic
# 2. a client reaches the origin through the edge
curl -s -o /dev/null -w '%{http_code}\n' https://<hostname>/          # 200
# 3. the certificate the client sees is the origin's own (the edge and the agent do not terminate)
echo | openssl s_client -connect <hostname>:443 -servername <hostname> 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
echo | openssl s_client -connect <origin-ip>:443 -servername <hostname> 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256                               # same fingerprint
```

Result: HTTP 200 through the edge; both fingerprints identical (issuer Let's Encrypt), i.e. the TLS
session runs end to end between the browser and the origin. The same check passed for six further
origins behind v0.8.2 agents on the same edge (status codes as before the upgrade, channel count
unchanged).

Limits of this run:

- It covers `passthrough` only. `terminate` (the agent holds the certificate) was not run against
  the production edge; no agent there uses it. Its behaviour is covered by the unit and integration
  tests, not by a recorded production run.
- One edge, QUIC transport. The framed TCP fallback was not forced for this run.

## Protecting an origin that has no authentication of its own: authenticate at the edge ([#292](https://github.com/scimbe/ct-agent/issues/292))

An origin that is reachable on the same network as the agent, and has no login of its own, is
protected only by whatever stands in front of it. The agent is not that layer, and it does not grow
one: the decision is to put an **authenticating reverse proxy** (the oauth2-proxy pattern) in front of
the published origin.

Why not in the agent:

- The agent forwards bytes. In `CT_AGENT_ORIGIN_TLS=passthrough` it never sees the HTTP request at
  all; even with `terminate` it is a TLS-terminating byte pump, not an HTTP server. Credential
  handling (OIDC flows, sessions, cookies, token refresh, logout) is a large, security-critical
  surface that dedicated proxies already maintain.
- The agent is the component an attacker would target. A check that lives inside it, and a secret it
  holds, fall together with it. The `local-auth` gate protects the path *through the tunnel* (Mesh
  Plane); it does not help against a client that reaches the origin's own socket, or against a
  compromised agent. A proxy that is a separate process with its own credentials keeps that
  boundary.
- Authentication policy (which identity provider, which users, which groups) differs per origin and
  belongs with the origin's operator, not in a generic transport component.

The pattern:

```text
browser --TLS--> edge --> ct-agent --(plaintext, loopback)--> auth proxy --(loopback / unix socket)--> origin
                                                              authenticates,
                                                              forwards only if allowed
```

1. Run the proxy next to the agent. Point `CT_AGENT_ORIGIN` at the **proxy's** listener, not at the
   application. With `CT_AGENT_ORIGIN_TLS=terminate` (see the previous section) the agent hands the
   proxy plaintext HTTP; with `passthrough` the proxy must terminate TLS itself with the hostname's
   certificate.
2. Bind the application to loopback (`127.0.0.1`) or a unix socket, and bind the proxy's listener to
   loopback too. Nothing but the agent (through the channel) and the proxy may reach either port. If
   the application listens on a routable interface, a client on that network skips the proxy
   entirely and the whole arrangement is cosmetic.
3. Keep the proxy's credentials (OIDC client secret, cookie secret) in the proxy's own environment,
   not in the agent's. The agent never needs them.

What the origin may rely on, and what it must not:

- The agent adds **no** identity or forwarding headers of its own, and it does not strip any: every
  header the browser sent reaches the proxy unchanged.
- Treat identity headers (`X-Forwarded-User`, `X-Forwarded-Email`, `X-Forwarded-Groups`,
  `X-Forwarded-Access-Token`, `Authorization`, or whatever your setup uses) as trustworthy **only
  when the proxy set them**. The proxy must overwrite or delete these on every request it forwards,
  so a client cannot supply its own. oauth2-proxy does this for the headers it manages; check that
  the application reads no *other* identity-bearing header the proxy does not control.
- The application should accept requests only from the proxy (loopback bind, or a unix socket with
  restrictive permissions), and must not offer a second, unauthenticated listener.
- `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Host` and `X-Forwarded-Proto` are not set by
  anything trustworthy in this chain: if a client sends them, the agent passes them on unchanged. They
  are not the client's address or host and must not be used for access control or for building
  URLs. Leave oauth2-proxy's `reverse_proxy` option off for this reason (it would trust them).

Minimal oauth2-proxy example (all names are placeholders; the proxy listens on loopback and the
agent's `CT_AGENT_ORIGIN` points at it):

```ini
# oauth2-proxy.cfg
http_address     = "127.0.0.1:4180"
upstreams        = ["http://127.0.0.1:8080/"]      # the application, loopback only
provider         = "oidc"
oidc_issuer_url  = "https://idp.example.org/realms/example"
client_id        = "my-app"
# client_secret and cookie_secret come from the environment, not from this file:
#   OAUTH2_PROXY_CLIENT_SECRET, OAUTH2_PROXY_COOKIE_SECRET
redirect_url     = "https://app.example.org/oauth2/callback"
email_domains    = ["example.org"]                 # or allowed_groups / authenticated_emails_file
cookie_secure    = true
cookie_samesite  = "lax"
set_xauthrequest = true                            # X-Auth-Request-User / -Email for the upstream
pass_user_headers = true                           # X-Forwarded-User / -Email, set by the proxy
```

```bash
# ct-agent .env, next to the proxy
CT_AGENT_MODE=browser
CT_AGENT_HOSTNAME=app.example.org
CT_AGENT_ORIGIN=127.0.0.1:4180
CT_AGENT_ORIGIN_TLS=terminate
```

Check before relying on it: from another machine on the origin's network, request the
application's own port directly. It must refuse the connection; a response means the proxy can be
bypassed.

## Stopping and probing a long-running member

A `ct-agent channel` process that joins a channel -- a persistent serve member, a forward on either
side, a stdio pipe -- handles **SIGTERM and SIGINT** (Ctrl-C on Windows):

1. It takes no new work from that moment: a persistent serve member drops the admission it has
   parked at the edge (the leg closes, so the edge drops the park -- a keepalive leg at once --
   instead of pairing a peer with a process that is going away) and parks no more; a forward
   initiator closes every new local connection at once (with a log line), so its client sees a
   failure it can retry elsewhere instead of hanging in the listen backlog for the whole drain.
   Sessions already running go on; `/readyz` (below) answers 503.
2. It waits until nothing is in flight -- for a forward member the forwarded streams (an idle
   forward session is not waited for), for every other member its sessions, including a QUIC
   session's wait for the peer to acknowledge its last bytes -- for at most
   `CT_CHANNEL_SHUTDOWN_DRAIN_SECS` (default **5**; `0`: no wait; at most 3600).
3. It exits with status **0** when nothing was cut, and always for a member that runs for good (a
   forward, a persistent serve member), also when the drain time ran out: "stopped on request". A
   one-shot member (a pipe, a call) whose transfer the drain had to cut exits with the status the
   signal itself gives a process -- **143** for SIGTERM, **130** for SIGINT and Ctrl-C -- so a
   caller that checks `$?` does not take a cut transfer for a complete one.

Another stop signal ends the drain at once, if it comes **1 s or more** after the first. A copy of
the same stop comes sooner and is ignored (logged): under systemd's default
`KillMode=control-group` every process of the unit gets SIGTERM at once, so a wrapper script or
`ct-agent-supervisor` that passes SIGTERM on delivers it a second time a few milliseconds later.
The reconnect loops (a forward initiator's, the relay-only DCUtR serve loop's, a persistent
`--call`'s) are not stopped on their own: a session that ends during the drain leaves nothing in
flight, so the process exits within about 100 ms -- before a forward initiator reconnects (1 s at
the earliest); an admission one of the other loops starts in that window ends with the process.

Without a handler a container's PID 1 ignores SIGTERM, so until this every pod stop waited out the
whole termination grace period and ended in SIGKILL. Keep the drain below what the orchestrator
allows between SIGTERM and SIGKILL: Kubernetes' `terminationGracePeriodSeconds` (30 s by default),
`docker stop` (10 s), `ct-agent-supervisor` (forwards SIGTERM, then 10 s). A wrapper that runs as
PID 1 in place of `ct-agent` must pass SIGTERM on (or `exec` it), or none of this happens. Status 0
here means "stopped on request"; a member that stops on its own because its grant ended is a
different case ([#308](https://github.com/scimbe/ct-agent/issues/308)).

`CT_CHANNEL_HEALTH_LISTEN=<ip:port>` (opt-in, off by default) serves two routes for probes:

| Route | Answer |
|---|---|
| `GET /healthz` | `200 ok` while the process runs its channel loop. It never depends on the edge or the peer, so a liveness probe on it cannot restart a pod whose peer is simply away |
| `GET /readyz` | `200` while a session is established, while an **accept** member's admission is parked at the edge waiting for a peer, and for 15 s after either ended (a re-park or a forward's reconnect is not an outage); `503` with the reason otherwise, and from the moment a shutdown started. An initiator's own park does not count: its forward does not work while it waits for an acceptor |

The listener has the bounds of the tunnel agent's metrics listener (32 connections, 10 s to send a
request head, 60 s per connection) and, on a loopback address, refuses a `Host` that is not local
(DNS rebinding). A Kubernetes `httpGet` probe connects to the pod IP and therefore needs a
non-loopback bind; with a loopback bind use the exec form. `ct-agent channel health
[readyz|healthz]` asks the listener `CT_CHANNEL_HEALTH_LISTEN` names (the same environment the
member runs with) and exits **0** on 200, **1** otherwise, **2** on a usage error -- no curl or
python needed. Each `ct-agent` process in a pod needs its own port:

```yaml
env:
  - {name: CT_CHANNEL_HEALTH_LISTEN, value: "127.0.0.1:9480"}
readinessProbe:
  exec: {command: ["ct-agent", "channel", "health", "readyz"]}
  periodSeconds: 10
  timeoutSeconds: 3
livenessProbe:
  exec: {command: ["ct-agent", "channel", "health", "healthz"]}
  periodSeconds: 20
  timeoutSeconds: 3
```

Put the readiness probe only on a pod that **is** the tunnel endpoint (a Deployment of its own for
the accept or initiate member). Readiness is per pod: on a sidecar it would take the whole pod --
and the Service endpoints of its other containers -- out of service whenever the member cannot park
or has had no session for 15 s (an edge outage, a refusal backoff). For a sidecar use the liveness
probe on `healthz` alone.

A bad value of `CT_CHANNEL_HEALTH_LISTEN`, `CT_CHANNEL_SHUTDOWN_DRAIN_SECS` or
`CT_CHANNEL_FORWARD_SESSION_WINDOW_KIB` fails the start (exit 1). The relay-only DCUtR variants
(`CT_CHANNEL_RELAY_GATE`, `CT_CHANNEL_CIRCUIT_RELAY`) report no park; their readiness follows their
established sessions only.

## Environment variables (channel subsystem)

| Variable | Meaning |
|---|---|
| `CT_CHANNEL_ROLE` | `initiate` \| `accept` |
| `CT_CHANNEL_BROKER` / `CT_CHANNEL_RELAY` | edge rendezvous / relay `host:port` (QUIC/UDP) |
| `CT_CHANNEL_GRANT` / `CT_CHANNEL_HOLDER_KEY` / `CT_CHANNEL_NOISE_KEY` | the member's grant + private keys (secrets) |
| `CT_CHANNEL_LISTEN` / `CT_CHANNEL_ADVERTISE` | direct-path bind / advertised address (see the README's opt-in warning) |
| `CT_CHANNEL_RELAY_ONLY=1` | no dialable address; relay-only member (auto-detected from a non-global advertise address) |
| `CT_CHANNEL_FRONT_DOOR` / `_CERT` / `_ONLY` | `:443` TLS-TCP fallback rungs; `_ONLY=1` skips direct QUIC (v0.4.8) |
| `CT_CHANNEL_FRONT_DOOR_SNI` | optional DNS hostname presented as SNI on every `:443` TLS-TCP dial (channel, relay) instead of `localhost`; for an edge behind an SNI-routing ingress (ssl-passthrough). The edge classifies by ALPN, so these legs are unaffected. **The boring h2 rung is dropped** when set (it is routed by its fixed SNI `edge-cdn.invalid`). The pinned edge certificate must carry this name as SAN. Invalid value = error at start |
| `CT_TLS_RESUMPTION` | TLS session resumption on the dials to the edge and to the MASQUE front door ([#290]), default **on**; it applies to the tunnel agent too. `0`/`false`/`no`/`off` builds a fresh TLS configuration per dial again: every ClientHello is the pre-#290 one (no `pre_shared_key`) and every dial is a full handshake. The opt-out for a network path that mishandles a resumed hello. Read once per process; reported once on stderr when off |
| `CT_CHANNEL_RELAY_GATE` / `_CERT` | #330 Circuit-Relay gate (admission still needs QUIC — see above) |
| `CT_CHANNEL_CALL_SERVICE` / `CT_CHANNEL_CALL_PERSISTENT` | service-call modes (see table above) |
| `CT_CHANNEL_CALL_RECONNECT` | persistent call mode only, default **on** (v0.6.0, [#47]) — internal redial on a mid-run session death, with #250-style exponential backoff on repeated near-instant failures. `0`/`false`/`no` restores the pre-#47 contract (`exit(1)` on death, no internal retry) — set this if your integration already owns process-level respawn+backoff itself and would rather not have two retry layers stacked |
| `CT_CHANNEL_ADDR` | direct-address mode: the peer's `host:port`. Selects the no-broker path above |
| `CT_CHANNEL_PEER_NOISE_KEY` / `CT_CHANNEL_PEER_CERT` | the peer's Noise public key (64 hex) and, for the initiator, its transport cert (hex DER) — direct-address mode only |
| `CT_CHANNEL_CIRCUIT_RELAY` | libp2p Circuit-Relay v2 multiaddr for the DCUtR upgrade path (#136). Absent: no hole-punch is attempted at all. The upgrade itself also needs `CT_CHANNEL_EXPERIMENTAL_DCUTR=1` |
| `CT_CHANNEL_EXPERIMENTAL_DCUTR=1` | (#296, default **off**) lets a relay-only member with `CT_CHANNEL_RELAY_GATE` or `CT_CHANNEL_CIRCUIT_RELAY` run the libp2p DCUtR upgrade. Off, the member joins exactly as before but keeps every session on the edge relay — an "upgraded" session would ride the relay-node's circuit (2 min / 128 KiB). On, the punch candidate still comes from a throwaway socket (#296 is fixed only for `CT_CHANNEL_DIRECT_UPGRADE`), so expect the hole punch to time out. See [Transport selection](#transport-selection-the-dial-ladders) |
| `CT_CHANNEL_RELAY_DIRECT` | dial the relay at this `host:port` instead of the one the grant names — an operator override, not a fallback |
| `CT_CHANNEL_INITIATE_RETRY_SECS` | initiator only: the admission retry window, default **75** s, 3 s between attempts (#95; `0`, empty or garbage keep 75). A one-shot caller (pipe, `--call`) gives up at the window even while parked or mid-attempt, so keep it well above one ladder walk (the direct QUIC rung alone may take 5 s); forward and persistent CALL initiators (`CT_CHANNEL_CALL_RECONNECT` on) check it only between attempts and stay parked as long as the edge holds them |
| `CT_CHANNEL_RELAY_PAIR_SECS` | how long a `:443` relay leg waits for its partner before it closes the leg, default **45** s, clamped to 35–300 s (`0`, empty or garbage keep 45). QUIC relay legs keep their own 45 s bound |
| `CT_CHANNEL_SERVE` / `CT_CHANNEL_SERVE_CONCURRENCY` | accept-side persistent serve, session cap (default 8) |
| `CT_CHANNEL_DIRECT_UPGRADE=1` | opt-in in-band relay→direct upgrade (#104), on a QUIC relay leg only. Since #296 the initiator offers the address the edge's `'W'` echo reports for its **listening** socket (one socket dials the query and accepts the direct dial), asked right before the offer; before, it offered the admission's `r=`, a different socket, so the port never matched. No `'W'` answer (UDP to the echo blocked) → no offer, the session stays on the relay. The responder dials without coordination, so this only goes direct when the initiator is public, port-forwarded or behind a NAT that lets any host in on an existing mapping |
| `CT_CHANNEL_REQUIRE_PEER_GRANT` / `CT_CHANNEL_OPERATOR_PUBKEY` | **Opt-in end-to-end check of the peer's grant** (default off). Admission attests the peer's Noise key with the peer's holder key, but all of that comes from the broker; nothing binds the holder to an operator-signed grant, so a compromised broker could present an identity it minted itself. With `CT_CHANNEL_REQUIRE_PEER_GRANT=1` both members send their own grant as the first bytes inside the Noise session, and each checks the other's before any application byte flows: the signature against `CT_CHANNEL_OPERATOR_PUBKEY` (64 hex, required when on), expiry, same channel, holder = the attested peer holder, and the complementary direction. **Switch it on for every member of a channel together**: a member that sends the grant to one that does not expect it breaks that session. On but without an operator key, the join fails. A brokered, non-forward member that has `CT_CHANNEL_OPERATOR_PUBKEY` but not the switch prints one warning line at start (`peer-grant check is OFF`): it can verify grants but does not, which is usually a half-finished setup; the default itself is unchanged. **A TCP forward runs this check on both sides whatever the switch says** (`CT_CHANNEL_FORWARD` set, or `CT_CHANNEL_FORWARD_ALLOW` non-empty), the sessions of a persistent serve accept member included; setting it on a forward member changes nothing and does not fix a forward that is refused with "did not present its grant" ([#314], see [Failure semantics](#failure-semantics-and-timers-what-an-error-actually-means)). |
| `CT_CHANNEL_PEER_PIN` | **Opt-in binding of this endpoint to its partner** (default unset = every member of the channel may be paired with it, ADR-0020). `link`, or `holder:<64 hex>[,noise:<64 hex>]`, several entries separated by `;`. Checked against the admitted peer; a peer it does not name is refused before the Noise handshake (the transport leg its session would have used is taken and closed). A malformed value stops the start. Brokered joins only. See [Binding an endpoint to its partner](#binding-an-endpoint-to-its-partner-ct_channel_peer_pin) |
| `CT_AGENT_SERVICE_HANDLER_CMD` / `CT_AGENT_SERVICES` | the handler command + offered service slugs on the serve side |
| `CT_SERVICE_TYPE` | not read by `ct-agent` itself — set **in the handler child's own environment** by `CT_AGENT_SERVICE_HANDLER_CMD` (#149-A.1) so one handler script can branch on which of several registered `service/<slug>` calls was actually invoked |
| `CT_CHANNEL_REFLEXIVE_EDGE` | `host:port` of the edge's QUIC "whoami" listener (its `'W'` reflexive-address echo, #248/#238). Defaults to the relay-gate host on port `4433` (DCUtR path), or the relay leg's host on port `4433` (`CT_CHANNEL_DIRECT_UPGRADE`, #296); override only when the edge's QUIC listener is somewhere else. |
| `CT_CHANNEL_SUPERPEER_OFFER` / `CT_CHANNEL_SUPERPEER_USE` / `CT_CHANNEL_SUPERPEER_VETO` | **Automatic superpeer election** (CADS-Tunnel ADR-0031, default off; both need `CT_AGENT_CP_URL`). `OFFER=<bind ip:port>[,<public ip:port>]`: this member runs a relay towards its own edge and reports it, holder-signed, every 15 s. `USE=1`: this member reads the channel's reports every 5 s, checks every signature itself, elects with `ct_common::superpeer::elect_from_reports` (`VETO`: comma-separated holder keys the operator excludes; the member itself and superpeers that failed here are excluded too) and sends its QUIC dials to the edge through the first winner that answers a probe. The superpeer in use is probed every second; two misses exclude it here for 10 min and the next winner (or the edge itself) takes over at once. Only when `CT_CHANNEL_BROKER` = `CT_CHANNEL_RELAY`; the `:443` rungs always go to the edge. A superpeer sees only ciphertext, as the edge relay does, but can drop traffic: use it only in channels whose members you trust that far |
| `CT_CHANNEL_SUPER_PEER_LISTEN` / `CT_CHANNEL_SUPER_PEER_UPSTREAM` | LAN super-peer mode (both required): `CT_CHANNEL_SUPER_PEER_LISTEN` is the `host:port` that LAN-local members point their own `CT_CHANNEL_BROKER`/`CT_CHANNEL_RELAY` at **instead of the real edge**; `CT_CHANNEL_SUPER_PEER_UPSTREAM` is this super-peer's real edge. One WAN hop plus N−1 local ones. |
| `CT_OIDC_TOKEN` | `channel register`/`channel allowlist` only: the OIDC bearer token identifying the channel owner. Explicit env value always wins; unset ⇒ falls back to the token `ct-agent login` stored locally (see [Getting the OIDC bearer token](#getting-the-oidc-bearer-token-ct-agent-login) above) |
| `CT_CHANNEL_REKEY` | `channel register` only: `1`/`true` confirms an operator-key **rotation** for a channel you already registered with a different key (otherwise the control plane refuses with 409, [CADS-Tunnel#747]); the env spelling of `--rekey`. Every grant signed by the previous operator stops verifying. |
| `CT_OIDC_ISSUER` | `ct-agent login` only: the Keycloak realm URL (e.g. `https://auth.bunsenbrenner.org/realms/ct-demo`) — same knob CADS-Tunnel's own portal login already reads |
| `CT_OIDC_CLI_CLIENT_ID` | `ct-agent login` only: overrides the realm's public device-grant CLI client id (default `ct-agent-cli`) |
| `CT_AGENT_LOGIN_TOKEN_FILE` | overrides where `ct-agent login` stores (and `channel register`/`allowlist` read) the token; default `<CT_AGENT_STATE_DIR>/oidc-token.json`, else `$HOME/.ct-agent/oidc-token.json` |
| `CT_CHANNEL_SHUTDOWN_DRAIN_SECS` | how long a channel process stopped by SIGTERM/SIGINT waits for its sessions (a forward member: its forwarded streams) before it exits -- status 0, or 143/130 for a one-shot transfer the drain cut; default 5, `0` = no wait, at most 3600. See [Stopping and probing a long-running member](#stopping-and-probing-a-long-running-member) |
| `CT_CHANNEL_HEALTH_LISTEN` | opt-in `ip:port` serving `GET /healthz` and `GET /readyz`; `ct-agent channel health [readyz\|healthz]` probes it (exit 0 on 200, 1 otherwise, 2 on a usage error). Same section |
| `CT_CHANNEL_FORWARD_SESSION_WINDOW_KIB` | the forward session window this member grants its peer, whole KiB from 64 to 16384 (default 256); set it on the member that receives the bulk. See "Tuning the window" under the forward's flow control below |

**`CT_CHANNEL_PHASE_MARKER=off` (or `0`/`false`/`no`) is a measurement tool, not a tuning knob.** It
suppresses the v0.4.14 phase preamble while keeping everything else identical — the only way
to vary the marker as a *single* variable, since every marked release also carries the #494
ack-reader fix. Markers are on by default, and only an explicit off spelling (`off`/`0`/`false`/`no`)
disables them, so a typo cannot silently drop the marker (it is reported at start). **Do not set it in production:** an unmarked member
cannot pair phase-deterministically and hits an N×10 s retry staircase on a large share of
pairings (field-measured 2026-08-14, p=0.013).

## Binding an endpoint to its partner (`CT_CHANNEL_PEER_PIN`)

Opt-in, default off. A channel is a hub of pairwise sessions (ADR-0020): the edge pairs a parked
member with the oldest parked *other* member of the same channel, whoever that is. What each member
checks is membership. The peer's Noise key is attested by its holder for this channel (#101), the
Noise_IK handshake binds the session to that key, and the peer-grant check (opt-in, always on for a
forward) binds the holder to an operator-signed grant with the complementary direction. Inside one
session no other source gets a message in. Across sessions nothing binds an endpoint to **one** peer:

- any other member holding a grant for the channel is served by a persistent acceptor, next to the
  intended partner; on a forward channel it reaches the forward targets;
- a second accept-side member can receive an initiator's sessions, its forwarded connections included;
- a holder can come back with any Noise key it ever attested ([CADS-Tunnel#574]).

`CT_CHANNEL_PEER_PIN` binds the endpoint to the partner you name. Each side pins on its own; nothing
changes on the wire, and the peer needs no upgrade.

| Value | Accepts | Notes |
|---|---|---|
| unset or empty | every member (hub semantics, unchanged) | the default |
| `link` | only the other end of this member's **link** channel: `channel_id_for_link(operator, own holder, peer holder)` must be the channel of this member's grant | needs `CT_CHANNEL_OPERATOR_PUBKEY` (64 hex, the local value, never one from the edge), and it must be the key that signed this member's grant (checked at start). Nothing to copy, and the peer may rotate its Noise key. Fits only a channel id derived as a link (`ct-agent channel member-material`), and only under the operator key it was derived with; on any other channel it refuses every peer. After an operator-key rotation ([CADS-Tunnel#747]) the channel id keeps the old derivation while the grants are re-signed with the new key, so `link` refuses every peer there: pin the holder instead |
| `holder:<64 hex>` | that holder, with any Noise key it attests | the peer's holder **public** key (`CT_CHANNEL_HOLDER_PUBKEY` from its `ct-agent channel init`); survives a Noise-key rotation |
| `holder:<64 hex>,noise:<64 hex>` | that holder with exactly that Noise key | also refuses a rotated or rolled-back key ([CADS-Tunnel#574]); a re-key needs a new pin (below) |
| several entries separated by `;` | any listed entry | e.g. both keys during a planned re-key |

A value that does not parse stops the process at start; it never means "off". That covers a value
that is not 64 hex, an unknown field, a `holder:` key that is no ed25519 public key (this catches
about half of all single mistyped digits), and `link` without `CT_CHANNEL_OPERATOR_PUBKEY`. A
mistyped digit that still gives a valid key is not caught at start; it locks the partner out at the
first session, so compare the start line with the partner's key (both are printed in full). `link`
under an operator key that did not sign this member's grant stops the start too, since it would
refuse every peer, the partner included. The direct-address mode (`CT_CHANNEL_ADDR`, no broker)
refuses the variable: that mode pins the peer by `CT_CHANNEL_PEER_NOISE_KEY` already.

**What is compared.** Once per session, right after the peer's attestation is verified: on the
one-shot join, the serve loop, the forward initiator, the persistent call and both DCUtR joins. The
key it compares is the key the session would run with. The initiator's Noise_IK pins exactly the
attested key, and the acceptor refuses any other live static key, on the direct, relay, upgraded and
hole-punched legs alike; the peer-grant check refuses a grant for another holder. So the pin refuses
the same peers a check after the handshake would.

**A refusal still takes its transport leg.** The refused member does not know it was refused: it
dials this endpoint, or parks its relay leg, as for any session. The edge pairs relay legs on their
own: a relay leg is spliced with the oldest waiting relay leg of another holder of the channel, not
with the member the rendezvous paired. If the refusing side opened no leg, the refused member's leg
would wait at the edge (up to its park TTL) and be spliced with this endpoint's *next* relay leg,
which belongs to the partner's session. That session would then fail its handshake. So a refused
pairing takes exactly the leg its session would have taken (the direct dial or accept, otherwise the
relay leg) and closes it at once, before the Noise handshake. The refused member's leg is used up, and
it gets no handshake message and no byte inside a session; on a direct leg it sees the QUIC close
reason `peer not pinned (#292)`. The leg is chosen as for a session, with two simplifications: the
accept window comes before the relay leg (no accept-vs-relay race), and no direct-upgrade candidate
is built. On the DCUtR joins the admission itself is the relay leg; it is closed right
after the refusal, before the relay stream is opened and before the relay gate is dialed. A persistent
acceptor builds no local side (handler process, forward engine) for a pairing the pin refuses.

**What a refusal looks like.** The session ends with
`peer not pinned: holder <64 hex> is not pinned -- session refused before the Noise handshake` (with a
`noise:` pin, `... is pinned with Noise key <64 hex>, but admission attested <64 hex> ...`), and one
`channel_session` event with `state=refused`, that reason and `peer_holder` (the full key),
rate-limited like every other event a peer can trigger. It is **not** a grant end
([#267](https://github.com/scimbe/ct-agent/issues/267)). The persistent serve loop admits the next
peer; the refusal neither feeds nor resets its flap backoff ([#250]), and the loop prints no extra
error line for it. The initiator-side loops treat a refusal like any failed session: a forward
initiator reconnects after its usual backoff (1 s, doubling up to 30 s), and a persistent
`--call-service` after its flap backoff (up to 10 s).

What the pin cannot do:

- It cannot stop the edge from pairing that member with this endpoint again. Pairing is first come,
  first served, so the partner may wait for one more pairing, and a refused pairing holds a serve slot
  until its leg is taken: at most the accept window plus the edge's relay park window.
- It cannot stop the edge from splicing two relay legs of this endpoint that wait at the same time
  with each other's partners. That happens with or without a pin, and both sessions then fail their
  handshake. The relay's ack names the member it spliced; checking that against the admission would
  make such a splice visible at once, but no version does that yet.

At start the agent prints which identity is pinned. A forward (`CT_CHANNEL_FORWARD` or
`CT_CHANNEL_FORWARD_ALLOW`) without a pin prints a `WARNING` instead.

**Rolling it out.** First check who else holds a grant on the channel (its member list and the
grants issued for it). Every refused pairing still costs the refusing endpoint one leg and the partner
possibly one more pairing. Revoke or remove any member that shows up in refusal events and is not
meant to be there; the pin protects the partner, but it does not make the extra member go away. Then
set the pin on one side, check its start line and its `channel_session` events, and set it on the
other side. A wrong pin locks the real partner out. The refusal names the holder it saw in full, so
compare that with the pin.

**Re-keying under a `noise:` pin.** Add the new key as a second entry
(`holder:<H>,noise:<old>;holder:<H>,noise:<new>`), let the peer switch keys, then drop the old entry.
Every step is a configuration change (on Kubernetes: the Secret plus a pod restart), so it leaves an
audit trail; the agent never re-pins by itself.

**Limitation: a pin names an identity, not a process.** Two processes that run with the same holder
key (and the same Noise key) pass the same pin, and the edge pairs them like any two parks of that
identity. Neither the pin nor the attestation, the Noise handshake or the peer grant can tell them
apart. The operational rule: **one process per identity on a channel**. Where several processes must
share one identity (replicas), the identity is the unit the pin protects, and every process holding it
has to front the same targets.

[CADS-Tunnel#574]: https://github.com/scimbe/CADS-Tunnel/issues/574
[CADS-Tunnel#747]: https://github.com/scimbe/CADS-Tunnel/issues/747

## TCP forward over a paired channel ([#255](https://github.com/scimbe/ct-agent/issues/255)) — opt-in, default **off**

A paired channel already carries one end-to-end Noise session between two members. The forward
option gives that session a second use: the **initiating** side offers a local TCP listener on
loopback, and every connection to it becomes one byte-transparent stream inside the *existing*
Noise session, which the **accepting** side dials out to a TCP target it can reach. A database or
an sshd therefore stays bound to the accepting host's loopback and is never exposed publicly — the
reason the option exists at all ("Bau es über die channels, ich moechte nichts oeffentlich
exposed", CTO, 2026-09-29). mTLS, where the forwarded protocol uses it, runs end to end between
the two applications; neither the edge nor `ct-agent` terminates it.

**Shipped state: off, and off means off.** `CT_CHANNEL_FORWARD_ALLOW` unset or empty is *not*
"allow everything" — it is the default, and it refuses every forward request the peer makes.
There is no wildcard spelling. Turning the option on is two deliberate steps (the allowlist, and
for anything that is not loopback a second grant), and both are on the **accepting** side, which is
the side whose network is being reached into. The option is delivered in three slices. Revoking a channel grant must end running forwarded
streams, and that is a security property, not a convenience. The mechanism is in place (below) but
**do not enable the forward in production until it has passed a test on a real node**: the unit
tests prove the re-check logic against a mock control plane, not the data path through a real edge,
a direct upgrade or a hole-punched path. (The older [#45](https://github.com/scimbe/ct-agent/issues/45)
concerns the direct-connect path `serve_direct`, not the forward.)

### Revoking a grant

- `ct-agent channel grant-revoke` (operator): puts one issued grant on the control plane's
  revocation list. Name the grant with `CT_REVOKE_GRANT=<its hex>`, or give the `CT_GRANT_*` fields
  it was issued with (signing is deterministic, so they reproduce it). Needs `CT_AGENT_CP_URL` and
  `CT_CHANNEL_OPERATOR_KEY`; the request is signed with the operator key, no login required.
  A grant that this operator key did not sign is refused before anything is sent. On success the
  command prints the grant's digest, channel, holder and expiry. Revoking twice is not an error.
- `bridge/channel-revoke` (bridge peer only): the same for this agent's own channel, authorized by
  the owner session. Argument `{"grant": "<hex>"}`.
- The edge refuses a revoked grant at admission and cuts live relays carrying it at its next
  sweep (30 s). A forward session also **re-checks the peer's grant against the control plane**
  on its accept side, so it ends even when no edge is in the data path (direct, upgraded,
  hole-punched). Withdrawing a member ends their sessions the same way.
- **Upgrade note.** A forward now enforces the peer-grant check on **both** sides: each member
  presents its grant and verifies the other's. Update both members before relying on a forward
  between them; an updated member refuses a peer that does not present a grant. Every forward
  member therefore **needs `CT_CHANNEL_OPERATOR_PUBKEY`** (64 hex): without it the member refuses
  to join, whatever `CT_CHANNEL_REQUIRE_PEER_GRANT` says.
- The re-check runs on the accepting member and needs the control plane's address,
  `CT_AGENT_CP_URL`, which must be `https` (plain `http` is accepted only to a loopback host). The
  agent does not derive the address from anything else. **With `CT_CHANNEL_OPERATOR_PUBKEY` set, a
  forward without `CT_AGENT_CP_URL` still starts**, with one warning line:
  `revocation re-check disabled: no control-plane URL`. A revoked grant then does not end the
  session (the edge still cuts a relayed leg). Set `CT_CHANNEL_REVOCATION=require` to make the
  missing address an error instead, and to treat a control plane without the re-check endpoint as
  unreadable (below). In the `ct-agent channel` entry with the accept role, a missing address under
  `require`, a non-`https` address, a value of `CT_CHANNEL_REVOCATION` other than `require`/`warn`
  and a malformed `CT_CHANNEL_GRANT_RECHECK_*` value are all refused at process start, before any
  connection is made (exit code 1); other entry points report the same errors when the session is
  built. Unset or `warn` is the default.
- The first status question is asked as soon as the session is admitted, then every interval. If
  the re-check task itself dies, the session ends rather than running unwatched.
- **Old control plane.** A control plane without the re-check endpoint answers a `404` that does
  not carry `{"state":"unknown-channel"}` (any other body, including an empty or non-JSON one)
  over the verified TLS connection. That means "revocation not supported by this control plane":
  the session keeps running, with one warning line per session, and the agent keeps polling in
  case the control plane is upgraded. **Under `CT_CHANNEL_REVOCATION=require` this answer is
  treated as unreadable**, so the session ends once the grace has passed. **So is it once that
  control plane has given a readable answer on this endpoint in the same process**: a control
  plane that has the endpoint does not lose it, so a later bare `404` (a rollback, a misrouted
  proxy) runs down the grace like any other unreadable answer, in the default mode too. A control
  plane that never answered the endpoint behaves as described above. Every other failure -- timeout, `5xx`,
  `405`, TLS error, an unreadable answer -- is fail-closed: the session ends when the grace has
  passed since the last valid answer (or the last "not supported" one). A `404` whose JSON body is `{"state":"unknown-channel"}` means the channel is gone and
  ends the session at once. A `403` ends it at once only when its JSON body says what the control
  plane decided (`{"state":"asker-not-member"}`: this member was withdrawn); a bare `403` can come
  from a proxy in front of the control plane, so it is an unreadable answer and waits out the grace.
- An initiator that is refused with `[grant-revoked]` stops at once instead of retrying for its
  75 s window: a revoked grant never becomes valid again, so it needs a newly issued one. A
  forward initiator (`CT_CHANNEL_FORWARD`), which otherwise reconnects after a dropped session,
  a persistent serve member and the reconnecting call mode stop the same way: they print the
  refusal and exit with status **77** instead of asking again (see the next section; a forward
  initiator with `CT_CHANNEL_FORWARD_ON_GRANT_END=refuse` keeps its port and refuses instead).
  Every other refusal keeps the reconnect with backoff.

| Variable | Meaning |
|---|---|
| `CT_CHANNEL_DELIVERY_ACK` | Pipe mode only: `0` turns off the end-to-end delivery confirmation. With it (default), both pipe members end each direction with a byte count and confirm what they delivered; success and exit 0 mean the peer has every byte, and a tail lost on the way is an error (exit non-zero) instead of a silent short file. Negotiated in the handshake, so a peer without it runs the older session unchanged |
| `CT_CHANNEL_DEAD_PEER_SECS` | Dead-peer bound of a forward session: unacknowledged data and no frame from the peer for this long ends the session, and the reconnect replaces it (default 5, 1 to 30) |
| `CT_CHANNEL_GRANT_RECHECK_SECS` | Re-check interval of a forward session against a control plane that does not hold the answer (default 30, minimum 5). A control plane that holds it (`wait_secs`, up to 25 s) answers a revocation or removal the moment it is written, and the agent asks again at once; the interval then does not apply |
| `CT_CHANNEL_GRANT_RECHECK_GRACE_SECS` | The grace for an answer that **cannot be read** (timeout, `5xx`, `405`, TLS error, garbage): the session ends when no valid answer has come for this long (default 90, at least one interval). It does not apply to a definite answer: `revoked` or `not-member` ends the session at once, `valid` resets the clock |

### When this member's own grant ends: exit status 77 ([#308])

`ct-agent channel` reads its grant once, at start. Once **this member's own** grant has expired
or been revoked, nothing the process does can make it valid again, so the long-running modes
stop instead of retrying for ever:

| Mode | This member's own grant ended by | Then |
|---|---|---|
| Forward initiator (`CT_CHANNEL_FORWARD`) | its expiry (also while it waits at the edge for a peer or between two attempts), an admission refused with `[grant-revoked]`, or one refused with `[grant-verify]` once the grant is past its expiry | closes the forward listener and exits with status **77** |
| Persistent serve (`CT_CHANNEL_ROLE=accept` + `CT_CHANNEL_SERVE=1`), over the edge broker and in the relay-only modes (`CT_CHANNEL_RELAY_GATE`, `CT_CHANNEL_CIRCUIT_RELAY`) | the same | stops parking and exits with status **77** |
| Reconnecting call mode (`CT_CHANNEL_CALL_SERVICE`, persistent with `CT_CHANNEL_CALL_RECONNECT` on, the default) | the same | stops redialling and exits with status **77**; stdin lines not yet answered stay unanswered |

77 is `EX_NOPERM` from `sysexits.h`. Every other failure keeps exit status 1. A `[grant-verify]`
refusal before the grant's own expiry (clock skew, a grant signed by another operator key) keeps
the 30 s refusal backoff. The own expiry counts by this member's clock, to the second.

Sessions still running when such a loop stops get up to 5 s to end through their own expiry (see
below), which closes their streams and logs their end; after a `[grant-revoked]` refusal, which no
running session learns about, they are ended at once. Either way each session is ended before the
process exits, so a stream handler (`CT_AGENT_STREAM_HANDLER_CMD`) and its process group go with
it.

The one-shot modes (pipe, a single call, a non-serve accept) keep exit status 1 for a refused
admission. A one-shot session that the end of a grant cut short -- a pipe transfer still running
at the expiry -- now ends with status 1 and `the session was cut short: …` instead of looking
complete with status 0. Its peer cannot tell unless it runs the peer-grant check: without it, it
sees the session close normally.

**When only the peer's grant ended**, this member's grant is still good. For a forward initiator
that is a peer grant that expired first (with the peer-grant check, which a forward always runs,
a session ends at the earlier of the two expiries): it reconnects with its usual backoff, and the
edge refuses the peer at admission until it holds a valid grant again. Through v0.7.40 that peer
stopped the initiator for good, because the end counted as the initiator's own. The re-check runs
on the accept side and asks about the initiator's grant: a revoked initiator grant ends the accept
side's session as the peer's end, while the initiator sees its session drop and its next admission
refused with `[grant-revoked]` -- its own end, status 77. If the control plane answers that the
accept member itself is no longer a member (`asker-not-member`), that end is the accept member's
own. The `channel_session state=grant_ended` event names whose grant it was (`whose=own|peer`).
After any grant end a peer that never closes the session is waited for at most about 4 s (2 s,
then 2 s of drain), like after a local failure ([#314]).

**Every session ends at this member's own expiry**, with or without the peer-grant check: pipe,
service call, serve and stream-handler sessions used to outlive the grant that admitted them
(only a session with the check ended). Such a session's `channel_session state=close` event says
`ok=false`. Issue grants with enough lifetime, or renew them before they run out.

| Variable | Meaning |
|---|---|
| `CT_CHANNEL_FORWARD_ON_GRANT_END` | Forward initiator only. `exit` (the default, also when unset or empty): as above. `refuse`: after every own grant end the listener stays bound and closes every new connection with one log line, and the process keeps running (the loopback port stays reserved, e.g. on a host shared with other users). That is the end state of v0.7.40 after an expiry; after a `[grant-revoked]` admission v0.7.40 exited with status 1, `refuse` keeps the port there too. Any other value is an error at start (exit status 1) |

Supervisors:

- `ct-agent-supervisor` treats 77 as final: it logs the exit, does not restart the child and
  exits with 77 itself.
- **systemd**: with `Restart=always` or `Restart=on-failure` and a grant that is replaced by
  hand, add `RestartPreventExitStatus=77`. The unit then stays in the failed state (`systemctl
  status` shows `status=77`) instead of being restarted into the same refusal; without it, the
  restarts usually end in the unit's start limit. If the grant is renewed in place, e.g. in an
  `EnvironmentFile=` that systemd reads again on every start, leave 77 restartable and give
  `RestartSec=`/`StartLimitIntervalSec=` enough room for the renewal instead: the restart that
  follows the renewal then picks up the new grant by itself.
- **Kubernetes**: the exit code does not stop restarts. With `restartPolicy: Always` the container
  is restarted with a growing back-off (up to 5 minutes) and the pod shows `CrashLoopBackOff`;
  `kubectl describe pod` shows `Last State: Terminated` with `Exit Code: 77`. That is the signal to
  put a newly issued grant into the Secret: the next start then works without further action.

### Accept side — the gate

| Variable | Meaning |
|---|---|
| `CT_CHANNEL_FORWARD_ALLOW` | **The switch.** Comma-separated list of exact `host:port` targets this member will dial for a peer. Unset or empty (**the default**) refuses everything. Whitespace around an entry is ignored; an entry that is not a `host:port` address is dropped. Matching is exact on a canonical spelling — the host lowercased and an IP literal in its own printed form, so `[0:0:0:0:0:0:0:1]:5432` and `[::1]:5432` are one entry — never a prefix or substring test, and never across ports |
| `CT_CHANNEL_FORWARD_ALLOW_NON_LOOPBACK` | The **second grant** (`1`/`true`/`yes`/`on`). Without it, a listed target is still refused unless it is a loopback address (`127.0.0.0/8`, `::1`, or the name `localhost`). An allowlist typo that would turn a channel into an open proxy into the accepting host's network therefore needs two independent operator mistakes, not one |

Every refusal emits one `forward_refused` event with the requested `target` and the `reason` —
the option being off, the target not being listed, the missing second grant, or a target that is
not a `host:port` address at all. An operator can tell a missing grant from a typo without turning
the option on to find out. The event is rate-limited on stderr and in the event ring like every
other peer-triggerable event, while `ct_agent_events_total{kind="forward_refused"}` on `/metrics`
stays exact under a flood.

Any name other than `localhost` counts as non-loopback even if it happens to resolve to `127.0.0.1`:
the gate refuses to resolve a name in order to judge it, because the name may resolve differently a
moment later, between the check and the dial.

The allowlist decides *where* a forward may go, not *who* may open one: without a pin every member of
the channel holding a valid grant can be paired with this endpoint. Set `CT_CHANNEL_PEER_PIN` on both
sides to bind a forward to one partner ([Binding an endpoint to its
partner](#binding-an-endpoint-to-its-partner-ct_channel_peer_pin)); a forward without a pin warns at
start.

### Flow control on a forward session -- control messages and the session window

Control messages travel as `Data` on the reserved stream id `0`; real streams start at `1`. An
agent that does not know a message ignores `Data` for an unknown id, so mixed versions keep
working. All integers are big-endian.

| Message | Bytes | Sent by | Meaning |
|---|---|---|---|
| `HELLO` v1 | `01 'C' 'F' 'C' 01` | both, once, first frame of the session | "I speak credit flow control per stream" |
| `HELLO` v2 | `01 'C' 'F' 'C' 02` + window `u32` | both, once, first frame of the session | as v1, and: "you may have at most *window* bytes of stream data on their way to me without my acknowledgement" (`0`: no session window) |
| `WINDOW` | `02` + id `u32` + bytes `u32` | receiver of stream *id* | the local socket took *bytes*: new credit for that stream |
| `FC_ON` | `03` + id `u32` | initiate side, before the `Open` | stream *id* uses credit flow control; a `Close` for the id before its `Open` withdraws it |
| `SWINDOW` | `04` + bytes `u32` | receiver, only to a peer whose `HELLO` said version >= 2 | my engine took *bytes* of stream data off the session |

**Why a second window.** Credit per stream bounds what one stream may queue, not what all streams
together put ahead of a new one. With 16 uploads over a 62 500 B/s path, 3.8 MiB waited ahead of
a new stream's `Open` and its first bytes arrived after 64 s (measured).
The session window bounds that queue for the whole session.

**Rules.**

1. *Negotiation.* A member announces its window in its `HELLO` (256 KiB, `SESSION_WINDOW`, unless
   `CT_CHANNEL_FORWARD_SESSION_WINDOW_KIB` sets another, see below). A sender uses the window the
   **peer** announced, capped at 16 MiB. A v1
   `HELLO`, a v2 `HELLO` with window `0`, no `HELLO` within 500 ms (`HELLO_WAIT`) or
   `CT_CHANNEL_FORWARD_FLOW=off` on either side all mean: **no session window in that direction**,
   and the session behaves exactly as before this change. A member recognises "no v2" by the
   fifth byte of the `HELLO` and by nothing else; it never infers it from silence after a v2
   `HELLO`. An agent before this change matches only the first four bytes of a `HELLO` and
   therefore reads a v2 `HELLO` as v1: it keeps credit per stream and gets no `SWINDOW`. A
   window below four chunks (64 KiB) other than `0` is a protocol violation.
2. *Sender.* With a window in force the sender never has more stream data unacknowledged than the
   window. `Open`, `Close` and control messages cost nothing. A quarter of the window (at most
   four chunks) is reserved for the **first** chunk of each stream, so the first bytes of a new
   stream do not queue behind the streams already waiting; an acknowledgement refills that
   reserve first. The sum of both parts is the window -- the reserve is not extra. A first
   chunk uses the rest of the window while the reserve is used up; a later chunk never uses the
   reserve. Unacknowledged is what the sender put in its queue towards the peer: a chunk that
   still waits for the window or for room in that queue is not, cannot be acknowledged, and
   returns its part of the window when its stream is reset while it waits.
3. *Receiver.* The receiver acknowledges every `Data` byte for a stream id other than `0` when
   its engine **reads the frame** -- also bytes it then drops (stream reset, unknown id). A slow
   target therefore cannot hold the session's window; holding back one stream is what the credit
   per stream is for. It sends `SWINDOW` when a quarter of its window is unacknowledged and at
   the latest 100 ms (`SESSION_ACK_DELAY`) after the first unacknowledged byte, so no byte stays
   unacknowledged for good and a sender waiting for the window always gets it back.
4. *Violations end the session, not a stream.* A `SWINDOW` that acknowledges more than is
   unacknowledged, and a window below the minimum, end the forward session with one line on
   stderr; every stream of the session is reset. The session window is shared state -- there is
   no single stream to blame.
5. *What it does not do.* The window bounds bytes on their way to the peer's engine. It does not
   bound what the peer's engine holds per stream (credit per stream: 256 KiB each) and it does
   not shape bandwidth between streams.

6. *Both directions.* Each member is sender under the window the peer announced and receiver
   under its own; the two windows are independent. The accept side takes the peer's window only
   from a `HELLO` that arrives before the first `Open`, the initiate side only from one that
   arrives before its first stream (rule 1), so both ends count the same bytes from the first.
   The window does not depend on the credit per stream: a stream the initiate side opened
   without `FC_ON` (the accept side's `HELLO` reached it after `HELLO_WAIT`) counts against the
   accept side's window like any other, because the initiate side acknowledges its bytes.
7. *Dead peer.* A sender with unacknowledged stream data (rule 2: in its queue towards the
   peer or beyond, not what still waits) that receives **no frame at all** from
   the peer for 30 s (`SESSION_DEAD_AFTER`, checked every quarter of it) ends the forward
   **session** with one line on stderr: every stream of the session is reset, the channel's
   reconnect dials a new one. Any frame counts, not only `SWINDOW`: on a slow path the
   acknowledgement waits behind up to one window of the peer's own data (measured: 16 uploads at
   62 500 B/s held a 4-byte answer's acknowledgement back for more than 3 s), and a peer that
   still sends is not dead. Not dead, therefore: a peer that reads slowly, as long as one frame
   in 30 s arrives. Taken for dead: a path that passes less than one frame in 30 s in the
   direction towards the sender, and a peer that takes nothing. A session without a window in
   force has no such check and ends as before (stream idle time, the channel's keepalive).
8. *`Close` and `Open` behind a full queue.* A stream that ends puts its `Close` on the same
   queue as the data. With that queue full it waits `CLOSE_SEND_GRACE` (2 s) at a time and goes
   on waiting as long as the session's writer wrote at least one frame during that time; only a
   writer that stood still for a whole grace drops the frame and resets the stream. A fixed 2 s
   (the state of #276) dropped the `Close`/`Open` of streams whose peer was reading, only slowly.
   Limit: a path that passes less than one frame per 2 s (below about 8 KiB/s with full
   chunks) can still lose a `Close`; that stream then ends at the peer by its idle time.

**Tuning the window: `CT_CHANNEL_FORWARD_SESSION_WINDOW_KIB`.** The window a member announces is
the whole session's budget towards that member: with 256 KiB and a 40 ms round trip, one forward
session carries at most about 50 Mbit/s towards it, all its streams together. On a path with a
larger bandwidth-delay product set `CT_CHANNEL_FORWARD_SESSION_WINDOW_KIB` (whole KiB, 64 to 16384)
on the member that **receives** the bulk -- for a forward to web desktops, the initiate side, which
receives the screen streams. Only that member needs the new version: the sender takes the announced
window as is (rule 1), a v0.7.40 sender honours every value in that range and an older one ignores
the window. A value outside the range fails the start, because below 64 KiB a v0.7.40 peer ends the
session (rule 1). The price: a larger window also lets more data wait ahead of a new stream's first
bytes on a slow path, which is what the 256 KiB default guards against. The credit per stream (256
KiB) is not tunable: the sender assumes it without negotiation, so it still caps each single stream
at about 256 KiB per round trip. The effect on a real path is not measured yet.

## Environment variables (agent-card & marketplace-offer CLI, #144/#152)

`ct-agent channel agent-card` and the `--serve`-time `CapacityOffer` both reuse
`CT_CHANNEL_HOLDER_KEY` as their signing key — no separate key config.

| Variable | Meaning |
|---|---|
| `CT_AGENT_CARD_ROLES` / `CT_AGENT_CARD_SKILLS` / `CT_AGENT_CARD_CHANNELS` / `CT_AGENT_CARD_CELLS` | the agent card's claims: CSV role tags, `;`-separated `id\|desc` skills, and CSV 64-hex channel/cell ids |
| `CT_AGENT_CARD_TTL_SECS` / `CT_AGENT_CARD_OUT` | card lifetime and the output directory `write_agent_card_for_origin` drops `.well-known/agent-card.json` into |
| `CT_AGENT_OFFER_KIND` | `cloud` (`cloud-api`) or `local` (`local-hardware`) — required, no default |
| `CT_AGENT_OFFER_MODELS` | comma-separated model ids served by this offer — at least one required |
| `CT_AGENT_OFFER_UNITS` / `CT_AGENT_OFFER_MIN_PRICE` / `CT_AGENT_OFFER_CURRENCY` | units offered, the buyer's guaranteed-minimum price floor, and an opaque settlement-currency id — all required |
| `CT_AGENT_OFFER_TTL_SECS` | offer validity window in seconds (default `86400`) |
| `CT_AGENT_OFFER_MAX_BIDS` / `CT_AGENT_OFFER_WINDOW_SECS` | #149-A.3 per-consumer bid rate limit: max bids per window (default `60`) and window length in seconds (default `60`) |
| `CT_AGENT_OFFER_SERVICES` | #167/#149-A.1: comma-separated service slugs (same vocabulary as `CT_AGENT_SERVICES`) this offer **declares** — the signed, buyer-verifiable ceiling on which `service/<slug>` tools the agent may register. Empty ⇒ a generic offer declaring no services |

When `CT_AGENT_OFFER_*` is present, `--serve` mode additionally exposes the
`auction/offer` + `auction/bid` MCP tools so a live bid can clear against a live offer
over a real authenticated channel. An absent/incomplete config is treated the same as
an absent agent card: the auction tools simply stay off, not an error.

## Environment variables (`ct-agent manifest` subsystem, CADS-agent-marketplace Phase 1)

`ct-agent manifest {create,sign,publish,activate,plan,approve,reconcile}` authors, signs, publishes and
installs a docker-compose-only `ServiceManifest`. Every parser fails LOUDLY — a missing
or malformed value is an error naming the variable, never a guessed default — and
nothing security-relevant (a key, a trust allowlist, a compose project name) has a
default at all. The three-step split (`create`/`sign`/`publish`) means the holder key is
needed exactly once, at `sign`, so an operator can review the unsigned skeleton first.

| Subcommand | Variable | Meaning |
|---|---|---|
| `create` | `CT_MANIFEST_NAME` / `CT_MANIFEST_VERSION` | the service's name and version |
| `create` | `CT_MANIFEST_BUNDLE_URL` / `CT_MANIFEST_BUNDLE_SHA256` | `https://` URL of the bundle tarball and its 64-hex sha256 |
| `create` | `CT_MANIFEST_COMPOSE_FILE` | path to the compose file **inside** the bundle |
| `create` | `CT_MANIFEST_VERIFY_SCRIPT` / `CT_MANIFEST_VERIFY_TIMEOUT_SECS` | path to `verify.sh` inside the bundle, and how many seconds it may run |
| `create` | `CT_MANIFEST_ENV_VARS` | optional; `;`-separated `NAME:required:description` entries (NAMES only, never a secret value) declaring which env vars the installed service needs |
| `create` | `CT_MANIFEST_EXPIRES_IN_SECS` | optional, default `31536000` (one year) — manifest lifetime from signing |
| `sign` | `CT_MANIFEST_HOLDER_KEY` | 64-hex ed25519 publisher PRIVATE key, same format as `CT_CHANNEL_HOLDER_KEY`. SECRET |
| `sign` / `publish` | `CT_MANIFEST_IN` | optional; read the manifest JSON from this file instead of stdin |
| `publish` | `CT_MANIFEST_PUBLISH_URL` | `https://` URL the signed manifest is `PUT` to (plain `http://` is refused — `installer-engine` would never be able to fetch it) |
| `activate` | `CT_MANIFEST_URL` | an `https://` URL or local file path of the signed manifest JSON |
| `activate` | `CT_MANIFEST_TRUST_ALLOWLIST` / `CT_MANIFEST_TRUST_ALLOWLIST_FILE` | **exactly one** required: comma-separated 64-hex publisher pubkeys, or a file with one per line. An empty allowlist trusts nothing — activation rejects every manifest whose publisher isn't named here |
| `activate` | `CT_MANIFEST_PROJECT_NAME` | required, no default: the isolated docker-compose project name, so an install can never collide with real infrastructure |
| `activate` | `CT_MANIFEST_WORK_DIR` | parent directory of per-activation bundle directories: this activation unpacks into `<CT_MANIFEST_WORK_DIR>/<CT_MANIFEST_PROJECT_NAME>`, which must not exist yet or must be empty — a bundle is never unpacked over existing files ([#165]). A successful activation leaves a `.ct-agent-activation.json` marker there naming the manifest it came from; `harness run` checks it |
| `activate` | `CT_MANIFEST_ENV_FILE` | optional; local `KEY=value` secrets file supplied to the installed service — never read from the manifest itself |
| `activate` | `CT_MANIFEST_PROTECTED_NAMES` | optional, comma-separated substrings this install's resources must never collide with |
| `activate` / `plan` / `approve` / `reconcile` / `harness run` | `CT_MANIFEST_AUDIT_LOG` | optional, default `<CT_MANIFEST_WORK_DIR>/.ct-agent-audit.jsonl` (for `harness run`: `<parent of CT_HARNESS_BUNDLE_DIR>/.ct-agent-audit.jsonl`, the same file the bundle's activation wrote to): the append-only, fsynced, hash-chained (`prev` = sha256 of the line before) audit log. `activate` and `harness run` write their pre-execution record **before** anything runs; a record that cannot be written refuses the activation or run. A second record holds the result. `harness run --plan` writes nothing. Text that comes from outside (a refusal reason, an engine detail, the manifest's name and version, its unknown keys) is capped -- 500 characters, at most 32 unknown keys of 128 characters plus `unknown_fields_omitted` -- so no manifest can write a line that refuses later appends; a write that fails halfway is truncated back, never left as a partial line. The chain shows an edited or removed line, not a replaced file: ship the log off the host for that with `CT_MANIFEST_AUDIT_FORWARD_URL` (CADS-agent-marketplace ADR-0006) |
| `activate` / `reconcile` / `harness run` | `CT_MANIFEST_AUDIT_FORWARD_URL` | optional; `https://`, or `http://` to `127.0.0.1`/`localhost`/`[::1]` only, no credentials, query or fragment in the URL (a secret goes in the token file). Messages and audit records name only its scheme, host and port, and channel service handlers do not inherit it (nor the token file's path). After every local append the same record (one JSON object, `seq`/`prev`/`ts` included) is `POST`ed there as `application/json`, within 5 s, redirects not followed, anything but 2xx a failure. A **pre-execution** record (`activate`, `harness run`) that cannot be forwarded refuses the activation or run; a result or `reconcile` record that cannot be forwarded is a stderr warning (the local record stays) |
| `activate` / `reconcile` / `harness run` | `CT_MANIFEST_AUDIT_FORWARD_TOKEN_FILE` | optional, only with `CT_MANIFEST_AUDIT_FORWARD_URL`: a file holding the bearer token sent as `Authorization: Bearer <token>` (one line of visible ASCII; an empty or unreadable file is an error). SECRET (the file's content) |
| `activate` / `reconcile` / `harness run` | `CT_MANIFEST_PRINCIPAL` | optional, default the OS user (`USER`): who acts, as every audit record names them, together with how that was established (`principal_source`). A `bridge/manifest-install` call is always recorded as its channel-authenticated caller, `channel:<64 hex of its key>` with `principal_source` `channel_grant`, never as this variable or the OS user. An activation or reconcile driven through `ct-agent mcp --manifest` keeps the configured name, and its `principal_source` is prefixed `mcp:` (`mcp:os_user`, `mcp:env:CT_MANIFEST_PRINCIPAL`) -- set by the MCP tool path, never by an argument |
| `activate` / `plan` | `CT_MANIFEST_APPROVERS` | optional; comma-separated 64-hex approver pubkeys. Unset: no approval is asked for (the audit record says `not_configured`). Set: `CT_MANIFEST_APPROVAL_SCOPE` is required |
| `activate` / `plan` | `CT_MANIFEST_APPROVAL_SCOPE` | `all` (every activation needs an approval) or `risky` (only those `installer-engine` names a reason for: today a Binary manifest, plus `unsandboxed_allowed` under `CT_ALLOW_UNSANDBOXED=1`). No default |
| `activate` / `plan` | `CT_MANIFEST_APPROVALS_REQUIRED` | optional, default `1`, only with `CT_MANIFEST_APPROVERS`: how many **distinct** approvers must have approved (N of M). A whole number of at least 1, and not more than the distinct approvers named -- otherwise a configuration error |
| `activate` / `plan` | `CT_MANIFEST_APPROVAL` | comma-separated paths to approval JSON files `manifest approve` printed. Each admits exactly the `manifest_id` and bundle sha256 it was signed for, until its expiry, **once per work directory**: the spent approvals live in `<CT_MANIFEST_WORK_DIR>/.ct-agent-approvals/`, and what the approver signs names no host or directory, so the same approval is unspent on another host (or under another `CT_MANIFEST_WORK_DIR`) -- give each host its own approvers, or its own approvals. Every file listed must verify (one that does not refuses the activation); a second approval of the same approver counts once. `activate` consumes **every** approval listed (exclusive create under `<CT_MANIFEST_WORK_DIR>/.ct-agent-approvals/`, in `approval_id` order whatever order they are listed in, so two activations racing over overlapping sets never burn one of each other's) before it writes the audit record, which lists all `approval_ids` and `approvers`; if one is already spent the activation is refused (recorded `deny`) before any other is consumed; an approval stays spent if the activation then fails. `plan` checks them, names a spent one, and never consumes. Over the channel bridge, `bridge/manifest-install` and `bridge/manifest-plan` take the approvals as the `approvals` argument (up to 8 objects, exactly as `manifest approve` prints them) and use them, for that call, instead of this variable; approvers, scope and the required count stay this agent's own |
| `approve` | `CT_MANIFEST_URL`, the trust allowlist | the manifest to approve; it is verified (signature, expiry, requirements) before anything is signed |
| `approve` | `CT_MANIFEST_APPROVER_KEY` | 64-hex ed25519 approver PRIVATE key. SECRET |
| `approve` | `CT_MANIFEST_APPROVAL_VALID_SECS` | required, 1 to 604800 (a week); never past the manifest's own expiry. The approval is spent per work directory (see `CT_MANIFEST_APPROVAL`): it names no host |
| `reconcile` | `CT_MANIFEST_ON_EXPIRY` | required, `stop` or `flag`, no default. `reconcile` checks every Compose activation under `CT_MANIFEST_WORK_DIR` against its manifest's `expires_at` and the **current** trust allowlist; `stop` runs `docker compose -p <project> down` (volumes kept; `<project>` is the activation directory's name, which the marker must name too), `flag` leaves it running. Outcomes `valid`, `stopped`, `flagged`, `retry` (the stop failed), `unknown` (a marker from before this release, a corrupt one, or one naming another project than its directory -- nothing is stopped then), `not_running` (Binary/Wasm). Exit 1 on `retry`, 3 when `CT_MANIFEST_STRICT=1` refuses an `unknown` activation (the JSON still lists every outcome, stops included, and `strict_refused` says why), 2 on `flagged`/`unknown`, else 0 -- run it from a timer |
| all | `CT_MANIFEST_STRICT` | `1` turns tolerated deviations into errors: manifest keys this build does not read (outside the signature), the deprecated `CT_REQUIRE_BINARY_SANDBOX`, `CT_ALLOW_UNSANDBOXED` (and, for `harness run`, `CT_HARNESS_PLAN`) set to anything but `1`/`0`, an unrecognized `CT_MANIFEST_ALLOW_LOCAL_PATH`, `CT_HARNESS_ALLOW_UNMARKED_BUNDLE=1`, and activations of `unknown` state in `reconcile`. Explicit opt-outs like `CT_ALLOW_UNSANDBOXED=1` stay allowed. Any value but `1`, `0` or empty is an error |

A manifest may name `requires`: capabilities it needs from the activating build. A build that
does not know one refuses the manifest with `unsupported_requirements: [...] -- ... update
ct-agent`, before the signature check, instead of a bare signature failure. This build knows
none (`SUPPORTED_REQUIREMENTS` is empty).

**Betrieb.** To turn the run-time controls on for a host, set in the environment every
`ct-agent manifest`/`harness` command runs with (and in the channel member serving the bridge):
`CT_MANIFEST_APPROVERS` (the approvers' 64-hex public keys) with `CT_MANIFEST_APPROVAL_SCOPE`
(`all`, or `risky` for Binary manifests and unsandboxed runs) and, for N of M,
`CT_MANIFEST_APPROVALS_REQUIRED`; `CT_MANIFEST_STRICT=1`; `CT_MANIFEST_AUDIT_FORWARD_URL` (plus
`CT_MANIFEST_AUDIT_FORWARD_TOKEN_FILE`) so the audit log leaves the host -- with the forward set,
nothing runs whose start is not on the collector. Then run `manifest reconcile` periodically with
`CT_MANIFEST_ON_EXPIRY=stop` (or `flag`): `deploy/systemd/ct-agent-manifest-reconcile.service`
(oneshot, `EnvironmentFile=/etc/ct-agent/manifest-reconcile.env`, an example is
`deploy/systemd/manifest-reconcile.env.example`) and `ct-agent-manifest-reconcile.timer` (every 15
minutes, `Persistent=true`): `systemctl enable --now ct-agent-manifest-reconcile.timer`. Exit 1, 2 or 3
leaves the unit `failed`, so monitoring sees a failed stop, a flagged activation or a strict refusal. The reconcile
environment must name the same work directory, allowlist and audit log as the activations.

### Ein Link, ein Schritt, MCP

**One link** carries everything the *caller* chooses; **one step** (`manifest up`) plans and
activates; an **MCP client** (Claude Code, another agent) drives the same steps through tools
with complete parameter schemas. Everything the *operator* decides stays in the environment
of the process doing the work.

A manifest link is the manifest's `https://` URL with the caller's parameters in the URL
fragment, which no HTTP client sends to the server:

```text
https://host/path/manifest.json#project=<name>&approval=<base64url(approval JSON)>&plan=1
```

| Fragment key | Meaning |
|---|---|
| `project` | at most once; the project name, held to the `CT_MANIFEST_PROJECT_NAME` rules. Overrides `CT_MANIFEST_PROJECT_NAME`; with neither, `up` fails naming both |
| `approval` | repeatable, at most 8; base64url **without padding** of the JSON `manifest approve` printed (unknown JSON fields are refused). Replaces `CT_MANIFEST_APPROVAL` when present: each is written to a private 0600 file in a fresh 0700 temporary directory (removed afterwards) and `CT_MANIFEST_APPROVAL` is set to the comma-separated paths. Each still has to be signed by a key in `CT_MANIFEST_APPROVERS`; a link with approvals where `CT_MANIFEST_APPROVERS` is unset is refused rather than ignored |
| `plan` | `1` only: plan, never activate |

Keys and values are percent-decoded (`%HH`, strictly; `+` is a plus sign). The link is at
most 16 KiB and must not contain whitespace or control characters. The part before `#`
passes exactly the `CT_MANIFEST_URL` check: `https://` only, a bare local path only where
the agent's own `CT_MANIFEST_ALLOW_LOCAL_PATH=1` allows it. **Every other key is refused by
name**, an empty or duplicated parameter too. In particular the trust settings —
`allowlist`, `approvers`, `scope`, `work_dir`, `unsandboxed`, `strict`, `allow_local_path`,
`audit_log`, `principal`, `env_file`, `registry_url`, any `CT_*` name, … — are refused with
the message that they come only from the operator's environment. A link chooses *which*
manifest, *what to call* the install and *which already-signed approvals* to offer; it can
never decide *whom* to trust.

| Command | What it does |
|---|---|
| `ct-agent manifest up '<link>'` | parse the link → plan (as `manifest plan`, approval check included, never consuming it) → if the plan has refusals: print the plan JSON, exit 1 → else activate (as `manifest activate`, which checks everything again and consumes the approval; refused as `manifest_changed_since_plan` unless the manifest fetched then has the planned `manifest_digest`), print the report JSON, exit non-zero unless `ok`. With `plan=1` it stops after the plan (exit 0). Every other setting is read from the environment exactly as for `activate`; a missing one is named. `CT_MANIFEST_COMPOSE_FILE` is not read (it names a local file for one `manifest plan`, not for whatever manifest a link names): the plan scans no compose text. Quote the link (`&`, `#`) |
| `ct-agent manifest link [--plan]` | print the link for `CT_MANIFEST_URL` with `project=CT_MANIFEST_PROJECT_NAME` and every approval file of `CT_MANIFEST_APPROVAL` (comma-separated) inlined; `--plan` adds `plan=1`. The link is parsed back before it is printed. No network |

The approval in a link is not a secret, but it is an authorization: it admits exactly one
activation **per work directory** of exactly the manifest and bundle it was signed for, until it
expires. Spent approvals are recorded under `<CT_MANIFEST_WORK_DIR>/.ct-agent-approvals/` and the
signed approval names no host, so every other host (or work directory) whose
`CT_MANIFEST_APPROVERS` names the same approver accepts it once more. Hand it over like the link
to a document you would let someone open once on each machine that trusts its approver.

**MCP**: `claude mcp add ct-agent -- ct-agent mcp --manifest` serves these tools on stdin/stdout,
with or without joined channels (their `<channel>__<tool>` tools stay alongside). The tools read
the operator's settings from the environment of the `ct-agent mcp` process — set them where the
MCP client starts it. Unknown arguments are refused by name and missing required ones are
named (JSON-RPC `-32602`); a failure of the work itself is a result with `isError: true`
whose text names what is missing. Results are JSON text.

| Tool | Arguments (caller) | Returns |
|---|---|---|
| `manifest_plan` | `link`, **or** `manifest_url` with optional `project_name`, `approvals[]` (approval objects, every field declared, at most 8). No local compose file is scanned -- neither the caller's nor the operator's `CT_MANIFEST_COMPOSE_FILE` (as for `bridge/manifest-plan`); the plan says the scan was skipped | the plan JSON with `would_refuse`, `install_dir`, `manifest_id`, `manifest_digest` |
| `manifest_up` | `link` (required), `dry_run` (plan only); the activation is bound to the `manifest_digest` the plan showed (sha256 of the manifest's signing preimage: everything the signature covers) and refused (`manifest_changed_since_plan`) if the manifest at the URL has any other signed content by then -- also one that kept the `manifest_id`, which the publisher chooses | `{step: "plan"\|"activate", ok, plan, activation?}` |
| `manifest_reconcile` | `dry_run` | `{dry_run, exit_code, activations: [{dir, outcome, manifest_id, reason}], strict_refused}`; needs `CT_MANIFEST_ON_EXPIRY` etc. from the environment. A strict refusal (`exit_code` 3) is `isError: true` with every outcome still listed. A dry run stops nothing and writes **no** audit record; what a real run would stop is reported as `would_stop` |
| `manifest_audit_verify` | none | `{path, ok, records}` (or `ok: false` with `error`) for `CT_MANIFEST_AUDIT_LOG` / `<CT_MANIFEST_WORK_DIR>/.ct-agent-audit.jsonl` |

There is **no `manifest_approve` tool**, on purpose: an approval is a person's decision, and
the approver's private key (`CT_MANIFEST_APPROVER_KEY`) must never be reachable from an agent.
The person runs `ct-agent manifest approve` and hands the agent the approval (or a link that
carries it). Never from a link or a tool argument: the trust allowlist, the approvers and their
scope, the work directory, `CT_ALLOW_UNSANDBOXED`, `CT_MANIFEST_ALLOW_LOCAL_PATH`,
`CT_MANIFEST_ALLOW_PRIVATE_FETCH`, `CT_MANIFEST_STRICT`, the audit log and principal, the
service's secrets (`CT_MANIFEST_ENV_FILE`), the registry ledger and `CT_MANIFEST_ON_EXPIRY`.

[#16]: https://github.com/scimbe/ct-agent/issues/16
[#165]: https://github.com/scimbe/ct-agent/issues/165
[#18]: https://github.com/scimbe/ct-agent/issues/18
[#140]: https://github.com/scimbe/ct-agent/issues/15
[#200]: https://github.com/scimbe/ct-agent/issues/15
[#229]: https://github.com/scimbe/ct-agent/issues/16
[CADS-Tunnel#799]: https://github.com/scimbe/CADS-Tunnel/issues/799
[#231]: https://github.com/scimbe/ct-agent/issues/15
[#250]: https://github.com/scimbe/ct-agent/issues/15
[#290]: https://github.com/scimbe/ct-agent/issues/290
[#330]: https://github.com/scimbe/ct-agent/issues/16
[#47]: https://github.com/scimbe/ct-agent/issues/47
[#296]: https://github.com/scimbe/ct-agent/issues/296
[#299]: https://github.com/scimbe/ct-agent/issues/299
[#314]: https://github.com/scimbe/ct-agent/issues/314
[#502]: https://github.com/scimbe/ct-agent/issues/502
[#308]: https://github.com/scimbe/ct-agent/issues/308

## The edge trust root and the broker dial

- **`CT_AGENT_EDGE_CERT_URL`** (the tunnel agent fetches the edge CA from `<url>/pki/ca`): the URL must be `https`
  (a loopback host excepted). A lab without TLS can set `CT_AGENT_EDGE_CERT_INSECURE=1`. The fetch follows only
  same-origin redirects that stay on https, accepts at most 16 KiB, and requires a DER X.509 certificate.
  `CT_AGENT_EDGE_CERT_SHA256` (64 hex) additionally pins the certificate's SHA-256 for setups that can hand out a
  fingerprint out of band; a malformed pin is an error, never "no pin".
- **`CT_CHANNEL_FRONT_DOOR_CERT` not set**: the broker and the relay are dialed over QUIC without verifying the
  edge's certificate, so a network attacker between the member and the edge can play the broker. The agent prints
  one warning at start and still starts. `CT_CHANNEL_PEER_PIN` and the peer-grant check are what still bind the
  session to the right partner; set `CT_CHANNEL_FRONT_DOOR_CERT` to the edge CA to authenticate the edge itself.
