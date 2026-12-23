# ct-wrap in the browser: the key origin (design)

Status: implemented for 0.9.0 (see "As built" for what differs from the plan). The ADR text for CADS-Tunnel (ADR-0028, "Browser path") is at the end.

## Problem

Until now the member's identity, the seal key, the cookie jar (HttpOnly cookies included) and
the kill switch lived in the origin of the wrapped application. A script of the application
(XSS, third-party script) shares that origin and could read all of it, keep using the identity
after the page was closed, and wipe the keys (audit `wasm.md`, finding 1; ADR-0028 N14).

## Decision

Two origins per application, both served by the provider's agent:

- **A**, the application's host (`app.example.org`): page, service worker, relay script. No keys.
- **K**, the key origin (`app-keys.example.org`): identity, seal key, cookie jar, the wasm engine
  and the tunnel socket. K is framed (hidden iframe) by every page of A.

The worker on A intercepts requests as before but holds no secret. It hands each exchange
(method, path, headers without `Cookie`, body, site class) to K and gets status, headers
(without `Set-Cookie`) and the body back. The path is: worker -> page of A (`client.postMessage`,
reply on a `MessagePort`) -> relay script -> K iframe (`postMessage`, `MessagePort`). A page of
A has the relay because the worker puts `<script src="/.ct-wrap/relay.js">` in front of every HTML
navigation response (see "Cold start").

### Trust: what a script in A can still do, and what not

Can (while a page of A is open): send requests as the member (`exchange`); that is what it can
do today with `fetch`. Sees what the application sends it, nothing else.

Cannot: read the identity, seal key, grant, Cookie header or HttpOnly cookies (they never leave
K); use them after the page is closed (nothing of them is in A, and K answers only a live page of
A); wipe the keys (there is no such operation for A: `forget` is a button inside K's own frame
and needs a real click there; the provider's kill switch is polled by K itself); enrol (refused
once a member exists).

K's operations for A are exactly: `hello`, `status` (enrolled, fingerprint, expiry, connected:
public values), `enroll` (only while no member exists), `exchange`. No operation returns key
material, signs or decrypts caller-chosen data: the handshake and every signature happen inside
K, bound to the tunnel session. `exchange` is the one oracle, and it is the application.

Authentication both ways:

- K -> A: K answers only a `MessageEvent` whose `origin` equals the one A origin derived from its
  own host (strip `-keys` from the first label), and whose `source` is its parent window. The
  provider sends `Content-Security-Policy: frame-ancestors <that origin>` for K, and serves K only
  if the Host derives from a host the agent is configured for. Any other sibling subdomain cannot
  frame K and gets no answer (tested in three browsers).
- A -> K: the relay builds K's URL from its own host, takes replies only from that iframe's window
  and that origin. K's code is covered by the same operator-signed manifest as the shell
  (`verifyShell` runs at K's start, anchored in the stored channel id).
  Residual as before: who forges the WebPKI certificate of A or K replaces the code wholesale.

### Third-party storage

K in an iframe of A is first-party-equivalent when K is same-site with A (sibling subdomain),
third-party otherwise. Verified with Playwright in Chromium (third-party storage partitioning
switched on: Playwright switches it off by default, see below), Firefox and WebKit:

| | Chromium (partitioning on) | Firefox | WebKit |
|---|---|---|---|
| K as sibling, framed by A: IndexedDB written, page reloaded | persists | persists | persists |
| same K opened top-level | shares the store | shares | **separate** store |
| K on another site, framed by A | persists, separate from top-level | persists | persists, separate |
| other sibling frames K | blocked by `frame-ancestors`; message unanswered | same | same |

So the design never depends on a top-level visit of K: enrolment and use go through the iframe
only. Sibling is chosen: same site, no extra registrable domain, one wildcard certificate covers
it, and no browser treats it as third party for storage purposes. K on another site works
too (configurable), but Safari's seven-day cap on script-writable storage cannot be tested here
and hits a K that is only ever third-party; a sibling counts as the site the user visits.
Other sibling subdomains of the same site share the browser's *partition* with K but not its
origin: IndexedDB is per origin, so they reach nothing, and they cannot frame K.

Playwright's Chromium starts with `ThirdPartyStoragePartitioning` disabled. The earlier audit
finding 4 ("framed context shares worker and keys") was confirmed only under that flag; in a stock
browser the frame gets an empty store. The SameSite-by-frame fix stays (browsers without
partitioning exist), the claim in its commit message is corrected here.

### Cases

- **K unavailable** (blocked, storage denied, offline): the worker answers with an error page
  naming `keys_unavailable` and what to do (allow storage for K, use the native client); never a
  silent hang. The status page shows the same.
- **Worker restart without an open page** (the worker is killed after ~30 s idle, a page is
  open): the worker asks a live relay client of A; nothing is lost, K holds the session.
- **Cold start** (typed address, no tab of A): the worker answers the navigation with a stream
  that begins with `<!doctype html><meta charset="utf-8"><script src="/.ct-wrap/relay.js">`, waits
  until that page's relay registers, fetches the application's page through it and continues the
  same response stream with the page. Limits, documented: a cold navigation to a non-HTML
  resource gets an error; an application whose CSP forbids a same-origin script or frames of K is
  refused with a clear message instead of working half (a worker rewrite of CSP is not done);
  the added doctype puts a quirks-mode page into standards mode.
- **Several tabs**: one K iframe and one tunnel session per tab (simple, no SharedWorker needed);
  grant renewal is serialised by a Web Lock in K.
- **Sign-in**: per application by default (K derived from the app host, one member). A common K
  for several applications is a configuration, not built for 0.9.
- **Kill switch**: the provider's `control` document is polled by K; kill wipes K and tells the
  relay. User's own kill: a link on the status page opens `https://K/.ct-wrap/forget` as a
  **top-level window** (`rel=noopener`); that page sends `X-Frame-Options: DENY` and
  `frame-ancestors 'none'`, so A cannot frame, overlay or restyle it, and it shows K's host in
  the address bar. The wipe needs a click on that page. (A script in A can still open the
  window, but cannot click in it; at worst it prompts the user, which is a nuisance, not a loss.)
  There is no `forget` in the iframe at all, so clickjacking has nothing to aim at.
- **What `exchange` hands back and accepts**: K removes `Set-Cookie`, `Set-Cookie2`,
  `Authorization`, `Proxy-Authorization` and anything it added from the jar from every answer, and
  returns no jar content, grant or token. The request is `{method, path+query, headers, body}`:
  the host is fixed by K (the service's own), a path below `/.ct-wrap/` and the stream targets of
  the control plane and of grant renewal are refused, so A cannot reach renewal or any endpoint of
  the provider through K. Tested by name (`exchange never returns Set-Cookie`, `exchange refuses
  /.ct-wrap/ paths`).
- **Costs against the current shell** (to be measured on the demo application): one tunnel session
  per tab instead of one per worker (more handshakes, more sessions at the provider); a
  navigation with no open tab of A and a non-HTML answer (a download link typed or opened from
  outside) errors, while a link opened in a new tab from an open tab works: the worker asks the
  open tab's relay.
  Measured on the current shell (demo application, Chromium, loopback, labor-de): first
  enrolment + wasm start + handshake + first page 0.6-0.75 s; a second tab loads in 30-70 ms with
  no further session at the provider (one worker session serves all tabs); a navigation with no
  tab open 40-60 ms, same session. With a key origin each tab pays its own handshake: bounded by
  the 0.6-0.75 s above (handshake alone not measured separately), and one provider session per
  open tab instead of one per browser, which counts against the provider's rate limit and
  session cap.

### As built (deviations, limits, costs)

Tests: `wasm/tests/keys.mjs` (K alone), `isolation.mjs` (a script in A's origin against K, flow control,
large transfers), `browser.mjs`, `agent.mjs`, `interop.mjs`; `cost.mjs` measures against main.

- **A's worker is not verified.** K verifies the signed build (`verifyShell` at K's start and at enrolment,
  anchored in the stored channel id); the worker on A is stateless and holds nothing, so a changed worker
  can read what A's application reads and nothing more. Whoever controls what A delivers sees the
  application's plaintext, not the keys. `shell.js` checks `sw.js` against the hash in K's signed `k.js`
  header before it enrols.
- **Relay discovery is by ping.** The worker takes the first ready relay. Any script of A can answer
  and then sees the requests routed to it (it could read them anyway: it runs in A). It cannot reach K's
  secrets through that.
- **`scriptCookies`** (provider option, off by default): K returns the `visible` cookie lines for cookies
  the application declared script-readable. This is the one place cookie content passes K's boundary.
- **Forget in WebKit, and in a cross-site K with partitioning**: the top-level forget page of K cannot reach
  the store of the *framed* K. There, the user clears the website data of K's host, or the provider's
  kill switch (which K executes from inside the frame) does it. The tests assert this for WebKit.
- **Every page navigation starts K again** (a K iframe lives and dies with its page; a SharedWorker is
  excluded by the design): one handshake and one provider session per navigation, not per browser.
  Measured with `wasm/tests/cost.mjs` (Chromium, loopback, median of 5; main -> key origin): first load
  from the invitation 581 -> 580 ms; a second tab opened from the open page 159 -> 115 ms, 0 new sessions
  (it uses the opening page's relay); a download in a new tab 254 -> 238 ms, 0 sessions; a navigation in
  the same tab 101 -> 278 ms with 0 -> 19 provider sessions per 20 navigations; the first request with no
  tab of the application open 60 -> 38 ms (the worker answers with the bootstrap page, the page follows).
  A navigation from a page that is no relay (a non-HTML document) waits 300 ms before it starts its own.
  The provider's session cap and rate limit now count per navigation, not per browser.
- **Not supported:** WebSocket (a worker cannot intercept them; as on main), 307/308 redirects that
  carry a body, an application CSP without `script-src 'self'` or without `frame-src` for K
  (the page says `csp_incompatible`).
- **Cold start** keeps the original cross-site standing of the navigation in worker memory
  (`boots`); a third bootstrap of one address within 20 s ends in an error page.
- **Tests whose meaning changed**: the framed-application test of #540 now asserts a foreign frame gets
  nothing at all; the A-side worker-forgery tests were replaced by K-side ones.

### Naming and the provider

`K = <first-label>-keys.<rest>` by default (`--keys-host` overrides). One DNS record and, where
there is no wildcard certificate, one certificate per application host would otherwise be needed, so
the control plane must treat K as a second name of the same tunnel: claimed with the host, revoked
with it (see "CADS-Tunnel"). First labels ending in `-keys` are not claimable as application
hosts (collision), nor over 58 characters. Collision rule in the control plane, both ways: refuse
claiming `<x>-keys` when `<x>` belongs to somebody else, and `<x>` when `<x>-keys` already belongs
to somebody else; K is released with the application host.

The agent (`expose --web`) and the reference provider choose by `Host`: the application host
serves what it did (page, worker, relay, calls); K serves `/.ct-wrap/k.html`, the engine files
and the calls the engine needs (`ws`, `channel`, `redeem`, `invitation`, `control`, manifest,
signature), with `frame-ancestors` for A, and nothing else (paths outside `/.ct-wrap/` are 404
on K). The tunnel socket's Origin check accepts K's origin.

### CADS-Tunnel

The agent side needs no change there. The control plane (`portal_api.rs`: the claim
that authorizes a tunnel hostname at the edge and sets the A record; `delete_tunnel`, which clears
it) does the same for K: `authorize-host` at the edge with the same routing token, `set_a`, and on
revoke `clear_a`; the claim refuses `-keys` application labels. A shared derivation function lives
in `ct_common` (ct-agent has a copy with the same test vectors until its pin moves). Separate
branch there.

### Migration

0.9 is not in production: no compatibility with stored release-candidate data. A browser that
holds an rc `member` record or worker in A: the new worker wipes A's old `ct-wrap` database on
activation and the shell shows "this browser was set up with a pre-release; ask for a new
invitation" instead of failing silently.

## ADR text (CADS-Tunnel, ADR-0028, amendment to "Browser path (b)" and N14)

The browser's keys no longer share an origin with the wrapped application. The member's identity,
seal key and cookie jar live in a second origin K, a sibling host of the application's, delivered
by the same agent under the same operator-signed manifest and framed by the application's pages.
The service worker of the application's origin holds no secret and relays each request to K over
a message channel with four operations (`hello`, `status`, `enroll`, `exchange`). A script of the
application can still send requests while a page is open; it cannot read the keys, the cookie
jar or HttpOnly cookies, cannot keep access after the page is closed and cannot delete the keys.
K and the application authenticate each other by origin (derived host names, `frame-ancestors`,
`MessageEvent.origin`). Stays: a forged WebPKI certificate for either host replaces the code of
that host; the signed version floor and manifest checks apply to both. The statement that XSS in
the application shares the origin with the keys (N14) is withdrawn for 0.9 and replaced by: it can
use the open session, nothing more.
