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
A; the engine drops keys, jar and sockets 10 s after the last use); wipe the keys (there is no such
operation for A: signing out is a box inside K's own document that needs a fixed phrase typed by the user key by key,
see "Signing out"; the provider's kill switch is polled by K itself); enrol (refused once a member
exists).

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
  and that origin. K's files are compared with the operator-signed manifest (`verifyShell`, anchored in
  the stored channel id) at the engine's start and after every idle release. **What that check is and is not:**
  it finds a stale or damaged delivery (a half-updated cache, a changed file, an older signed version). It
  does not constrain whoever delivers K: the browser fetches a service worker's script with requests of its
  own (`Service-Worker: script`), which a deliverer can answer differently from the `fetch()` the check
  uses, and the deliverer also chooses the page that talks to the worker. Whoever delivers K can run other
  code in K and therefore reach the keys. The design assumes the provider delivers K honestly; the key origin
  protects the keys from the application's scripts (A), not from the provider's delivery. The same holds for
  the digest in `k.js` and the SRI on `k.html`.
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
- **Several tabs**: one K frame per tab; the engine in K's service worker is shared by all of them
  (one tunnel session for the browser while any page of A is open); grant renewal is serialised by a Web Lock in K.
- **Sign-in**: per application by default (K derived from the app host, one member). A common K
  for several applications is a configuration, not built for 0.9.
- **Kill switch**: the provider's `control` document is polled by K's engine (and by K's page at its
  start); kill wipes K and tells the relay.
- **Signing out** works in every browser, in two ways, both ending in K's own document:
  1. *In the page* (always): the status page's button *Sign out in this page* shows K's frame
     (`CtWrapRelay.showKeys(true)`, class `ct-keys-open`, fixed overlay). K asks for a fixed phrase that
     states the effect and the host, in the language of the page: `sign out app.example` (`abmelden
     app.example` with a German browser). K acts only if all of these hold:
     - the hello came from the page of A derived from K's host (a non-app frame stays refused: there is no
       sign-out at all outside it), the document is visible and focused, the frame is at least 280x160, and where
       the browser offers IntersectionObserver v2 (Chromium) the frame is reported really visible;
     - the user pressed a pointer button in the field (a trusted `pointerdown`) since the frame was last shown,
       hidden, resized or focused from outside, and typed within 8 s of that press or of the last key;
     - the phrase was typed key by key: K builds the text from trusted `beforeinput` events of one character
       each, and empties the field on any insertion as a whole (paste, drop, input method, script), on window
       blur or focus from outside, when the page is hidden or the frame shown, hidden or resized (an
       IntersectionObserver reports it), and after every refusal. Keys alone never arm the field: a field
       focused by a script, or earlier, takes no typing;
     - losing the focus is never excused: a press that gives the frame the focus arms the field, but the loss of
       the focus empties it at once (and again 60 ms later, in case the browser reports it late), however
       recently a pointer button was released, and a 250 ms check looks at the state, not at a change: an armed or
       filled field, or a code in the invitation field, never survives in a document without the focus. No
       "button is down" state is kept that could hold this off (`signout.mjs`: the loss within 100 ms of a
       release, a release outside the frame, a button that never comes up);
     - then a *separate* trusted pointer press on the button (`detail > 0`, with a pointer press just before).
       There is no form: Enter does nothing, a key press on the button (Tab, Space) does nothing, a script's
       `click()` does nothing, and the button sits away from the field.
     No message from A starts it or fills it in: K has no such operation. It deletes the database and
     unregisters the engine, then asks the browser whether the member is still in the store
     (`indexedDB.databases()` and the engine's own answer); the box says "Deleted" or "Not deleted" from that
     answer, never from the request.
     **What remains:** no browser tells a frame that it is covered or fully transparent (WebKit has no
     visibility proof at all, and IntersectionObserver v2 did not stop a lure in headless Chromium). An application
     that frames K itself can lay its own elements over, or make transparent, that frame and get the user to press
     where K's field is, to type `sign out app.example` and to press where K's button is. It can also move the frame
     between those steps, so that the button comes to lie under the pointer: a move within the view is not reported
     to K and resets nothing (only showing, hiding and resizing do). That takes the user
     doing three things with their own hands, one of which is typing the phrase; what it gains is the deletion
     of the member on this browser (a new invitation is needed). No key leaves K, and no access is gained. The
     field also refuses typing for keyboard-only users who reach it with Tab (no press); they use the window of
     their own (2.) instead.
  2. *In a window of its own* (`https://K/.ct-wrap/forget`, `rel=noopener`, `X-Frame-Options: DENY`):
     shows K's host in the address bar and needs a click. Where this top-level page has no keys in
     its store (WebKit, which keeps the framed store apart from the top-level one; K on another site with
     partitioned storage) it says so ("nothing was deleted here") and points to 1.
  Tested in Chromium, Firefox and WebKit, sibling and cross-site layout (`wasm/tests/signout.mjs`).
- **What `exchange` hands back and accepts**: K removes `Set-Cookie`, `Set-Cookie2`,
  `Authorization`, `Proxy-Authorization` and anything it added from the jar from every answer, and
  returns no jar content, grant or token. The request is `{method, path+query, headers, body}`:
  the host is fixed by K (the service's own), a path below `/.ct-wrap/` and the stream targets of
  the control plane and of grant renewal are refused, so A cannot reach renewal or any endpoint of
  the provider through K. Tested by name (`exchange never returns Set-Cookie`, `exchange refuses
  /.ct-wrap/ paths`).
- **Costs**: measured in "As built".

### As built (deviations, limits, costs)

Tests: `wasm/tests/keys.mjs` (K alone), `isolation.mjs` (a script in A's origin against K, flow control,
large transfers), `signout.mjs` (signing out in every browser and layout), `nav.mjs` (navigations whose body arrives
late or is large), `browser.mjs` (`CT_WRAP_BROWSER=firefox|webkit` runs it in another browser), `agent.mjs`,
`interop.mjs`; `cost.mjs` measures against main.

- **The engine lives in K's service worker (`ke.js`), not in K's page.** The page of K is a door that holds
  nothing: it checks who says hello, hands requests to the worker and passes its events on; the wasm
  module, keys, jar and tunnel socket are in the worker, which outlives pages. Reasons, measured: (1) a
  navigation in the same tab destroys the old document, with its K frame, when the new one commits, so
  the rest of a response that was still streaming through the old K never arrived and the new page's
  HTML was cut off (`/slowpage` in `wasm/tests/nav.mjs` failed deterministically on the page-engine
  version; the intermittent "never finishes loading" on the agent provider was the same fault, timing
  dependent, not a retry or a provider matter); (2) every navigation needed a new handshake and
  provider session. Probed in the three browsers (a throwaway page; not kept): a service worker registered from a
  framed K survives the parent's navigation with the same instance (Chromium with third-party storage
  partitioning on, Firefox, WebKit; sibling and cross-site K); a SharedWorker does not (a fresh one after
  every navigation in all three), so it is unusable.
  The worker releases keys, jar and sockets after 10 s without a request (`IDLE_MS`; a page's periodic `tick`
  keeps the worker alive and its control document polled, but is not use, so keys still idle out); the next
  request opens the member from the sealed store again. Nothing is weaker: the worker is K's origin, its
  script is the bundle's `ke.js` (the page compares its hash with the one it was built with before it
  registers it, and the worker compares the files with the signed manifest at its start and after every idle
  release; these checks find stale or damaged files, they do not constrain whoever delivers K, see above),
  and no key leaves K. An exchange belongs to the page of K that started it: its reply port is pinged every second
  and an exchange that is not answered for 5 s (a page that is gone, a script that never reads) is ended;
  a stalled credit ends it after 30 s; one page of K has at most 64 exchanges at once (30 run, the others
  wait); and keys, jar and sockets leave memory 10 s after the last use or 3 s after the last page of K is
  gone, whichever is first, so at most about 10 s after the page that started an exchange is gone. A
  navigation does not end an exchange by itself: the answer for the next document comes from the old page's
  client and has to finish. Limits: Chromium ends an event after 5 minutes, so a single stream that long relies on
  the page's ticks; an update of `ke.js` takes effect through `skipWaiting` and `clients.claim`.
- **A's worker is not verified.** K compares its files with the signed build (`verifyShell`, see "What the check
  is and is not"); the worker on A is stateless and holds nothing, so a
  changed worker can read what A's application reads and nothing more. Whoever controls what A delivers
  sees the application's plaintext, not the keys. `shell.js` checks `sw.js` against the hash in K's signed
  `k.js` header before it enrols.
- **Entering an invitation code** happens in K's frame, not in a field of A: `shell.js` shows K's frame and K draws the
  field (`type=password`), so no script of A, in this tab or another one, reads the code from A's DOM or from an
  input event. What remains: a code that arrives as a link (`https://app.example/#ctw1-...`) passes A's address bar
  once and is removed by `shell.js`; a script of A running at that moment can read `location.hash`. Typing the code
  into K's frame avoids it.
- **Fair shares of the tunnel.** The engine has 30 slots for requests in flight. One page of K holds at most 15 at
  once, the last 6 slots go only to pages that hold fewer than 3, and when slots are given back the page with the
  fewest goes first, so that two frames with 30 streams each
  leave the user's other tabs their slots. A request that runs longer than 20 s counts as long-lived (a stream, a
  big transfer): at most 20 at once, 6 for one page; the one that is over is ended with a `busy` error that says so
  (the first 20 s of a stream are free). Tested with two frames of 30 streams and an ordinary request of the user's
  tab, which is answered at once and again after the long streams were cut back (`isolation.mjs`).
  A fetch that a page aborts before the application has sent its response head keeps its slot until the head arrives
  (and counts as long-lived after 20 s like any other): the browsers do not tell a service worker about the abort before it has answered
  (`FetchEvent.request.signal` stays silent in Chromium 160, Firefox 162 and WebKit 27). With an application that
  answers slowly, many such aborts delay the next request of that page.
  This is fairness between well-behaved pages, not a defence against the application: there is no limit on the number
  of frames, and a page that opens many of them and re-opens every stream that is cut can hold all slots for bursts of
  some seconds, so that a request of another tab waits or is ended. Only pages of the one origin K belongs to can
  frame it, so what such a page slows down is its own application, which it could break anyway.
- **Invitation links** point at `/.ct-wrap/invite#<code>`, a page of the shell that the application never serves.
  The shell takes the code out of the address, hands it to K and goes on to `/`; in a browser that is set up it says
  so and drops the code. A link of the earlier form (`/#<code>`) works as before, and in a browser that is already
  set up it reaches the application with the code in `location.hash`: this is why `ct-agent` prints the new form.
- **A hostile invitation** (a code made by another provider, handed to K by a script of A): `enroll` fetches the
  channel descriptor from *this* key origin's own provider and checks it against the channel id in the code, then the signed
  shell; the code of another provider does not verify, before an invitation is redeemed, and nothing is stored
  (`hostile.mjs`). The code is a bearer secret of the member's own provider; it names no host K would contact. An invitation by this
  provider's own operator binds the browser to this provider's service, which is what an invitation is.
- **Kill switch**: K's engine looks at the control document for every request that is more than 2 s after the last
  look, and polls it every 15 s with a page open. After `kill` the next request is refused, the keys are deleted and
  the pages are told (`hostile.mjs`). An exchange already in flight when the switch is thrown ends with the request.
  What a kill cannot do: reach a browser that has no page of this application open (its engine sleeps; it looks
  at the next start).
  A tab that is open ends cleanly within seconds: while an exchange is running the engine looks every 3 s, aborts
  all exchanges on a kill, deletes the member, tells the pages, and the application's worker unregisters itself;
  the next navigation is answered by the provider with the "switched off" page (`hostile.mjs`, `browser.mjs`, in
  all three browsers).
  A Firefox bug shaped this: Firefox never settles a response that carries `Clear-Site-Data: "storage"` for an
  origin that has a service worker registration. A worker's own `fetch()` of such a response never returns (the
  engine's and the application worker's look at the control document hung, so the kill was never carried out),
  and a page whose answers carry the header never finishes loading (reproduced with a script of a dozen lines
  and no application at all). The detour: the control document and every answer of the application's host carry
  no `Clear-Site-Data`; the worker and the key origin leave by themselves, and only the key origin's own pages
  keep the header, where there is no registration of the application's worker to meet it. Consequence: a kill
  deletes the keys, but the application's own cookies and storage in the browser stay; clearing those is up to the
  application. A browser whose tab was closed at the kill finds K empty at the next visit; Firefox then shows the
  short "protected channel only" page instead of "switched off".
- **Downgrade to the single-origin shell.** A browser that has the old shell finds the new shell the next time it
  loads `/.ct-wrap/` from the provider: the old shell's keys in A are removed by the migration the new shell
  already carries (one reset, a new invitation is asked for). A provider that serves the old shell again
  serves code that keeps the keys in A as before, and that provider controls A anyway: K's member stays
  unused, and nothing in K can stop it. The version floor that K enforces (signed `version` in the manifest)
  protects K's own files, not A's delivery. The key origin raises the bar against the application's scripts; it
  is not a guard against the provider.
- **Relay discovery is by ping.** The worker takes the first ready relay. Any script of A can answer
  and then sees the requests routed to it (it could read them anyway: it runs in A). It cannot reach K's
  secrets through that.
- **`scriptCookies`** (provider option, off by default): K returns the `visible` cookie lines for cookies
  the application declared script-readable. This is the one place cookie content passes K's boundary.
  In WebKit a worker's `cookieStore.set` resolves and `cookieStore.get` finds nothing (measured), so scripts
  do not see them there; the jar still sends them. This is main's code path, unchanged.
- **Costs** (`wasm/tests/cost.mjs`, Chromium, loopback, median of 7, main and this branch measured back to back):

  | | main | key origin |
  |---|---|---|
  | first load from the invitation | 623 ms | 567 ms |
  | a second tab opened from the open page | 167 ms | 139 ms |
  | a download in a new tab | 236 ms | 267 ms |
  | a navigation in the same tab | 100 ms | 173 ms |
  | provider sessions per 20 navigations | 0 | 0 |
  | the first request with no tab of the application open | 64 ms | 40 ms |

  The provider's session cap and rate limit count per browser, as on main, not per navigation. The first
  version, with the engine in K's page, needed 278 ms and 19 sessions per 20 navigations (an earlier run). What
  is left of the 73 ms a navigation costs over main is a K frame per page: it loads, says hello, and the worker
  checks the page's four files and the signed manifest before it answers (not broken down further). A
  navigation from a page that is no relay (a non-HTML document) waits 300 ms before it starts its own.
- **Idle**: after the last page of A is closed, the sockets are closed within about 12 s (10 s idle plus the
  2 s check), asserted in `isolation.mjs`.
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
