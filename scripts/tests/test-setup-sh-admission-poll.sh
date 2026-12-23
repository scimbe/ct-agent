#!/usr/bin/env bash
# setup.sh's tier poll must not put the routing token in a URL path: it sends it in the
# x-ct-agent-token header (like the agent), and uses the old token-in-path route only when the
# control plane answers 404 on the new one. Loopback server, no network.
#
#   scripts/tests/test-setup-sh-admission-poll.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SETUP_SH="$ROOT/scripts/setup.sh"
command -v python3 >/dev/null 2>&1 || { echo "SKIP: python3 is needed for the loopback server"; exit 0; }
fail=0
nogrep() { ! grep "$@"; }
check() { local d="$1"; shift; if "$@"; then echo "ok: $d"; else echo "FAIL: $d" >&2; fail=1; fi; }

T="$(mktemp -d)"
SRV=""
cleanup() { [ -n "$SRV" ] && kill "$SRV" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT

# serve <mode>: new route answers per mode; legacy route (token in path) always answers gelb.
#   ok      new route: 200 gelb      missing  new route: 404      broken  new route: 500
start_server() {
  : > "$T/requests.log"; rm -f "$T/port"
  python3 -I - "$1" "$T" > "$T/port" <<'PY' &
import http.server, sys, json
mode, out = sys.argv[1], sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        tok = self.headers.get("x-ct-agent-token", "-")
        with open(out + "/requests.log", "a") as f: f.write(f"{self.path} header={tok}\n")
        legacy = self.path.count("/") >= 4
        if legacy: code, body = 200, {"status": "gelb"}
        elif mode == "ok": code, body = 200, {"status": "gelb"}
        elif mode == "missing": code, body = 404, {}
        else: code, body = 500, {}
        data = json.dumps(body).encode()
        self.send_response(code); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)
s = http.server.HTTPServer(("127.0.0.1", 0), H)
print(s.server_address[1], flush=True)
s.serve_forever()
PY
  SRV=$!
  for _ in $(seq 50); do [ -s "$T/port" ] && break; sleep 0.1; done
}
stop_server() { kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null; SRV=""; }

poll() { # prints "rc body"
  bash -c "set -uo pipefail; C_B='' C_G='' C_Y='' C_R='' C_0=''; source '$SETUP_SH'
    CT_AGENT_CP_URL='http://127.0.0.1:$(cat "$T/port")' CT_AGENT_HOSTNAME=h.example CT_AGENT_TOKEN=sekrit-token-123
    rc=0; admission_poll || rc=\$?; admission_poll >/dev/null 2>&1 || true
    echo \"rc=\$rc body=\$ADMISSION_BODY\"" 2>&1
}

start_server ok; out=$(poll); stop_server
check "new route answers: used, status read" grep -q 'rc=0 body={"status": "gelb"}' <<<"$out"
check "new route: the token is in the header, not in the path" grep -q '^/agent/acme-admission/h.example header=sekrit-token-123$' "$T/requests.log"
check "new route: the token never appears in a path" nogrep -q '^/[^ ]*sekrit-token-123' "$T/requests.log"

start_server missing; out=$(poll); stop_server
check "new route missing (404): falls back and reads the status" grep -q 'rc=0 body={"status": "gelb"}' <<<"$out"
check "fallback: warned once" test "$(grep -c 'falling back to the old token-in-URL route' <<<"$out")" -le 1 -a "$(grep -c 'falling back' <<<"$out")" -ge 1
check "fallback: the legacy route was asked after the new one" grep -q '^/agent/acme-admission/sekrit-token-123/h.example ' "$T/requests.log"

start_server broken; out=$(poll); stop_server
check "new route 500: the poll fails" grep -q 'rc=1 ' <<<"$out"
check "new route 500: the token is never put in a URL path" nogrep -q 'sekrit-token-123/' "$T/requests.log"

[ "$fail" -eq 0 ] && echo "all admission-poll checks passed"
exit "$fail"
