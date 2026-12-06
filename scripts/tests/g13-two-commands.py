#!/usr/bin/env python3
"""Gate G13 on one machine: after the installation, one command per side until the first
useful byte.

  g13-two-commands.py <path to ct-agent> [--json FILE]

Provider:  ct-agent expose <service> --name shop --listen 127.0.0.1:P --advertise 127.0.0.1:P
User:      ct-agent wrap <invite code> --map shop=127.0.0.1-port

Both sides run from a home directory of their own that is empty at the start, with an
environment that holds nothing of ct-agent (no CT_* variable). The service behind the channel
is a TCP stand-in in this script that answers "canary X" with "ack X". The script measures the
time from the provider's command to the invite code and from the user's command to the first
answered byte, and exits 0 only if the answer came through the channel.

Runs on Linux, macOS and Windows with nothing but Python 3 and the binary.
"""
import json, os, platform, socket, subprocess, sys, tempfile, threading, time


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def stub(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                try:
                    line = conn.makefile("rb").readline().decode("ascii", "replace").strip()
                    if line.startswith("canary "):
                        conn.sendall(("ack " + line[7:] + "\n").encode())
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    return srv


def side_env(home):
    """The environment of one side: an empty home and what the system itself needs."""
    env = {"HOME": home, "PATH": os.environ.get("PATH", "")}
    if platform.system() == "Windows":
        env = {"USERPROFILE": home, "PATH": os.environ.get("PATH", "")}
        for name in ("SystemRoot", "SYSTEMROOT", "windir", "TEMP", "TMP", "SystemDrive"):
            if name in os.environ:
                env[name] = os.environ[name]
    return env


def canary(port, token):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.settimeout(3)
            s.sendall(("canary %s\n" % token).encode())
            return s.makefile("rb").readline().decode("ascii", "replace").strip()
    except OSError:
        return ""


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    agent = os.path.abspath(sys.argv[1])
    out_json = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
    work = tempfile.mkdtemp(prefix="ct-g13-")
    homes = {side: os.path.join(work, side) for side in ("provider", "user")}
    for home in homes.values():
        os.makedirs(home)
    svc, listen, local = free_port(), free_port(), free_port()
    srv = stub(svc)
    procs, logs = [], {}

    def start(side, args):
        logs[side] = os.path.join(work, side + ".log")
        f = open(logs[side], "wb")
        p = subprocess.Popen([agent] + args, env=side_env(homes[side]), cwd=homes[side], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT)
        procs.append(p)
        return p

    def log_of(side):
        try:
            with open(logs[side], "r", errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    result = {"platform": "%s %s %s" % (platform.system(), platform.release(), platform.machine()), "ok": False}
    try:
        version = subprocess.run([agent, "--version"], capture_output=True, text=True, timeout=30).stdout.strip()
        result["version"] = version
        provider_cmd = ["expose", "127.0.0.1:%d" % svc, "--name", "shop", "--listen", "127.0.0.1:%d" % listen, "--advertise", "127.0.0.1:%d" % listen]
        t0 = time.monotonic()
        provider = start("provider", provider_cmd)
        code = ""
        while time.monotonic() - t0 < 60 and not code and provider.poll() is None:
            code = next((l.strip() for l in log_of("provider").splitlines() if l.startswith("ctw1-")), "")
            time.sleep(0.05)
        t1 = time.monotonic()
        result["provider_command"] = "ct-agent " + " ".join(provider_cmd)
        result["provider_seconds_to_invite_code"] = round(t1 - t0, 2)
        if not code:
            result["error"] = "no invite code from the provider: " + log_of("provider")[-600:]
            return result
        user_cmd = ["wrap", code, "--map", "shop=%d" % local]
        start("user", user_cmd)
        reply = ""
        while time.monotonic() - t1 < 60 and reply != "ack first":
            reply = canary(local, "first")
            if reply != "ack first":
                time.sleep(0.05)
        t2 = time.monotonic()
        result["user_command"] = "ct-agent wrap <invite code> --map shop=%d" % local
        result["user_seconds_to_first_byte"] = round(t2 - t1, 2)
        result["reply"] = reply
        result["commands_per_side"] = 1
        result["hand_set_variables"] = 0
        result["ok"] = reply == "ack first"
        if not result["ok"]:
            result["error"] = "no answer through the channel; user log: " + log_of("user")[-600:]
        return result
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        srv.close()
        print(json.dumps(result, indent=1))
        if out_json:
            with open(out_json, "w") as f:
                json.dump(result, f, indent=1)


if __name__ == "__main__":
    sys.exit(0 if main().get("ok") else 1)
