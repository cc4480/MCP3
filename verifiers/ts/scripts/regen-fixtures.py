#!/usr/bin/env python3
"""Regenerate verifiers/ts/fixtures/ from the Rust binaries.

What it does, in a scratch directory:
  1. `mcpn keygen --format raw` makes the receipt-signing issuer key; the
     raw public key (base64url) is kept as fixtures/issuer.pub.
  2. `mcpn keygen` (PEM) makes the key that signs the caller tokens; the
     proxy checks tokens against its public half.
  3. A tiny fake upstream serves MCP JSON-RPC (initialize, tools/list with a
     float in a schema, tools/call).
  4. `mcpn-proxy` runs with receipts_dir, audit_log and issuer_key set (the
     same layout as live_drive.py). Calls: allowed, denied by scope, an expired
     token, no token, and a tools/list. Then GET /seal for each caller.
  5. `mcpn lock` pins the fake upstream's tools into a signed mcp3.lock; the
     tools/list response is kept as the drift capture.
  6. The outputs are copied into fixtures/ and checked with the Rust
     `mcpn receipts-verify` and `mcpn audit-verify`. A failure stops the run.

Copied: issuer.pub, receipts/<caller>.jsonl, seal-<caller>.mcp3r, audit.log,
lock/mcp3.lock, lock/tools-list.json. Never copied: any private key or token.

Binaries: MCPN_BIN_DIR if set, else CARGO_TARGET_DIR/debug if that is set, else
<repo>/rust/target/debug. Build them first:  cd rust && cargo build --workspace

Run:  python scripts/regen-fixtures.py        (needs `cryptography`)
"""
import base64
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
TS_ROOT = os.path.normpath(os.path.join(HERE, ".."))
REPO_ROOT = os.path.normpath(os.path.join(TS_ROOT, "..", ".."))
OUT = os.path.join(TS_ROOT, "fixtures")
EXE = ".exe" if os.name == "nt" else ""

# Ports 18700-18799 are reserved for these scripts (other tools use other ports).
PROXY_PORT = 18710
UPSTREAM_PORT = 18711
PROXY = f"http://127.0.0.1:{PROXY_PORT}"
UPSTREAM = f"http://127.0.0.1:{UPSTREAM_PORT}"

CALLERS = {"alice": "fixture-alice", "bob": "fixture-bob"}
SIZE_BUDGET = 100 * 1024
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)


def bin_dir():
    env = os.environ.get("MCPN_BIN_DIR")
    if env:
        return env
    target = os.environ.get("CARGO_TARGET_DIR")
    if target:
        return os.path.join(target, "debug")
    return os.path.join(REPO_ROOT, "rust", "target", "debug")


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def fail(msg: str):
    print("FAIL:", msg, file=sys.stderr)
    sys.exit(1)


def run(cmd, cwd, expect=0):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=120)
    if expect is not None and r.returncode != expect:
        fail(f"{' '.join(os.path.basename(c) for c in cmd)} exited {r.returncode}: {(r.stdout + r.stderr)[:400]}")
    return r


# --- fake upstream -------------------------------------------------------------

TOOLS = [
    {
        "name": "echo",
        "description": "Echo the message back",
        "inputSchema": {
            "type": "object",
            "properties": {"msg": {"type": "string", "maxLength": 100}},
            "required": ["msg"],
        },
    },
    {
        "name": "admin",
        "description": "Administrative no-op",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "scale",
        "description": "Scale a ratio",
        # A float in a signed schema: mcpn lock hashes and stores it as serde_json prints it.
        "inputSchema": {
            "type": "object",
            "properties": {"ratio": {"type": "number", "minimum": 0.5, "default": 1.25}},
        },
    },
]


class Upstream(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body: bytes, ctype="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, b"{}")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        msg = json.loads(self.rfile.read(n).decode("utf-8") or "null")
        if not isinstance(msg, dict):
            return self._send(400, b'{"error":"batch not served"}')
        method = msg.get("method")
        mid = msg.get("id")
        if method == "notifications/initialized":
            return self._send(202, b"", "text/plain")
        if method == "initialize":
            result = {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fixture-upstream", "version": "1.0.0"},
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            result = {"content": [{"type": "text", "text": "ok"}], "isError": False}
        else:
            return self._send(200, json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no such method"}}).encode())
        body = json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}, separators=(",", ":")).encode()
        self._send(200, body)


def start_upstream():
    srv = ThreadingHTTPServer(("127.0.0.1", UPSTREAM_PORT), Upstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# --- proxy ---------------------------------------------------------------------

def mint(token_key, cid, scopes, ttl=600):
    now = int(time.time())
    seg = b64u(json.dumps({"cid": cid, "scopes": scopes, "nbf": now, "exp": now + ttl}, separators=(",", ":")).encode())
    return seg + "." + b64u(token_key.sign(seg.encode()))


def call(method, url, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, method=method, data=data)
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json, text/event-stream")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def wait_up(url, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            status, _ = call("GET", url)
            if status == 200:
                return True
        except OSError:
            pass
        time.sleep(0.25)
    return False


def stable_size(path, settle=0.6, timeout=10):
    """Wait until the audit log stops growing (its writer is a thread)."""
    last, since = -1, time.time()
    deadline = time.time() + timeout
    while time.time() < deadline:
        size = os.path.getsize(path) if os.path.exists(path) else 0
        if size != last:
            last, since = size, time.time()
        elif time.time() - since >= settle:
            return
        time.sleep(0.1)


def stop(proc):
    if proc.poll() is not None:
        return
    if os.name == "nt":
        os.kill(proc.pid, signal.CTRL_BREAK_EVENT)
    else:
        proc.send_signal(signal.SIGINT)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)


def main():
    bins = bin_dir()
    mcpn = os.path.join(bins, "mcpn" + EXE)
    proxy_bin = os.path.join(bins, "mcpn-proxy" + EXE)
    for b in (mcpn, proxy_bin):
        if not os.path.isfile(b):
            fail(f"{b} not found; build the Rust workspace or set MCPN_BIN_DIR")

    work = tempfile.mkdtemp(prefix="mcp3-ts-fixtures-")
    proc = None
    proxy_log = None
    upstream = None
    try:
        # 1-2. keys, from the real binary
        run([mcpn, "keygen", "--format", "raw", "--priv", "issuer.seed", "--pub", "issuer.pub"], work)
        run([mcpn, "keygen", "--format", "pem", "--priv", "token.key", "--pub", "token_pub.pem"], work)
        issuer_pub = open(os.path.join(work, "issuer.pub"), encoding="utf-8").read().strip()
        token_key = serialization.load_pem_private_key(open(os.path.join(work, "token.key"), "rb").read(), password=None)
        if not isinstance(token_key, Ed25519PrivateKey):
            fail("token key is not Ed25519")

        receipts_dir = os.path.join(work, "receipts")
        os.makedirs(receipts_dir)
        audit_log = os.path.join(work, "proxy-audit.log")
        cfg = os.path.join(work, "proxy.toml")
        p = lambda x: x.replace("\\", "/")  # noqa: E731 (TOML strings, as live_drive.py does)
        with open(cfg, "w", encoding="utf-8") as f:
            f.write(
                f'listen = "127.0.0.1:{PROXY_PORT}"\n'
                f'upstream = "{UPSTREAM}"\n'
                f'pubkey = "{p(os.path.join(work, "token_pub.pem"))}"\n'
                f'audit_log = "{p(audit_log)}"\n'
                'allowed_upstream_hosts = ["127.0.0.1"]\n'
                'allowed_paths = ["/mcp"]\n'
                f'issuer_key = "{p(os.path.join(work, "issuer.seed"))}"\n'
                f'receipts_dir = "{p(receipts_dir)}"\n'
                '[tool_scopes]\nadmin = "mcp:admin"\n'
            )

        upstream = start_upstream()
        proxy_log = open(os.path.join(work, "proxy.out"), "w", encoding="utf-8")  # closed in finally
        proc = subprocess.Popen(
            [proxy_bin, "--config", cfg],
            cwd=work,
            stdout=proxy_log,
            stderr=subprocess.STDOUT,
            creationflags=CREATE_NEW_PROCESS_GROUP,
        )
        if not wait_up(PROXY + "/healthz"):
            proxy_log.flush()
            with open(os.path.join(work, "proxy.out"), encoding="utf-8", errors="replace") as f:
                fail("proxy did not come up: " + f.read()[:400])

        invoke = {k: mint(token_key, cid, ["mcp:tools:invoke"]) for k, cid in CALLERS.items()}
        admin_alice = mint(token_key, CALLERS["alice"], ["mcp:tools:invoke", "mcp:admin"])
        expired = mint(token_key, CALLERS["alice"], ["mcp:tools:invoke"], ttl=-600)

        rpc = lambda i, name, args: {  # noqa: E731
            "jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args},
        }
        expect = []
        # alice: allowed, denied by scope, then allowed with an admin-scoped token
        expect.append(call("POST", PROXY + "/mcp", rpc(1, "echo", {"msg": "hello"}), invoke["alice"]) + (200,))
        expect.append(call("POST", PROXY + "/mcp", rpc(2, "admin", {}), invoke["alice"]) + (403,))
        expect.append(call("POST", PROXY + "/mcp", rpc(3, "admin", {}), admin_alice) + (200,))
        # bob: one allowed call
        expect.append(call("POST", PROXY + "/mcp", rpc(4, "echo", {"msg": "bob"}), invoke["bob"]) + (200,))
        # no caller: refused before any receipt for a caller
        expect.append(call("POST", PROXY + "/mcp", rpc(5, "echo", {"msg": "anon"})) + (401,))
        expect.append(call("POST", PROXY + "/mcp", rpc(6, "echo", {"msg": "old"}), expired) + (401,))
        # a listing is not a tools/call: audited, not receipted
        expect.append(call("POST", PROXY + "/mcp", {"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}}, invoke["alice"]) + (200,))
        for status, body, want in expect:
            if status != want:
                fail(f"call returned {status}, wanted {want}: {body[:200]!r}")

        seals = {}
        for name, token in (("alice", invoke["alice"]), ("bob", invoke["bob"])):
            status, body = call("GET", PROXY + "/seal", token=token)
            if status != 200 or b"merkle_root" not in body:
                fail(f"GET /seal for {name} returned {status}")
            seals[name] = body
        status, _ = call("GET", PROXY + "/seal")
        if status != 401:
            fail(f"GET /seal without a token returned {status}, wanted 401")

        stable_size(audit_log)
        stop(proc)
        proc = None

        # 5. the lock, pinned from the fake upstream, with the same issuer key
        lock_dir = os.path.join(work, "lock")
        os.makedirs(lock_dir)
        run([mcpn, "lock", "--endpoint", UPSTREAM + "/mcp", "--key", os.path.join(work, "issuer.seed"),
             "--approved-by", "fixture-regen", "--server-name", "fixture-upstream",
             "--lock", os.path.join(lock_dir, "mcp3.lock")], work)
        run([mcpn, "lock", "--check", "--endpoint", UPSTREAM + "/mcp", "--pub", os.path.join(work, "issuer.pub"),
             "--lock", os.path.join(lock_dir, "mcp3.lock")], work)
        status, tools_body = call("POST", UPSTREAM + "/mcp",
                                  {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        if status != 200:
            fail("upstream tools/list failed")

        # 6. copy out, then verify what was copied with the Rust CLI
        receipts_out = os.path.join(OUT, "receipts")
        if os.path.isdir(OUT):
            for root in (receipts_out, os.path.join(OUT, "lock")):
                if os.path.isdir(root):
                    shutil.rmtree(root)
        os.makedirs(receipts_out, exist_ok=True)
        os.makedirs(os.path.join(OUT, "lock"), exist_ok=True)

        def chain_file(cid):
            return os.path.join(receipts_dir, hashlib.sha256(cid.encode()).hexdigest()[:32] + ".jsonl")

        for name, cid in CALLERS.items():
            src = chain_file(cid)
            if not os.path.isfile(src):
                fail(f"no receipt file for {cid}")
            shutil.copyfile(src, os.path.join(receipts_out, name + ".jsonl"))
            with open(os.path.join(OUT, f"seal-{name}.mcp3r"), "wb") as f:
                f.write(seals[name])

        with open(os.path.join(OUT, "issuer.pub"), "w", encoding="utf-8", newline="\n") as f:
            f.write(issuer_pub + "\n")
        shutil.copyfile(audit_log, os.path.join(OUT, "audit.log"))
        shutil.copyfile(os.path.join(lock_dir, "mcp3.lock"), os.path.join(OUT, "lock", "mcp3.lock"))
        with open(os.path.join(OUT, "lock", "tools-list.json"), "wb") as f:
            f.write(tools_body)

        # Nothing secret may be in the copied files.
        secret_parts = [seg.split(".")[0] for seg in (invoke["alice"], invoke["bob"], admin_alice)]
        for root, _, names in os.walk(OUT):
            for n in names:
                if n.endswith((".jsonl", ".log", ".mcp3r", ".lock", ".json", ".pub")):
                    data = open(os.path.join(root, n), "rb").read()
                    for s in secret_parts:
                        if s.encode() in data:
                            fail(f"a bearer token segment leaked into {n}")

        rc = run([mcpn, "receipts-verify", "--pub", os.path.join(OUT, "issuer.pub"), "--genesis",
                  os.path.join(receipts_out, "alice.jsonl")], work)
        print(rc.stdout.strip())
        rc = run([mcpn, "receipts-verify", "--pub", os.path.join(OUT, "issuer.pub"), "--genesis",
                  os.path.join(receipts_out, "bob.jsonl")], work)
        print(rc.stdout.strip())
        rc = run([mcpn, "audit-verify", "--genesis", os.path.join(OUT, "audit.log")], work)
        print(rc.stdout.strip())
        rc = run([mcpn, "lock", "--check", "--endpoint", UPSTREAM + "/mcp", "--pub", os.path.join(OUT, "issuer.pub"),
                  "--lock", os.path.join(OUT, "lock", "mcp3.lock")], work)
        print(rc.stdout.strip())

        total = 0
        for root, _, names in os.walk(OUT):
            for n in names:
                if n == "py-vectors.json" or n.endswith(".py"):
                    continue
                total += os.path.getsize(os.path.join(root, n))
        print(f"fixtures under {os.path.relpath(OUT, REPO_ROOT)}: {total} bytes")
        if total > SIZE_BUDGET:
            fail(f"fixtures are {total} bytes, over the {SIZE_BUDGET} budget")
        print("regenerated; binaries from", bins)
    finally:
        if proc is not None:
            stop(proc)
        if proxy_log is not None:
            proxy_log.close()  # Windows cannot delete the scratch directory while it is open
        if upstream is not None:
            upstream.shutdown()
            upstream.server_close()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
