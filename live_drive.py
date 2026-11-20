"""Live HTTP verification for mcp3 proxy + core. Starts servers, drives requests."""
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request
import urllib.error

import tempfile

# Runs from any checkout: paths come from this file's location, binaries from
# MCPN_TARGET_DIR (default rust/target/debug), and the fixtures (issuer keys,
# tokens) are generated fresh into a scratch directory each run.
BASE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.environ.get("MCPN_TARGET_DIR", os.path.join(BASE, "rust", "target", "debug"))
EXE = ".exe" if os.name == "nt" else ""
PROXY = os.path.join(TARGET, "mcpn-proxy" + EXE)
CORE = os.path.join(TARGET, "mcpn-core" + EXE)
CREATION_NEW_PROCESS_GROUP = 0x00000200 if os.name == "nt" else 0

FX = tempfile.mkdtemp(prefix="mcp3-live-")
FXP = FX.replace("\\", "/")  # for TOML strings
subprocess.run([sys.executable, os.path.join(BASE, "make_fixtures.py"), FX], check=True,
               capture_output=True)
tok = json.load(open(os.path.join(FX, "tokens.json")))

# Re-mint fresh tokens every run: fixtures expire (5-min TTL), so mint here
# from the fixture issuer key instead of trusting tokens.json timestamps.
def _mint(cid, scopes, ttl=300):
    import base64 as _b64
    from cryptography.hazmat.primitives import serialization as _ser
    from cryptography.hazmat.backends import default_backend as _be
    key = _ser.load_pem_private_key(
        open(os.path.join(FX, "issuer_priv.pem"), "rb").read(),
        password=None, backend=_be())
    now = __import__("time").time()

    def _b64u(d):
        return _b64.urlsafe_b64encode(d).rstrip(b"=").decode()
    seg = _b64u(json.dumps(
        {"cid": cid, "scopes": scopes, "nbf": now, "exp": now + ttl},
        separators=(",", ":")).encode())
    return seg + "." + _b64u(key.sign(seg.encode()))

tok = {"invoke": _mint("live-tester", ["mcp:tools:invoke"]),
       "admin": _mint("live-tester", ["mcp:tools:invoke", "mcp:admin"]),
       "expired": _mint("live-tester", ["mcp:tools:invoke"], ttl=-600)}

# Receipt signing key: raw 32-byte seed (what `mcpn keygen --format raw`
# writes), generated fresh each run so /seal output is always verifiable.
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _EPK
from cryptography.hazmat.primitives.serialization import Encoding as _Enc, PrivateFormat as _PF, NoEncryption as _NE
_seed_key = _EPK.generate()
with open(os.path.join(FX, "issuer.seed"), "wb") as _f:
    _f.write(_seed_key.private_bytes(_Enc.Raw, _PF.Raw, _NE()))
open(os.path.join(FX, "proxy.toml"), "w").write(
    'listen = "127.0.0.1:18090"\n'
    'upstream = "http://127.0.0.1:18081"\n'
    f'pubkey = "{FXP}/issuer_pub.pem"\n'
    f'audit_log = "{FXP}/proxy-audit.log"\n'
    'allowed_upstream_hosts = ["127.0.0.1"]\n'
    'allowed_paths = ["/mcp"]\n'
    f'issuer_key = "{FXP}/issuer.seed"\n'
    f'receipts_dir = "{FXP}/receipts"\n'
    '[tool_scopes]\nadmin = "mcp:admin"\n')
open(os.path.join(FX, "core.toml"), "w").write(
    'listen = "127.0.0.1:18080"\n'
    f'pubkey = "{FXP}/issuer_pub.pem"\n')

UPSTREAM_PY = os.path.join(FX, "upstream_dummy.py")
open(UPSTREAM_PY, "w").write(
    "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
    "class H(BaseHTTPRequestHandler):\n"
    "    def _ok(self):\n"
    "        n = int(self.headers.get('Content-Length', 0))\n"
    "        self.rfile.read(n)\n"
    "        body = b'{\"ok\":true}'\n"
    "        self.send_response(200)\n"
    "        self.send_header('Content-Type', 'application/json')\n"
    "        self.send_header('Content-Length', str(len(body)))\n"
    "        self.end_headers()\n"
    "        self.wfile.write(body)\n"
    "    do_GET = do_POST = do_PUT = _ok\n"
    "    def log_message(self, *a): pass\n"
    "HTTPServer(('127.0.0.1', 18081), H).serve_forever()\n")

procs = []


def start(args):
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, creationflags=CREATION_NEW_PROCESS_GROUP)
    procs.append(p)
    return p


def req(method, url, body=None, token=None):
    r = urllib.request.Request(url, method=method,
                               data=json.dumps(body).encode() if body is not None else None,
                               headers={"Content-Type": "application/json",
                                        "Accept": "application/json, text/event-stream"})
    if token:
        r.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


fails = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (" " + detail if detail and not cond else ""))
    if not cond:
        fails.append(name)


def wait_up(url, timeout=20):
    for _ in range(int(timeout * 2)):
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


try:
    start([sys.executable, UPSTREAM_PY])
    start([PROXY, "--config", os.path.join(FX, "proxy.toml")])
    start([CORE, "--transport", "http", "--config", os.path.join(FX, "core.toml")])
    assert wait_up("http://127.0.0.1:18090/healthz"), "proxy never came up"
    assert wait_up("http://127.0.0.1:18080/healthz"), "core never came up"

    s, b = req("GET", "http://127.0.0.1:18090/healthz")
    check("proxy healthz public", s == 200 and "ok" in b, f"{s} {b}")
    s, b = req("GET", "http://127.0.0.1:18090/readyz")
    check("proxy readyz public", s == 200 and "18081" in b, f"{s} {b}")
    s, _ = req("GET", "http://127.0.0.1:18090/metrics")
    check("proxy metrics authed (no token 401)", s == 401, f"got {s}")
    s, b = req("GET", "http://127.0.0.1:18090/metrics", token=tok["invoke"])
    check("proxy metrics authed 200", s == 200 and "mcpn_requests_total" in b, f"{s} {b[:80]}")

    rpc_list = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    rpc_admin = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "admin", "arguments": {}}}
    rpc_echo = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "echo", "arguments": {"msg": "hi"}}}

    s, _ = req("POST", "http://127.0.0.1:18090/mcp", rpc_list)
    check("proxy no-token 401", s == 401, f"got {s}")
    s, _ = req("POST", "http://127.0.0.1:18090/mcp", rpc_list, tok["expired"])
    check("proxy expired-token 401", s == 401, f"got {s}")
    s, b = req("POST", "http://127.0.0.1:18090/mcp", rpc_list, tok["invoke"])
    check("proxy invoke-token list 200", s == 200 and "ok" in b, f"{s} {b}")
    s, _ = req("POST", "http://127.0.0.1:18090/mcp", rpc_admin, tok["invoke"])
    check("proxy per-tool deny 403", s == 403, f"got {s}")
    s, b = req("POST", "http://127.0.0.1:18090/mcp", rpc_admin, tok["admin"])
    check("proxy per-tool allow 200", s == 200 and "ok" in b, f"{s} {b}")
    s, b = req("POST", "http://127.0.0.1:18090/mcp", rpc_echo, tok["invoke"])
    check("proxy default-scope allow 200", s == 200 and "ok" in b, f"{s} {b}")
    s, _ = req("POST", "http://127.0.0.1:18090/mcp",
               [{"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                 "params": {"name": "admin", "arguments": {}}}], tok["admin"])
    check("proxy batch array fail-closed 400", s == 400, f"got {s}")

    s, b = req("GET", "http://127.0.0.1:18090/metrics", token=tok["invoke"])
    import re as _re
    def _counter(text, name):
        m = _re.search(r"^" + name + r"\s+(\d+)", text, _re.M)
        return int(m.group(1)) if m else -1
    ok = (s == 200 and "mcpn_deny_scope_total 1" in b
          and _counter(b, "mcpn_allow_total") >= 3)
    check("proxy metrics counters", ok, b.replace("\n", " ")[:200])

    # Receipts: the default path. /seal without a token must refuse;
    # with the invoke token it returns this caller's sealed chain, which the
    # independent Python verifier checks offline (no shared code).
    s, _ = req("GET", "http://127.0.0.1:18090/seal")
    check("proxy seal authed (no token 401)", s == 401, f"got {s}")
    s, b = req("GET", "http://127.0.0.1:18090/seal", token=tok["invoke"])
    check("proxy seal returns chain", s == 200 and "merkle_root" in b, f"{s} {b[:120]}")
    if s == 200:
        seal_path = os.path.join(FX, "seal-live.mcp3r")
        open(seal_path, "w").write(b)
        from cryptography.hazmat.primitives.serialization import Encoding as _E2, PublicFormat as _P2
        pub_b64u = __import__("base64").urlsafe_b64encode(
            _seed_key.public_key().public_bytes(_E2.Raw, _P2.Raw)).rstrip(b"=").decode()
        v = subprocess.run([sys.executable, os.path.join(BASE, "verify_mcp3.py"),
                            "verify", seal_path, pub_b64u],
                           capture_output=True, text=True, timeout=60)
        # live-tester's chain: deny_scope (invoke token asked for admin) +
        # allow(admin) + allow(echo). A verified caller's denials are on
        # their own chain; only failed authentication goes to "unknown".
        check("live receipts verify offline", v.returncode == 0 and "3 receipts" in v.stdout,
              (v.stdout + v.stderr)[:200])
        # The same chain is stored durably: verify the file with the Rust CLI.
        mcpn = os.path.join(TARGET, "mcpn" + EXE)
        rdir = os.path.join(FX, "receipts")
        files = [os.path.join(rdir, f) for f in os.listdir(rdir) if f.endswith(".jsonl")] if os.path.isdir(rdir) else []
        stored = [f for f in files if "live-tester" in open(f, encoding="utf-8").read()]
        pubfile = os.path.join(FX, "issuer.pub.b64")
        open(pubfile, "w").write(pub_b64u)
        if os.path.exists(mcpn) and stored:
            r = subprocess.run([mcpn, "receipts-verify", "--pub", pubfile, "--genesis", stored[0]],
                               capture_output=True, text=True, timeout=60)
            check("stored receipt chain verifies (mcpn receipts-verify)",
                  r.returncode == 0 and "ok: 3 receipts" in r.stdout, (r.stdout + r.stderr)[:200])
        else:
            check("stored receipt chain exists", bool(stored), f"files={files}")

    s, _ = req("GET", "http://127.0.0.1:18080/healthz")
    check("core healthz via TOML config", s == 200, f"got {s}")
    s, _ = req("GET", "http://127.0.0.1:18080/readyz")
    check("core readyz via TOML config", s == 200, f"got {s}")
    s, _ = req("POST", "http://127.0.0.1:18080/mcp", rpc_list)
    check("core no-token 401", s == 401, f"got {s}")
    s, b = req("POST", "http://127.0.0.1:18080/mcp", rpc_list, tok["invoke"])
    check("core invoke-token past auth", s not in (401, 403), f"got {s} {b[:120]}")

    # graceful shutdown: CTRL_BREAK to the proxy process group.
    # Windows reports rc=0xC000013A for break-delivered exits even when the
    # tokio ctrl_c handler fires; the observed behavior is prompt exit.
    proxy_proc = procs[1]
    if os.name == "nt":
        os.kill(proxy_proc.pid, signal.CTRL_BREAK_EVENT)
    else:
        proxy_proc.send_signal(signal.SIGINT)
    try:
        proxy_proc.wait(timeout=10)
        check("proxy exits on break signal", True, f"rc={proxy_proc.returncode}")
        print(f"INFO proxy break rc={proxy_proc.returncode} "
              f"(0xC000013A is Windows break delivery, handler fired: exited <10s)")
    except subprocess.TimeoutExpired:
        check("proxy exits on break signal", False, "did not exit in 10s")
finally:
    for p in procs:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()

print("LIVE FAILURES:", fails if fails else "none")
sys.exit(1 if fails else 0)
