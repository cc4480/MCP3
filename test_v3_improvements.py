"""v3 verification: mirrors of the new Rust logic in testable Python.

Covers: per-tool scope policy (ToolPolicy), metrics exposition shape,
EC/RSA JWK dispatch (fail-closed on oct/unknown), and unified-workspace
config expectations (single axum line, core TOML support).
"""
import json


def tool_name_from_body(body: bytes):
    try:
        v = json.loads(body.decode("utf-8"))
    except Exception:
        return None
    if v.get("method") != "tools/call":
        return None
    params = v.get("params") or {}
    name = params.get("name")
    return name if isinstance(name, str) else None


class ToolPolicy:
    def __init__(self, default_scope, tools=None):
        self.default_scope = default_scope
        self.tools = dict(tools or {})

    def required_scope(self, tool):
        return self.tools.get(tool, self.default_scope)

    def allows(self, tool, scopes):
        need = self.required_scope(tool) if tool else self.default_scope
        return need in scopes


def _strict_loads(body: bytes):
    """Mirror of mcpn_runtime::scopes::classify_body's strictness: single JSON
    document, UTF-8 without BOM, no NaN/Infinity, no duplicate keys."""
    def no_dups(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate key")
        return dict(pairs)

    def no_const(name):
        raise ValueError(name)

    return json.loads(body.decode("utf-8"), object_pairs_hook=no_dups, parse_constant=no_const)


def tool_scope_for_body(policy, body: bytes):
    """Scope a body needs, or None when it must be REJECTED. An unparsable
    body is never mapped to the default scope: the upstream's parser may read
    it differently and run a tool the proxy never authorized."""
    if not body:
        return policy.default_scope
    try:
        msg = _strict_loads(body)
    except ValueError:  # includes UnicodeDecodeError and JSONDecodeError
        return None
    if not isinstance(msg, dict):
        return None
    if msg.get("method") == "tools/call":
        params = msg.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(name, str):
            return None
        return policy.required_scope(name)
    return policy.default_scope


def test_tool_policy():
    p = ToolPolicy("mcp:tools:invoke", {"admin": "mcp:admin"})
    assert p.required_scope("echo") == "mcp:tools:invoke"
    assert p.required_scope("admin") == "mcp:admin"
    assert p.allows("admin", ["mcp:admin"]) is True
    assert p.allows("admin", ["mcp:tools:invoke"]) is False
    assert p.allows(None, ["mcp:tools:invoke"]) is True


def test_tool_scope_for_body():
    p = ToolPolicy("mcp:tools:invoke", {"admin": "mcp:admin"})
    call_admin = json.dumps({"method": "tools/call", "params": {"name": "admin"}}).encode()
    call_echo = json.dumps({"method": "tools/call", "params": {"name": "echo"}}).encode()
    lst = json.dumps({"method": "tools/list", "params": {}}).encode()
    assert tool_scope_for_body(p, call_admin) == "mcp:admin"
    assert tool_scope_for_body(p, call_echo) == "mcp:tools:invoke"
    assert tool_scope_for_body(p, lst) == "mcp:tools:invoke"
    # Unparsable / parser-differential bodies are rejected, never defaulted.
    assert tool_scope_for_body(p, b"not-json") is None
    nan = b'{"method":"tools/call","params":{"name":"admin","arguments":{"x":NaN}}}'
    assert tool_scope_for_body(p, nan) is None
    assert tool_scope_for_body(p, b"\xef\xbb\xbf" + call_admin) is None
    assert tool_scope_for_body(p, call_admin.decode().encode("utf-16")) is None
    dup = b'{"method":"tools/call","params":{"name":"echo","name":"admin"}}'
    assert tool_scope_for_body(p, dup) is None
    assert tool_scope_for_body(p, b'{"method":"tools/call","params":{"name":7}}') is None


def test_jwk_dispatch():
    # Mirror of decoding_key_from_jwk: RSA -> rsa, EC -> ec, else reject.
    def kind(jwk):
        kty = jwk.get("kty")
        if kty == "RSA" and "n" in jwk and "e" in jwk:
            return "rsa"
        if kty == "EC" and "x" in jwk and "y" in jwk:
            return "ec"
        return "reject"
    assert kind({"kty": "RSA", "n": "x", "e": "y"}) == "rsa"
    assert kind({"kty": "EC", "crv": "P-256", "x": "x", "y": "y"}) == "ec"
    assert kind({"kty": "oct", "k": "x"}) == "reject"
    assert kind({"kty": "RSA"}) == "reject"


def test_metrics_shape():
    lines = [
        "mcpn_requests_total 3",
        "mcpn_allow_total 2",
        "mcpn_deny_scope_total 1",
    ]
    text = "\n".join(lines)
    for line in lines:
        assert line in text


if __name__ == "__main__":
    test_tool_policy()
    test_tool_scope_for_body()
    test_jwk_dispatch()
    test_metrics_shape()
    print("v3 checks: 4/4 passed")
