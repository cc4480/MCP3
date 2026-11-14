"""Offline verifier for MCP3 execution receipts and manifest lockfiles.

No MCP3 binary, no network: checks .mcp3r session files and .mcp3.lock files
with the issuer's public key (SPKI PEM or raw base64url).

Canonical JSON (must match mcpn-runtime/src/receipt.rs):
  sort_keys=True, separators=(",", ":"), ensure_ascii=False, UTF-8 bytes.
Hashes are "sha256:<hex>" of the canonical bytes of the object WITHOUT its
hash/sig fields. Signatures are base64url of Ed25519 over the raw digest.
"""
import base64
import hashlib
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key


def b64u_decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def digest(obj):
    return hashlib.sha256(canonical(obj)).digest()


def load_key(spec):
    import os
    spec = spec.strip()
    if os.path.exists(spec):
        spec = open(spec).read().strip()
    if "BEGIN PUBLIC KEY" in spec:
        return load_pem_public_key(spec.encode())
    raw = b64u_decode(spec)
    if len(raw) != 32:
        raise ValueError("raw key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def check_sig(vk, digest_bytes, sig_b64u, what):
    try:
        vk.verify(b64u_decode(sig_b64u), digest_bytes)
    except InvalidSignature:
        raise ValueError("bad signature on %s" % what)


def verify_receipt(r, vk):
    r = dict(r)
    h = r.pop("hash", None)
    s = r.pop("sig", None)
    if h is None or s is None or r.get("v") != "execution.receipt.v1":
        raise ValueError("bad receipt shape")
    d = digest(r)
    if h != "sha256:" + d.hex():
        raise ValueError("receipt hash mismatch (tool=%s)" % r.get("tool"))
    check_sig(vk, d, s, "receipt tool=%s" % r.get("tool"))
    return r, h


def verify_session(path, key_spec):
    vk = load_key(open(key_spec).read() if "\n" in key_spec or "BEGIN" in key_spec else key_spec)
    seal = json.load(open(path))
    if seal.get("v") != "session.mcp3r.v1":
        raise ValueError("bad session version")
    receipts = seal["receipts"]
    prev, hashes = "GENESIS", []
    for i, r in enumerate(receipts):
        fields, h = verify_receipt(r, vk)
        if fields.get("prev_hash") != prev:
            raise ValueError("chain broken at index %d" % i)
        prev, hashes = h, hashes + [h]
    level = [bytes.fromhex(h.split(":", 1)[1]) for h in hashes]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            l = level[i]
            r = level[i + 1] if i + 1 < len(level) else l
            nxt.append(hashlib.sha256(l + r).digest())
        level = nxt
    root = "sha256:" + level[0].hex()
    if root != seal["merkle_root"]:
        raise ValueError("merkle root mismatch")
    body = {k: seal[k] for k in ("issuer_pub", "merkle_root", "receipts", "v")}
    check_sig(vk, digest(body), seal["sig"], "session seal")
    return len(receipts)


def verify_lock(path, key_spec):
    vk = load_key(open(key_spec).read() if "\n" in key_spec or "BEGIN" in key_spec else key_spec)
    lock = json.load(open(path))
    lock = dict(lock)
    sig = lock.pop("sig", None)
    pub = lock.pop("issuer_pub", None)
    if sig is None or pub is None or lock.get("v") != "mcp3.lock.v1":
        raise ValueError("bad lockfile shape")
    check_sig(vk, digest(lock), sig, "lockfile")
    return len(lock.get("tools", []))


def main(argv):
    if len(argv) != 4 or argv[1] not in ("verify", "verify-lock"):
        print("usage: verify_mcp3.py verify session.mcp3r KEY\n"
              "       verify_mcp3.py verify-lock mcp3.lock KEY\n"
              "KEY = issuer public key (SPKI PEM file contents or raw base64url)")
        return 2
    try:
        if argv[1] == "verify":
            n = verify_session(argv[2], argv[3])
            print("OK: %d receipts, chain intact, merkle root matches, seal valid" % n)
        else:
            n = verify_lock(argv[2], argv[3])
            print("OK: lockfile signature valid, %d tools pinned" % n)
        return 0
    except (ValueError, KeyError, json.JSONDecodeError) as e:
        print("FAIL: %s" % e)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
