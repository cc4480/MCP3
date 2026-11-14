"""Generate live-test fixtures for mcp3 verification.

Outputs (all under OUT dir):
  issuer_priv.pem / issuer_pub.pem  Ed25519 issuer keys (SubjectPublicKeyInfo / PKCS8)
  es256.json                        {private_pem, jwks, jwt_valid, jwt_expired, jwt_tampered, oct_jwks}
"""
import base64
import json
import os
import sys
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

OUT = sys.argv[1] if len(sys.argv) > 1 else r"C:\tmp\mcp3\fixtures"
os.makedirs(OUT, exist_ok=True)


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_json(obj) -> str:
    return b64u(json.dumps(obj, separators=(",", ":")).encode())


# --- Ed25519 issuer keys ---
iss_priv = ed25519.Ed25519PrivateKey.generate()
iss_pub = iss_priv.public_key()
open(os.path.join(OUT, "issuer_priv.pem"), "w").write(
    iss_priv.private_bytes(serialization.Encoding.PEM,
                           serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption()).decode())
open(os.path.join(OUT, "issuer_pub.pem"), "w").write(
    iss_pub.public_bytes(serialization.Encoding.PEM,
                         serialization.PublicFormat.SubjectPublicKeyInfo).decode())


def mint(cid, scopes, ttl=300):
    now = time.time()
    seg = b64u_json({"cid": cid, "scopes": scopes, "nbf": now, "exp": now + ttl})
    sig = iss_priv.sign(seg.encode())
    return seg + "." + b64u(sig)


# --- ES256 fixtures ---
ec_priv = ec.generate_private_key(ec.SECP256R1())
numbers = ec_priv.private_numbers().public_numbers
x = b64u(numbers.x.to_bytes(32, "big"))
y = b64u(numbers.y.to_bytes(32, "big"))
ec_pem = ec_priv.private_bytes(serialization.Encoding.PEM,
                               serialization.PrivateFormat.PKCS8,
                               serialization.NoEncryption())
now = int(time.time())
jwks = {"keys": [{"kty": "EC", "crv": "P-256", "kid": "es256-test", "x": x, "y": y}]}


def es256_jwt(payload) -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    header = b64u_json({"alg": "ES256", "kid": "es256-test", "typ": "JWT"})
    body = b64u_json(payload)
    signing_input = (header + "." + body).encode()
    der = ec_priv.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    sig = b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    return header + "." + body + "." + sig


valid_payload = {"sub": "live-tester", "scope": "mcp:tools:invoke",
                 "nbf": now - 60, "exp": now + 3600, "iat": now}
expired_payload = {"sub": "live-tester", "scope": "mcp:tools:invoke",
                   "nbf": now - 7200, "exp": now - 3600, "iat": now - 7200}
jwt_valid = es256_jwt(valid_payload)
jwt_expired = es256_jwt(expired_payload)
jwt_tampered = jwt_valid[:-2] + ("AA" if not jwt_valid.endswith("AA") else "BB")
oct_jwks = {"keys": [{"kty": "oct", "kid": "es256-test",
                      "k": b64u(b"0" * 32)}]}

json.dump({"private_pem": ec_pem.decode(), "jwks": jwks, "jwt_valid": jwt_valid,
           "jwt_expired": jwt_expired, "jwt_tampered": jwt_tampered,
           "oct_jwks": oct_jwks},
          open(os.path.join(OUT, "es256.json"), "w"), indent=2)

# tokens for the live HTTP drive
json.dump({"invoke": mint("live-tester", ["mcp:tools:invoke"]),
           "admin": mint("live-tester", ["mcp:tools:invoke", "mcp:admin"]),
           "expired": mint("live-tester", ["mcp:tools:invoke"], ttl=-10)},
          open(os.path.join(OUT, "tokens.json"), "w"))
print("fixtures written to", OUT)
