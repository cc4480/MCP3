"""Generate fixtures/py-vectors.json: canonical-JSON vectors computed by the
PYTHON implementation (the same rule as verify_mcp3.py: sort_keys=True,
separators=(",", ":"), ensure_ascii=False, UTF-8), for the TypeScript tests to
reproduce byte for byte.

Each case gives the INPUT text exactly as a file might hold it (any key order,
whitespace, \\u escapes), the canonical string Python produces from it, its
SHA-256 and an Ed25519 signature over that digest with the golden seed.
Run: python scripts/gen-py-vectors.py   (needs `cryptography`)
"""
import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "fixtures", "py-vectors.json")
GOLDEN_SEED = b"mcp3-golden-vector-seed-00000001"

CASES = {
    "non-ascii": '{"v":"execution.receipt.v1","tool":"日本語-café","cid":"ünï-caller","note":"emoji \\ud83d\\ude00 and \\u00e9","ts_ms":1}',
    "astral-key-order": '{"\\ud83d\\ude00":2,"z":3,"\\uff5e":1,"é":4,"a":0}',
    "control-and-escapes": '{"s":"\\u0001\\b\\t\\n\\f\\r\\"\\\\\\/ \\u007f \\u2028 \\u2029 \\u001f end"}',
    "nested-and-order": '{ "b" : [ {"z":1,"a":[3,2,1]} , {} , [] ] , "a" : { "y" : null , "x" : true , "w" : false } }',
    "integers": '{"max_u64":18446744073709551615,"min_i64":-9223372036854775808,"zero":0,"neg":-1,"big53":9007199254740993}',
    "empty-and-whitespace": ' \t\r\n{ "k" : "" } \n',
    "proto-key": '{"__proto__":1,"constructor":2,"a":3}',
}


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def main():
    sk = Ed25519PrivateKey.from_private_bytes(GOLDEN_SEED)
    out = []
    for name, text in CASES.items():
        canon = canonical(json.loads(text))
        digest = hashlib.sha256(canon).digest()
        out.append({
            "name": name,
            "input": text,
            "canonical": canon.decode("utf-8"),
            "sha256": digest.hex(),
            "sig": b64u(sk.sign(digest)),
        })
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"seed_utf8": GOLDEN_SEED.decode(), "cases": out}, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print("wrote", os.path.normpath(OUT), len(out), "cases")


if __name__ == "__main__":
    main()
