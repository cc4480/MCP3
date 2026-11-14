"""Cross-language golden vector: Python must reproduce the exact canonical
bytes, hash, and signature that mcpn-runtime's golden_vector_pinned_bytes
test pins in Rust. If this fails, the wire format drifted between languages.
"""
import base64
import hashlib
import json
import sys

GOLDEN_SEED_HEX = "6d6370332d676f6c64656e2d766563746f722d736565642d3030303030303031"
GOLDEN_BYTES = '{"act":["user:alice"],"args_hash":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","cid":"golden","decision":"allow","policy_version":"1","prev_hash":"GENESIS","result_hash":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","tool":"search","ts_ms":1700000000000,"v":"execution.receipt.v1"}'
GOLDEN_HASH = "sha256:4340dc7c4bb4d41e149c99ce3d1c8cc2f399207fa9b8e4c1382e25a345cc7be8"
GOLDEN_SIG = "bUNBvsNCBI6xo_Y9mdbSbzNiDR6prnrxT6squDDMf_OTNOyD2oJn2NG1tQH5uh-uTkUM0sBoNMeWfNZlJ1XFCQ"

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def main():
    fields = json.loads(GOLDEN_BYTES)
    assert set(fields) == {"act", "args_hash", "cid", "decision", "policy_version",
                           "prev_hash", "result_hash", "tool", "ts_ms", "v"}, "field set"
    canon = json.dumps(fields, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False).encode()
    assert canon.decode() == GOLDEN_BYTES, "canonical bytes mismatch"
    digest = hashlib.sha256(canon).digest()
    assert "sha256:" + digest.hex() == GOLDEN_HASH, "hash mismatch"
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(GOLDEN_SEED_HEX))
    assert b64u(sk.sign(digest)) == GOLDEN_SIG, "signature mismatch"
    # And it verifies through the real verifier path.
    import os
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from verify_mcp3 import verify_receipt, load_key
    pub_raw = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    vk = load_key(b64u(pub_raw))
    receipt = dict(fields)
    receipt["hash"] = GOLDEN_HASH
    receipt["sig"] = GOLDEN_SIG
    verify_receipt(receipt, vk)
    print("golden vector OK: bytes + hash + signature reproduce in Python")


if __name__ == "__main__":
    main()
