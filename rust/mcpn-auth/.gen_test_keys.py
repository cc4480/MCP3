
import base64
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives import serialization

def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

# EC P-256
ec_key = ec.generate_private_key(ec.SECP256R1())
ec_pem = ec_key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
).decode()
nums = ec_key.public_key().public_numbers()
X = b64u(nums.x.to_bytes(32, "big"))
Y = b64u(nums.y.to_bytes(32, "big"))

# RSA 2048
r_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
r_pem = r_key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
).decode()
rn = r_key.public_key().public_numbers()
N = b64u(rn.n.to_bytes((rn.n.bit_length() + 7) // 8, "big"))
E = b64u(rn.e.to_bytes((rn.e.bit_length() + 7) // 8, "big"))

print("=== EC PEM ===")
print(ec_pem)
print("X =", X, "len", len(base64.urlsafe_b64decode(X + "=" * (-len(X) % 4))))
print("Y =", Y)
print("=== RSA PEM ===")
print(r_pem)
print("N =", N)
print("E =", E)
