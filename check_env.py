from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

a, b = X25519PrivateKey.generate(), X25519PrivateKey.generate()
assert a.exchange(b.public_key()) == b.exchange(a.public_key())
print("ECDH OK")
