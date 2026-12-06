# src/keys.py
# Identity key Ed25519 (EdDSA): dipakai untuk menandatangani handshake.

import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def generate_identity(name: str, directory: str = "keys"):
    """Buat key pair identitas, simpan ke keys/<name>.key dan keys/<name>.pub."""
    os.makedirs(directory, exist_ok=True)
    priv = Ed25519PrivateKey.generate()

    with open(os.path.join(directory, f"{name}.key"), "wb") as f:
        f.write(priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),   # demo; produksi: pakai passphrase
        ))
    with open(os.path.join(directory, f"{name}.pub"), "wb") as f:
        f.write(priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
    return priv, priv.public_key()


def load_private(path: str) -> Ed25519PrivateKey:
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public(path: str) -> Ed25519PublicKey:
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())