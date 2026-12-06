# src/handshake.py
# X25519 ephemeral (ECDH) + tanda tangan Ed25519 (EdDSA) + HKDF-SHA256.

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.crypto import SecureChannel

LABEL = b"ecc-secure-chat v1"
PUB_LEN, SIG_LEN = 32, 64


def _raw(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw,
                            serialization.PublicFormat.Raw)


def _derive(shared: bytes, eph_a: bytes, eph_b: bytes):
    okm = HKDF(
        algorithm=hashes.SHA256(), length=64,
        salt=eph_a + eph_b, info=LABEL + b" keys",
    ).derive(shared)
    return okm[:32], okm[32:]            # (initiator->responder, responder->initiator)


# ---- Langkah 1: initiator ----
def initiator_start(id_priv: Ed25519PrivateKey):
    eph = X25519PrivateKey.generate()
    eph_pub = _raw(eph.public_key())
    sig = id_priv.sign(LABEL + b"I" + eph_pub)
    return eph, eph_pub + sig                          # (state rahasia, msg1)


# ---- Langkah 2: responder ----
def responder_respond(id_priv: Ed25519PrivateKey,
                      initiator_id_pub: Ed25519PublicKey, msg1: bytes):
    eph_a, sig_a = msg1[:PUB_LEN], msg1[PUB_LEN:]
    # Lempar InvalidSignature jika bukan dari initiator yang dipercaya
    initiator_id_pub.verify(sig_a, LABEL + b"I" + eph_a)

    eph = X25519PrivateKey.generate()
    eph_b = _raw(eph.public_key())
    sig_b = id_priv.sign(LABEL + b"R" + eph_b + eph_a)

    # exchange() menolak titik orde kecil (hasil all-zero) dengan ValueError
    shared = eph.exchange(X25519PublicKey.from_public_bytes(eph_a))
    k_i2r, k_r2i = _derive(shared, eph_a, eph_b)
    channel = SecureChannel(send_key=k_r2i, recv_key=k_i2r)
    return channel, eph_b + sig_b                      # (channel, msg2)


# ---- Langkah 3: initiator selesai ----
def initiator_finish(eph: X25519PrivateKey,
                     responder_id_pub: Ed25519PublicKey,
                     msg1: bytes, msg2: bytes):
    eph_a = msg1[:PUB_LEN]
    eph_b, sig_b = msg2[:PUB_LEN], msg2[PUB_LEN:]
    responder_id_pub.verify(sig_b, LABEL + b"R" + eph_b + eph_a)

    shared = eph.exchange(X25519PublicKey.from_public_bytes(eph_b))
    k_i2r, k_r2i = _derive(shared, eph_a, eph_b)
    return SecureChannel(send_key=k_i2r, recv_key=k_r2i)