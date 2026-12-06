import hashlib
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from attacks.ecdsa_nonce_reuse import recover_private_key
from src.toy_ecc import Curve

P256 = Curve(
    p=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
    a=-3,
    b=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
    G=(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
       0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5),
    n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
)


def h(m: bytes) -> int:
    return int.from_bytes(hashlib.sha256(m).digest(), "big")


# ---------- Tes aritmetika kurva dasar ----------

def test_generator_on_curve():
    assert P256.is_on_curve(P256.G)


def test_order():
    assert P256.mul(P256.n, P256.G) is None   # n*G = O


def test_ecdh_agreement():
    da, Qa = P256.keygen()
    db, Qb = P256.keygen()
    assert P256.ecdh(da, Qb) == P256.ecdh(db, Qa)


def test_ecdsa_sign_verify():
    d, Q = P256.keygen()
    sig = P256.sign(d, h(b"halo"))
    assert P256.verify(Q, h(b"halo"), sig)
    assert not P256.verify(Q, h(b"halo!"), sig)


# ---------- Validasi silang dengan library cryptography ----------

def test_public_key_matches_library():
    d, Q = P256.keygen()
    lib_key = ec.derive_private_key(d, ec.SECP256R1())
    nums = lib_key.public_key().public_numbers()
    assert (nums.x, nums.y) == Q


def test_ecdh_matches_library():
    da, Qa = P256.keygen()
    db, Qb = P256.keygen()
    lib_a = ec.derive_private_key(da, ec.SECP256R1())
    lib_b_pub = ec.derive_private_key(db, ec.SECP256R1()).public_key()
    assert lib_a.exchange(ec.ECDH(), lib_b_pub) == \
        P256.ecdh(da, Qb).to_bytes(32, "big")


def test_my_signature_verified_by_library():
    d, Q = P256.keygen()
    msg = b"halo ecc"
    r, s = P256.sign(d, h(msg))
    pub = ec.EllipticCurvePublicNumbers(Q[0], Q[1], ec.SECP256R1()).public_key()
    # kalau tidak valid, verify() melempar InvalidSignature -> tes gagal
    pub.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))


def test_library_signature_verified_by_me():
    d, Q = P256.keygen()
    msg = b"halo ecc"
    lib_key = ec.derive_private_key(d, ec.SECP256R1())
    der = lib_key.sign(msg, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    assert P256.verify(Q, h(msg), (r, s))


# ---------- Tes serangan ----------

def test_nonce_reuse_recovers_key():
    d, Q = P256.keygen()
    k = secrets.randbelow(P256.n - 1) + 1
    m1, m2 = b"pesan satu", b"pesan dua"
    s1 = P256.sign(d, h(m1), k=k)
    s2 = P256.sign(d, h(m2), k=k)
    _, d_rec = recover_private_key(P256, h(m1), s1, h(m2), s2)
    assert d_rec == d