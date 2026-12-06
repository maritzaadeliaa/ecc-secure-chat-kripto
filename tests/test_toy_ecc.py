import hashlib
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