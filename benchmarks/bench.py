# benchmarks/bench.py
import os
import sys
import time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from src.toy_ecc import P256

MSG = b"benchmark message"
H = int.from_bytes(hashlib.sha256(MSG).digest(), "big")


def bench(fn, n):
    fn()                                   # warm-up
    t = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - t) / n * 1000   # ms per operasi


def main():
    N_LIB, N_TOY = 300, 10

    # ECDH
    da, Qa = P256.keygen(); db, Qb = P256.keygen()
    la = ec.generate_private_key(ec.SECP256R1())
    lb_pub = ec.generate_private_key(ec.SECP256R1()).public_key()
    xa, xb_pub = X25519PrivateKey.generate(), X25519PrivateKey.generate().public_key()

    # Signature
    d, Q = P256.keygen()
    sig_toy = P256.sign(d, H)
    lk = ec.generate_private_key(ec.SECP256R1())
    sig_lib = lk.sign(MSG, ec.ECDSA(hashes.SHA256()))
    ek = Ed25519PrivateKey.generate()
    sig_ed = ek.sign(MSG)
    ed_pub = ek.public_key()

    rows = [
        ("ECDH  toy P-256 (python murni)", bench(lambda: P256.ecdh(da, Qb), N_TOY)),
        ("ECDH  P-256 (cryptography)",     bench(lambda: la.exchange(ec.ECDH(), lb_pub), N_LIB)),
        ("ECDH  X25519 (cryptography)",    bench(lambda: xa.exchange(xb_pub), N_LIB)),
        ("Sign  toy ECDSA P-256",          bench(lambda: P256.sign(d, H), N_TOY)),
        ("Sign  ECDSA P-256 (cryptography)", bench(lambda: lk.sign(MSG, ec.ECDSA(hashes.SHA256())), N_LIB)),
        ("Sign  Ed25519 (cryptography)",   bench(lambda: ek.sign(MSG), N_LIB)),
        ("Verify toy ECDSA P-256",         bench(lambda: P256.verify(Q, H, sig_toy), N_TOY)),
        ("Verify ECDSA P-256 (cryptography)", bench(lambda: lk.public_key().verify(sig_lib, MSG, ec.ECDSA(hashes.SHA256())), N_LIB)),
        ("Verify Ed25519 (cryptography)",  bench(lambda: ed_pub.verify(sig_ed, MSG), N_LIB)),
    ]

    lines = ["| Operasi | Waktu (ms) |", "|---|---|"]
    lines += [f"| {name} | {ms:.4f} |" for name, ms in rows]
    out = "\n".join(lines)
    print(out)

    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(out + "\n")
    print(f"\nTersimpan di {path}")


if __name__ == "__main__":
    main()