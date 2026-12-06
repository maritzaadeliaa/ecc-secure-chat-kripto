# attacks/ecdsa_nonce_reuse.py
# Demo: pemulihan private key ECDSA dari nonce yang dipakai ulang.

import sys, os, hashlib, secrets
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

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

def recover_private_key(curve, h1, sig1, h2, sig2):
    (r1, s1), (r2, s2) = sig1, sig2
    assert r1 == r2, "r berbeda -> nonce tidak dipakai ulang"
    n = curve.n
    k = (h1 - h2) * pow(s1 - s2, -1, n) % n
    d = (s1 * k - h1) * pow(r1, -1, n) % n
    return k, d

def main():
    print("=== Demo ECDSA Nonce Reuse ===")
    d, Q = P256.keygen()
    print(f"[Korban] private key asli : {hex(d)}")

    m1, m2 = b"Transfer Rp100.000 ke Alice", b"Transfer Rp5.000.000 ke Mallory"
    k_sama = secrets.randbelow(P256.n - 1) + 1     # KESALAHAN: k dipakai ulang
    sig1 = P256.sign(d, h(m1), k=k_sama)
    sig2 = P256.sign(d, h(m2), k=k_sama)
    print(f"[Publik] r1 = {hex(sig1[0])[:20]}...")
    print(f"[Publik] r2 = {hex(sig2[0])[:20]}...  (r sama -> tanda nonce reuse)")

    k_rec, d_rec = recover_private_key(P256, h(m1), sig1, h(m2), sig2)
    print(f"[Penyerang] private key hasil pulihan: {hex(d_rec)}")
    print("BERHASIL: key identik" if d_rec == d else "GAGAL")

    # Bukti: penyerang bisa memalsukan tanda tangan
    forged_msg = b"Transfer Rp999.999.999 ke Mallory"
    forged = P256.sign(d_rec, h(forged_msg))
    print("Signature palsu diterima verifier:", P256.verify(Q, h(forged_msg), forged))

    # Kontrol: nonce acak berbeda -> r berbeda, serangan tidak berlaku
    sa = P256.sign(d, h(m1)); sb = P256.sign(d, h(m2))
    print("Kontrol (k acak) r sama?", sa[0] == sb[0])

if __name__ == "__main__":
    main()