# src/toy_ecc.py
# Implementasi edukasi: JANGAN dipakai untuk produksi.

import secrets


class Curve:
    def __init__(self, p, a, b, G, n):
        self.p, self.a, self.b = p, a, b
        self.G = G          # base point (x, y)
        self.n = n          # order dari G

    def is_on_curve(self, P):
        if P is None:
            return True     # None = titik di tak hingga (O)
        x, y = P
        return (y * y - (x**3 + self.a * x + self.b)) % self.p == 0

    def add(self, P, Q):
        if P is None: return Q
        if Q is None: return P
        x1, y1 = P
        x2, y2 = Q
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None     # P + (-P) = O
        if P == Q:
            lam = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p) % self.p
        else:
            lam = (y2 - y1) * pow(x2 - x1, -1, self.p) % self.p
        x3 = (lam * lam - x1 - x2) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def mul(self, k, P):
        """Double-and-add: hitung k*P."""
        result = None
        addend = P
        while k > 0:
            if k & 1:
                result = self.add(result, addend)
            addend = self.add(addend, addend)
            k >>= 1
        return result

    def keygen(self):
        d = secrets.randbelow(self.n - 1) + 1
        return d, self.mul(d, self.G)

    def ecdh(self, d_a, Q_b):
        return self.mul(d_a, Q_b)[0]    # x-coordinate = shared secret

    def sign(self, d, msg_hash, k=None):
        """ECDSA sign. msg_hash: integer hasil hash pesan.
        k boleh diisi manual (untuk demo nonce reuse)."""
        while True:
            k_use = secrets.randbelow(self.n - 1) + 1 if k is None else k
            R = self.mul(k_use, self.G)
            r = R[0] % self.n
            if r == 0:
                if k is not None: raise ValueError("k buruk")
                continue
            s = pow(k_use, -1, self.n) * (msg_hash + r * d) % self.n
            if s == 0:
                if k is not None: raise ValueError("k buruk")
                continue
            return (r, s)

    def verify(self, Q, msg_hash, sig):
        r, s = sig
        if not (1 <= r < self.n and 1 <= s < self.n):
            return False
        w = pow(s, -1, self.n)
        u1 = msg_hash * w % self.n
        u2 = r * w % self.n
        P = self.add(self.mul(u1, self.G), self.mul(u2, Q))
        return P is not None and P[0] % self.n == r

P256 = Curve(
    p=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
    a=-3,
    b=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
    G=(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
    0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5),
    n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,   
)