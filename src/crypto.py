# src/crypto.py
# AES-256-GCM dengan counter nonce + deteksi replay/reorder.

import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class ReplayError(Exception):
    """Counter pesan tidak sesuai urutan yang diharapkan."""


class SecureChannel:
    def __init__(self, send_key: bytes, recv_key: bytes):
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self._send_ctr = 0
        self._recv_ctr = 0

    @staticmethod
    def _nonce(header: bytes) -> bytes:
        return b"\x00" * 4 + header          # 12 byte: 4 nol + counter 8 byte

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        header = struct.pack(">Q", self._send_ctr)
        self._send_ctr += 1
        ct = self._send.encrypt(self._nonce(header), plaintext, header + aad)
        return header + ct

    def decrypt(self, data: bytes, aad: bytes = b"") -> bytes:
        if len(data) < 8 + 16:
            raise ValueError("pesan terlalu pendek")
        header, ct = data[:8], data[8:]
        if struct.unpack(">Q", header)[0] != self._recv_ctr:
            raise ReplayError("counter tidak sesuai (replay/reorder)")
        pt = self._recv.decrypt(self._nonce(header), ct, header + aad)  # InvalidTag jika diubah
        self._recv_ctr += 1                  # naik hanya jika autentikasi lolos
        return pt