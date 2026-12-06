import os
import pytest
from cryptography.exceptions import InvalidTag
from src.crypto import SecureChannel, ReplayError


def make_pair():
    k1, k2 = os.urandom(32), os.urandom(32)
    return SecureChannel(k1, k2), SecureChannel(k2, k1)


def test_flipped_ciphertext_rejected():
    a, b = make_pair()
    data = bytearray(a.encrypt(b"transfer 100"))
    data[12] ^= 0x01
    with pytest.raises(InvalidTag):
        b.decrypt(bytes(data))


def test_replay_rejected():
    a, b = make_pair()
    msg = a.encrypt(b"sekali saja")
    b.decrypt(msg)
    with pytest.raises(ReplayError):
        b.decrypt(msg)


def test_reorder_rejected():
    a, b = make_pair()
    m0, m1 = a.encrypt(b"satu"), a.encrypt(b"dua")
    with pytest.raises(ReplayError):
        b.decrypt(m1)


def test_wrong_aad_rejected():
    a, b = make_pair()
    msg = a.encrypt(b"data", aad=b"file:a.txt")
    with pytest.raises(InvalidTag):
        b.decrypt(msg, aad=b"file:b.txt")