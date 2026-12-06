import os
import pytest
from src.crypto import SecureChannel, ReplayError


def make_pair():
    k1, k2 = os.urandom(32), os.urandom(32)
    return SecureChannel(k1, k2), SecureChannel(k2, k1)


def test_roundtrip_both_directions():
    a, b = make_pair()
    assert b.decrypt(a.encrypt(b"halo bob")) == b"halo bob"
    assert a.decrypt(b.encrypt(b"halo alice")) == b"halo alice"


def test_ciphertext_differs_each_message():
    a, _ = make_pair()
    assert a.encrypt(b"sama") != a.encrypt(b"sama")   # counter nonce berbeda