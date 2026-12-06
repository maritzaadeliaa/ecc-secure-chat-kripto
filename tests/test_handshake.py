import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from src.handshake import initiator_start, responder_respond, initiator_finish


def run_handshake():
    alice, bob = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    eph, msg1 = initiator_start(alice)
    bob_ch, msg2 = responder_respond(bob, alice.public_key(), msg1)
    alice_ch = initiator_finish(eph, bob.public_key(), msg1, msg2)
    return alice, bob, alice_ch, bob_ch


def test_handshake_and_chat():
    _, _, a, b = run_handshake()
    assert b.decrypt(a.encrypt(b"halo")) == b"halo"
    assert a.decrypt(b.encrypt(b"balas")) == b"balas"


def test_unknown_initiator_rejected():
    alice, bob = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    mallory = Ed25519PrivateKey.generate()
    _, msg1 = initiator_start(mallory)               # Mallory menyamar
    with pytest.raises(InvalidSignature):
        responder_respond(bob, alice.public_key(), msg1)


def test_mitm_swapping_ephemeral_key_detected():
    alice, bob = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    _, msg1 = initiator_start(alice)
    _, evil = initiator_start(Ed25519PrivateKey.generate())
    forged = evil[:32] + msg1[32:]                   # tukar eph key, signature lama
    with pytest.raises(InvalidSignature):
        responder_respond(bob, alice.public_key(), forged)


def test_forged_responder_rejected():
    alice, bob = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    mallory = Ed25519PrivateKey.generate()
    eph, msg1 = initiator_start(alice)
    _, msg2 = responder_respond(mallory, alice.public_key(), msg1)
    with pytest.raises(InvalidSignature):
        initiator_finish(eph, bob.public_key(), msg1, msg2)