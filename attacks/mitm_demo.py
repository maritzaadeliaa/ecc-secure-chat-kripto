# attacks/mitm_demo.py
# Demo MITM: X25519 polos (berhasil diserang) vs handshake bertanda tangan (gagal).
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.handshake import initiator_start, responder_respond, initiator_finish


def raw(pub):
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def kdf(shared: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"naive-dh").derive(shared)


def enc(key, pt):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, pt, None)


def dec(key, data):
    return AESGCM(key).decrypt(data[:12], data[12:], None)


def part_a_unauthenticated():
    print("=== A. X25519 TANPA signature ===")
    alice, bob = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    m_a, m_b = X25519PrivateKey.generate(), X25519PrivateKey.generate()  # Mallory

    # Mallory mencegat public key dan menukarnya dengan miliknya
    to_bob_pub = m_b.public_key()      # Bob mengira ini milik Alice
    to_alice_pub = m_a.public_key()    # Alice mengira ini milik Bob

    k_alice = kdf(alice.exchange(to_alice_pub))
    k_bob = kdf(bob.exchange(to_bob_pub))
    k_m_alice = kdf(m_a.exchange(alice.public_key()))
    k_m_bob = kdf(m_b.exchange(bob.public_key()))

    ct = enc(k_alice, b"PIN ATM saya: 123456")
    stolen = dec(k_m_alice, ct)
    print("[Mallory] membaca pesan Alice :", stolen.decode())
    tampered = stolen.replace(b"123456", b"000000")
    print("[Bob] menerima                :", dec(k_bob, enc(k_m_bob, tampered)).decode())
    print("-> Tidak ada error di sisi Alice maupun Bob. SERANGAN BERHASIL.\n")


def part_b_authenticated():
    print("=== B. Handshake X25519 + Ed25519 (protokol kita) ===")
    alice_id, bob_id = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    mallory_id = Ed25519PrivateKey.generate()

    # B1: Mallory mengganti ephemeral key Alice, signature lama ikut dipakai
    _, msg1 = initiator_start(alice_id)
    _, evil = initiator_start(mallory_id)
    forged_msg1 = evil[:32] + msg1[32:]
    try:
        responder_respond(bob_id, alice_id.public_key(), forged_msg1)
        print("B1: GAGAL DICEGAH (seharusnya tidak terjadi)")
    except InvalidSignature:
        print("B1: Bob menolak msg1 hasil modifikasi  -> InvalidSignature")

    # B2: Mallory menyamar jadi Alice dengan identity key sendiri
    _, msg1_m = initiator_start(mallory_id)
    try:
        responder_respond(bob_id, alice_id.public_key(), msg1_m)
        print("B2: GAGAL DICEGAH (seharusnya tidak terjadi)")
    except InvalidSignature:
        print("B2: Bob menolak Mallory (bukan Alice) -> InvalidSignature")

    # B3: Mallory menyamar jadi Bob ke Alice
    eph, msg1 = initiator_start(alice_id)
    _, msg2_m = responder_respond(mallory_id, alice_id.public_key(), msg1)
    try:
        initiator_finish(eph, bob_id.public_key(), msg1, msg2_m)
        print("B3: GAGAL DICEGAH (seharusnya tidak terjadi)")
    except InvalidSignature:
        print("B3: Alice menolak Mallory (bukan Bob) -> InvalidSignature")
    print("-> SERANGAN GAGAL: tanpa private key identitas, Mallory tidak bisa menyamar.")


if __name__ == "__main__":
    part_a_unauthenticated()
    part_b_authenticated()