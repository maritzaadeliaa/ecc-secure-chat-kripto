# ecc-secure-chat-kripto# ecc-secure-chat

## Anggota Kelompok

| No | Nama | NRP |
|----|------|-----|
| 1 | Dimas Muhammad Putra | 5027241046 |
| 2 | Maritza Adelia Sucipto | 5027241111 |
| 3 | Adinda Cahya Pramesti | 5027241117 |

**Mata Kuliah:** Kriptografi
**Departemen:** Teknologi Informasi, Institut Teknologi Sepuluh Nopember (ITS)
Chat dan transfer file aman berbasis ECC, dengan simulasi serangan.
Final Project Kriptografi, Teknologi Informasi ITS.

## Fitur
- Handshake: X25519 (ECDH) ephemeral + tanda tangan Ed25519 (EdDSA) + HKDF-SHA256
- Enkripsi: AES-256-GCM, kunci per arah, counter nonce, anti-replay
- Chat dan transfer file lewat TCP
- `src/toy_ecc.py`: ECDH dan ECDSA P-256 implementasi sendiri (edukasi), divalidasi silang dengan library
- Simulasi serangan: ECDSA nonce reuse dan MITM

## Instalasi
    python -m venv venv
    venv\Scripts\activate
    pip install -r requirements.txt

## Menjalankan chat
    python -c "from src.keys import generate_identity as g; g('alice'); g('bob')"
    python -m src.server --key keys/bob.key --peer keys/alice.pub
    python -m src.client --key keys/alice.key --peer keys/bob.pub

Perintah di chat: ketik pesan, `/send <path>` kirim file, `/quit` keluar.

## Demo serangan dan benchmark
    python attacks/ecdsa_nonce_reuse.py
    python attacks/mitm_demo.py
    python benchmarks/bench.py

## Tes
    python -m pytest -v

## Struktur
    src/         implementasi (toy_ecc, keys, crypto, handshake, net, server, client)
    attacks/     simulasi serangan
    tests/       unit test
    benchmarks/  pengukuran kinerja
    docs/        diagram dan bahan laporan

## Batasan
Proyek edukasi, belum diaudit. Public key identitas harus ditukar lewat jalur tepercaya
(tidak ada PKI). Private key disimpan tanpa passphrase. `toy_ecc.py` tidak constant-time.

## Anggota
- (nama, NRP)
