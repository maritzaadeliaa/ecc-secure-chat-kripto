# ecc-secure-chat

Chat dan transfer file aman berbasis Elliptic Curve Cryptography (ECC), dilengkapi simulasi serangan.

**Final Project Kriptografi**, Departemen Teknologi Informasi, Institut Teknologi Sepuluh Nopember (ITS).

## Anggota Kelompok

| No | Nama | NRP |
|----|------|-----|
| 1 | Dimas Muhammad Putra | 5027241046 |
| 2 | Maritza Adelia Sucipto | 5027241111 |
| 3 | Adinda Cahya Pramesti | 5027241117 |

## Fitur

- **Handshake:** X25519 (ECDH) ephemeral + tanda tangan Ed25519 (EdDSA) + HKDF-SHA256
- **Enkripsi:** AES-256-GCM, kunci terpisah per arah, counter nonce, deteksi replay dan reorder
- **Chat dua arah dan transfer file** lewat TCP
- **`src/toy_ecc.py`:** ECDH dan ECDSA pada P-256 buatan sendiri (edukasi), divalidasi silang dengan library `cryptography`
- **Simulasi serangan:** ECDSA nonce reuse dan Man-in-the-Middle (MITM)
- **Pengujian:** 19 unit test dan benchmark kinerja

## Alur Protokol

```
Alice (client)                              Bob (server)
  eph_A || Sign_A("I" || eph_A)      --->   verifikasi Sign_A
                                            hitung X25519(eph_B, eph_A)
  verifikasi Sign_B                  <---   eph_B || Sign_B("R" || eph_B || eph_A)
  hitung X25519(eph_A, eph_B)
  HKDF(shared, salt = eph_A || eph_B) -> k_client_ke_server, k_server_ke_client
  AES-256-GCM(counter, pesan)        <-->   AES-256-GCM(counter, pesan)
```

Detail diagram dan threat model ada di `docs/protocol.md`.

## Prasyarat

- Python 3.10 atau lebih baru
- Git
- Windows PowerShell (perintah di bawah memakai sintaks Windows; di Linux/macOS ganti `venv\Scripts\activate` dengan `source venv/bin/activate`)

## Langkah 1: Instalasi

```powershell
git clone <url-repo-ini>
cd ecc-secure-chat-kripto
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
```

Jika muncul error *running scripts is disabled*, jalankan sekali:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

## Langkah 2: Cek lingkungan

```powershell
python check_env.py
```

Harus tampil `ECDH OK`.

## Langkah 3: Jalankan pengujian

```powershell
python -m pytest -v
```

Hasil yang diharapkan: `19 passed`.

## Langkah 4: Buat identity key

Private key tidak disimpan di repo (diabaikan oleh `.gitignore`), jadi setiap orang membuat sendiri. Jalankan **sekali** dari root repo:

```powershell
python -c "from src.keys import generate_identity as g; g('alice'); g('bob'); g('mallory')"
```

File yang terbentuk di folder `keys/`: `alice.key`, `alice.pub`, `bob.key`, `bob.pub`, `mallory.key`, `mallory.pub`.

> Jangan menjalankan perintah ini lagi di tengah pengujian, karena key lama akan tertimpa dan pasangan key server dan client tidak cocok lagi.

## Langkah 5: Jalankan chat

Buka **dua terminal** di root repo, aktifkan venv di keduanya. Selalu jalankan **server dulu**.

**Terminal 1 (server, Bob):**

```powershell
python -m src.server --key keys/bob.key --peer keys/alice.pub
```

**Terminal 2 (client, Alice):**

```powershell
python -m src.client --key keys/alice.key --peer keys/bob.pub
```

Setelah muncul `Terhubung & terenkripsi`, perintah yang tersedia di prompt `> `:

| Perintah | Fungsi |
|----------|--------|
| teks biasa + Enter | kirim pesan |
| `/send <path>` | kirim file (contoh: `/send tes.txt`) |
| `/quit` | keluar |

File yang diterima tersimpan di `received_server/` (jika diterima server) atau `received_client/` (jika diterima client).

Opsi tambahan: `--host` dan `--port` (default `127.0.0.1:5000`).

## Langkah 6: Uji transfer file

1. Buat file uji: `"halo ecc" | Set-Content tes.txt`
2. Di client ketik `/send tes.txt`
3. Di server muncul `file diterima -> received_server\tes.txt`
4. Di PowerShell terpisah (bukan di prompt chat), bandingkan hash:

```powershell
Get-FileHash tes.txt, received_server\tes.txt
```

Nilai `Hash` yang sama menandakan file utuh.

## Langkah 7: Uji penolakan identitas palsu (Mallory)

Jalankan server seperti biasa (yang mempercayai Alice), lalu hubungkan client dengan key Mallory:

```powershell
python -m src.server --key keys/bob.key --peer keys/alice.pub
python -m src.client --key keys/mallory.key --peer keys/bob.pub
```

Hasil yang diharapkan:
- Server: `[!] Handshake DITOLAK: InvalidSignature`
- Client: `[!] Handshake GAGAL: ...`

## Langkah 8: Demo serangan

```powershell
python attacks/ecdsa_nonce_reuse.py
python attacks/mitm_demo.py
```

- **`ecdsa_nonce_reuse.py`:** dua signature ECDSA dengan nonce `k` yang sama membuat private key bisa dihitung ulang (`BERHASIL: key identik`), lalu penyerang memalsukan signature. Kontrol dengan `k` acak tidak bisa diserang.
- **`mitm_demo.py`:** bagian A (X25519 tanpa signature) berhasil dimanipulasi Mallory; bagian B (protokol dengan Ed25519) menolak tiga skenario penyamaran dengan `InvalidSignature`.

## Langkah 9: Benchmark

```powershell
python benchmarks/bench.py
```

Hasil ditampilkan sebagai tabel Markdown dan disimpan di `benchmarks/results.md`. Angka bergantung pada mesin yang dipakai.

## Struktur Repo

```
ecc-secure-chat-kripto/
├── src/
│   ├── toy_ecc.py      # ECDH dan ECDSA P-256 buatan sendiri
│   ├── keys.py         # identity key Ed25519
│   ├── handshake.py    # X25519 + Ed25519 + HKDF
│   ├── crypto.py       # AES-256-GCM, counter nonce, anti-replay
│   ├── net.py          # framing TCP, sesi chat dan file
│   ├── server.py
│   └── client.py
├── attacks/
│   ├── ecdsa_nonce_reuse.py
│   └── mitm_demo.py
├── tests/              # 19 unit test (pytest)
├── benchmarks/
│   └── bench.py
├── docs/               # diagram, threat model, bahan laporan
├── requirements.txt
└── README.md
```

## Pemecahan Masalah

| Masalah | Solusi |
|---------|--------|
| `ModuleNotFoundError: src` | Jalankan dari root repo dan pakai `python -m src.server`, bukan `python src/server.py` |
| `ModuleNotFoundError: cryptography` | Aktifkan venv, lalu `python -m pip install -r requirements.txt` |
| `FileNotFoundError: keys/...` | Key belum dibuat, jalankan Langkah 4 |
| `Address already in use` | Server lama masih jalan, tutup terminalnya atau pakai `--port 5001` di server dan client |
| `Handshake DITOLAK` padahal key benar | Key di-generate ulang di tengah jalan; pastikan `--key` dan `--peer` berpasangan (server: `bob.key` + `alice.pub`, client: `alice.key` + `bob.pub`) |
| `type ...` atau `Get-FileHash` muncul sebagai pesan chat | Perintah PowerShell harus diketik di terminal terpisah, bukan di prompt `> ` |

## Batasan

Proyek edukasi dan belum diaudit.
- Public key identitas harus ditukar lewat jalur tepercaya (tidak ada PKI).
- Private key disimpan tanpa passphrase.
- `toy_ecc.py` tidak constant-time dan jauh lebih lambat dari library; hanya untuk belajar.
- Pesan pertama handshake dapat diputar ulang, tetapi penyerang tetap tidak dapat membaca atau mengirim pesan karena tidak memiliki ephemeral key privat.
- Metadata (ukuran dan waktu pesan) tidak disembunyikan.

## Referensi

- RFC 7748: Elliptic Curves for Security (X25519)
- RFC 8032: Edwards-Curve Digital Signature Algorithm (Ed25519)
- RFC 5869: HKDF
- NIST FIPS 186-4: Digital Signature Standard (ECDSA, P-256)
- Dokumentasi library `cryptography`: https://cryptography.io