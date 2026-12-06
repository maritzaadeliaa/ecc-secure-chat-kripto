# Protokol Handshake

```mermaid
sequenceDiagram
    participant A as Alice (initiator)
    participant B as Bob (responder)
    A->>B: eph_A || Sign_A("I" || eph_A)
    Note over B: verifikasi Sign_A, hitung X25519(eph_B, eph_A)
    B->>A: eph_B || Sign_B("R" || eph_B || eph_A)
    Note over A: verifikasi Sign_B, hitung X25519(eph_A, eph_B)
    Note over A,B: HKDF(shared, salt=eph_A||eph_B) -> k_i2r, k_r2i
    A->>B: AES-GCM(k_i2r, counter, pesan)
    B->>A: AES-GCM(k_r2i, counter, pesan)
```

## Threat model
| Ancaman | Mitigasi | Bukti |
|---|---|---|
| MITM saat key exchange | Signature Ed25519 pada ephemeral key | test_handshake, mitm_demo.py |
| Ciphertext diubah | Tag AES-GCM | test_tamper |
| Replay / reorder | Counter nonce | test_tamper |
| Nonce reuse ECDSA | Ed25519 deterministik di protokol | ecdsa_nonce_reuse.py |
| Kebocoran key identitas di masa depan | Ephemeral key (forward secrecy) | desain |
| Small-order point | exchange() menolak hasil all-zero | library |

## Batasan
- msg1 bisa diputar ulang (tidak terikat sesi), tetapi penyerang tidak bisa membaca atau mengirim pesan
- Tidak ada PKI, key identitas dipertukarkan manual
- Metadata (ukuran pesan, waktu) tidak disembunyikan