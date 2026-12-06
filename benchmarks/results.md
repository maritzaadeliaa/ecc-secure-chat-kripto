| Operasi | Waktu (ms) |
|---|---|
| ECDH  toy P-256 (python murni) | 5.3116 |
| ECDH  P-256 (cryptography) | 0.0428 |
| ECDH  X25519 (cryptography) | 0.0266 |
| Sign  toy ECDSA P-256 | 5.5367 |
| Sign  ECDSA P-256 (cryptography) | 0.0224 |
| Sign  Ed25519 (cryptography) | 0.0313 |
| Verify toy ECDSA P-256 | 10.3607 |
| Verify ECDSA P-256 (cryptography) | 0.0678 |
| Verify Ed25519 (cryptography) | 0.0821 |
