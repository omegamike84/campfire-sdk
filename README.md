# Campfire SDK (`campfire-sdk`)

Open-source (`Apache-2.0`) end-to-end encrypted **Client & Bot SDK** for [Campfire](https://github.com/campfire-chat/campfire) in **Python 3.12+** and **TypeScript (Node 24+)**, verified 100% byte-for-byte against `vectors/pqc_v1_vectors.json`.

See [docs/SDK_USER_GUIDE.md](./docs/SDK_USER_GUIDE.md) for the full user guide, or jump straight into the examples below.

## Cryptographic Suite (`mlkem768-mldsa65-aes256gcm-v1`)

- **Hybrid KEM:** `X25519 + ML-KEM-768` (FIPS 203) combined with `HKDF-SHA384`
- **Hybrid Signatures:** `Ed25519 + ML-DSA-65` (FIPS 204, pure mode, empty context)
- **Symmetric AEAD:** `AES-256-GCM` with per-object `HKDF-SHA384` keys and canonical domain-separated AADs
- **Password / Recovery KDF:** `Argon2id` (`64 MiB`, `t=3`, `p=4`) + `HKDF-SHA384`
- **Media Key Derivation:** 256-bit LiveKit SFrame `MEK` via `HKDF-SHA384`
- **Transport:** First-frame WebSocket auth (`{"type":"auth","token":"..."}` — query-string tokens strictly rejected)

## Layout

| Path | Description |
| :--- | :--- |
| `vectors/pqc_v1_vectors.json` | Canonical CampfireCrypto v1 cross-language test vectors |
| `python/` | `campfire-sdk` Python package (`CampfireCrypto`, `CampfireClient`, `CampfireBot`, `campfire-sdk` CLI) |
| `ts/` | `@campfire/sdk` zero-runtime-dependency TypeScript package (Node 24+ native OpenSSL/fetch/WebSocket) |
| `examples/python/` | Reference **Tabletop Dice Roller** & **Scheduled Reminders** bots (Python) |
| `examples/ts/` | Reference **Tabletop Dice Roller** & **Scheduled Reminders** bots (TypeScript) |

## Quick Verification

```bash
# Python
PYTHONPATH=python/src python -m pytest -q python/tests
ruff check python examples/python

# TypeScript (Node 24+)
cd ts && node --test test/*.test.ts
```

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
