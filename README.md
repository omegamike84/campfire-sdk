# Campfire SDK (`campfire-sdk`)

Open-source (`Apache-2.0`) end-to-end encrypted **Client, Bot, Federation & Discovery SDK + Room Creator Kit** for [Campfire](https://github.com/omegamike84/campfire-server) in **Python 3.12+** and **TypeScript (Node 24+)**, verified 100% byte-for-byte against `vectors/pqc_v1_vectors.json` and `vectors/p2p_file_v1_vectors.json` (`PROTOCOL.md` v0.12).

See [docs/SDK_USER_GUIDE.md](./docs/SDK_USER_GUIDE.md) for the full user guide, or jump straight into the examples below.

## Cryptographic Suite (`mlkem768-mldsa65-aes256gcm-v1`)

- **Hybrid KEM:** `X25519 + ML-KEM-768` (FIPS 203) combined with `HKDF-SHA384`
- **Hybrid Signatures:** `Ed25519 + ML-DSA-65` (FIPS 204, pure mode, empty context)
- **Symmetric AEAD:** `AES-256-GCM` with per-object `HKDF-SHA384` keys and canonical domain-separated AADs
- **Password / Recovery KDF:** `Argon2id` (`64 MiB`, `t=3`, `p=4`) + `HKDF-SHA384`
- **Media Key Derivation:** 256-bit LiveKit SFrame `MEK` via `HKDF-SHA384`
- **Transport:** First-frame WebSocket auth (`{"type":"auth","token":"..."}` — query-string tokens strictly rejected)

- **Fail-Closed Verification & Vault Alignment:** Enforces Hybrid `Ed25519 + ML-DSA-65` signature verification strictly *before* `HKDF`/`AES-256-GCM` decryption (`require_valid_signature=True` / `requireValidSignature: true` default), aligned `VaultManager` AADs (`campfire-vault-wrap-v1|password`, `campfire-vault-wrap-v1|recovery`, `campfire-device-label-v1|<device_id>`, with `b""` legacy decrypt fallback), encrypted bot device labels, and `server:<base_url>` scoped TOFU pins with batched disk flushes.
- **Scale, Bounded LRU Caches & Live Rotation (Phases 9.1 & 9.6):** Handles live `"cek_envelope_available"` (and `"cek_envelope_created"` alias) WS events with `since_epoch = max_cached_epoch + 1`, chunks `wrap_and_upload_cek` / `wrapAndUploadCek` into `<= 200`-envelope batches with `429 Retry-After` backoff, and enforces `2 MiB` default/external HTTP response caps (`16 MiB` for `/keys`) and `256 KiB` WebSocket frame caps. Includes 1:1 Python/TypeScript bounded LRU caches (`_device_key_cache`: `4096`, `_cek_cache`: `2048`, `_channel_key_fetch_ts`: `2048`, configurable via constructor options), strict positive-int `epoch` validation, monotonic `_cache_eviction_gen` race guards preventing in-flight `get_channel_keys` re-insertion after revocation, and idempotent WS revocation/departure eviction (`handle_ws_cache_event` / `handleWsCacheEvent`) wired into both `listen_ws`/`connectWs` and `CampfireBot.handle_event`/`handleEvent` (never evicting `tofu` pins).
- **Verified Test Totals:** Python **`108/108` pytest** (`19/19` `verify-vectors`, `ruff` clean); TypeScript **`49/49` `node --test`**.
- **Federation, Campsite Discovery & Creator Kit:** Includes PQ Server Card canonical JSON (`canonical_json_compact` / `canonicalJsonCompact`) & verification, isolated Nexus directory queries, Guest Passport helpers, and pure-stdlib `.cfroom` packaging/validation (`creator-kit/cfroom_cli.py`).
- **DM Calling, Federated Attachments & Direct P2P Large-File Transfers (Phase 9.8):** Full Python & TypeScript 1:1 support for E2EE 1:1/Group/Federated DM LiveKit voice/video calling (`ring_dm_call`, `accept_dm_call`, `join_dm_call` with automatic 256-bit `MEK` derivation and strict cross-origin guest-token isolation), local & blind-proxied federated encrypted attachments (`AES-256-GCM` + `SHA-384`), and `campfire-p2p-file-v1` (PQ-signed ephemeral signaling + `CFP2` `64 KiB` streaming chunks + strict monotonic index + `SHA-384` verification + key zeroing).

## Layout

| Path | Description |
| :--- | :--- |
| `vectors/pqc_v1_vectors.json` | Canonical CampfireCrypto v1 cross-language test vectors |
| `vectors/p2p_file_v1_vectors.json` | Canonical `campfire-p2p-file-v1` signaling, `CFP2` chunk & attachment test vectors |
| `python/` | `campfire-sdk` Python package (`CampfireCrypto`, `VaultManager`, `CampfireClient`, `CampfireBot`, `campfire-sdk` CLI) |
| `ts/` | `@campfire/sdk` zero-runtime-dependency TypeScript package (Node 24+ native OpenSSL/fetch/WebSocket) |
| `creator-kit/` | Pure-stdlib `.cfroom` CLI (`cfroom_cli.py`), Blender 4.x marker addon & Tiled 2D room exporter |
| `examples/python/` | Reference **Tabletop Dice Roller**, **Scheduled Reminders** & **Personal BYOK AI Agent** bots (Python) |
| `examples/ts/` | Reference **Tabletop Dice Roller** & **Scheduled Reminders** bots (TypeScript) |
| `docs/SDK_USER_GUIDE.md` | Developer user guide modeled after ASD-STE100 |

## Quick Verification

```bash
# Python (verify PQ test vectors, lint, and tests)
PYTHONPATH=python/src python3 -m campfire_sdk.cli verify-vectors
ruff check python/src python/tests creator-kit
PYTHONPATH=python/src python3 -m pytest -q python/tests

# TypeScript (Node 24+)
cd ts && npm test
```

*(When connecting a local bot or CLI against a `docker-compose.dev.yml` server using Caddy `tls internal`, export `SSL_CERT_FILE=/tmp/campfire-caddy-root.crt` for Python or `NODE_EXTRA_CA_CERTS=/tmp/campfire-caddy-root.crt` for Node 24+.)*

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
