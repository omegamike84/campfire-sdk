# Campfire SDK (`campfire-sdk`)

Open-source (`Apache-2.0`) end-to-end encrypted **Client, Bot, Federation, and Discovery SDK plus Room Creator Kit** for [Campfire](https://github.com/omegamike84/campfire-server). Supports **Python 3.12+** and **TypeScript (Node.js 24+)**. Verified byte-for-byte against `vectors/pqc_v1_vectors.json` and `vectors/p2p_file_v1_vectors.json` (`PROTOCOL.md` v0.12).

Read [`docs/SDK_USER_GUIDE.md`](./docs/SDK_USER_GUIDE.md) for the full developer guide.

---

## Cryptographic Suite (`mlkem768-mldsa65-aes256gcm-v1`)

- **Hybrid KEM:** `X25519 + ML-KEM-768` (FIPS 203) with `HKDF-SHA384`.
- **Hybrid Signatures:** `Ed25519 + ML-DSA-65` (FIPS 204, pure mode, empty context).
- **Symmetric AEAD:** `AES-256-GCM` with per-object `HKDF-SHA384` keys and canonical AADs.
- **Password and Recovery KDF:** `Argon2id` (`64 MiB`, `t=3`, `p=4`) with `HKDF-SHA384`.
- **Media Key Derivation:** 256-bit LiveKit SFrame `MEK` with `HKDF-SHA384`.
- **WebSocket Auth:** First-frame JSON auth only (`{"type":"auth","token":"..."}`). The server rejects query-string tokens.

---

## Key Features

- **Fail-Closed Verification and Vault Alignment:** Verifies Hybrid `Ed25519 + ML-DSA-65` signatures before `HKDF` and `AES-256-GCM` decryption (`require_valid_signature=True` / `requireValidSignature: true` by default). Aligns `VaultManager` AADs (`campfire-vault-wrap-v1|password`, `campfire-vault-wrap-v1|recovery`, `campfire-device-label-v1|<device_id>`, with `b""` legacy decrypt fallback). Encrypts bot device labels and scopes TOFU pins by `server:<base_url>` with batched disk writes.
- **Scale, Bounded LRU Caches, and Live Rotation (Phases 9.1 and 9.6):** Handles live `cek_envelope_available` (and `cek_envelope_created`) WebSocket events with `since_epoch = max_cached_epoch + 1`. Uploads `wrap_and_upload_cek` / `wrapAndUploadCek` in batches of up to `200` envelopes with `429 Retry-After` backoff. Caps HTTP responses at `2 MiB` (`16 MiB` for `/keys`) and WebSocket frames at `256 KiB`. Keeps bounded LRU caches in Python and TypeScript (`_device_key_cache`: `4096`, `_cek_cache`: `2048`, `_channel_key_fetch_ts`: `2048`). Validates positive integer `epoch` values, guards cache races with `_cache_eviction_gen`, and evicts revoked keys on WebSocket events (`handle_ws_cache_event` / `handleWsCacheEvent`) without removing TOFU pins.
- **Federation, Campsite Discovery, and Creator Kit:** Includes PQ Server Card canonical JSON (`canonical_json_compact` / `canonicalJsonCompact`) and verification. Adds Nexus directory queries, Guest Passport helpers, and pure-stdlib `.cfroom` tools (`creator-kit/cfroom_cli.py`).
- **DM Calling, Federated Attachments, and P2P File Transfers (Phase 9.8):** Adds Python and TypeScript support for E2EE 1:1, Group, and Federated DM LiveKit calls (`ring_dm_call`, `accept_dm_call`, `join_dm_call`) with 256-bit `MEK` derivation and cross-origin guest-token isolation. Adds local and blind-proxied federated attachments (`AES-256-GCM` + `SHA-384`). Adds `campfire-p2p-file-v1` with PQ-signed signaling, `CFP2` `64 KiB` streaming chunks, strict chunk indexes, `SHA-384` checks, and key zeroing.
- **Verified Test Totals:** Python **`108/108` pytest** (`19/19` `verify-vectors`, `ruff` clean); TypeScript **`49/49` `node --test`**.

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| `vectors/pqc_v1_vectors.json` | Canonical `CampfireCrypto` v1 cross-language test vectors. |
| `vectors/p2p_file_v1_vectors.json` | Canonical `campfire-p2p-file-v1` signaling, `CFP2` chunk, and attachment vectors. |
| `python/` | `campfire-sdk` Python package (`CampfireCrypto`, `VaultManager`, `CampfireClient`, `CampfireBot`, `campfire-sdk` CLI). |
| `ts/` | `@campfire/sdk` zero-runtime-dependency TypeScript package (Node.js 24+ native crypto, fetch, and WebSocket). |
| `creator-kit/` | Pure-stdlib `.cfroom` CLI (`cfroom_cli.py`), Blender 4.x addon, and Tiled 2D room exporter. |
| `examples/python/` | Example **Tabletop Dice Roller**, **Scheduled Reminders**, and **Personal BYOK AI Agent** bots (Python). |
| `examples/ts/` | Example **Tabletop Dice Roller** and **Scheduled Reminders** bots (TypeScript). |
| `docs/SDK_USER_GUIDE.md` | Developer user guide in ASD-STE100 style. |

---

## Prerequisites

- **Python SDK:** Python `3.12+` and OpenSSL `3.5+` (with `ML-KEM-768` and `ML-DSA-65`).
- **TypeScript SDK:** Node.js `24.0+`.
- **Creator Kit:** Python `3.12+` standard library only.

---

## Download the Code

Clone the `main` branch of `campfire-sdk`:

```bash
git clone --branch main https://github.com/omegamike84/campfire-sdk.git
cd campfire-sdk
```

To use a specific release tag instead of `main`, run `git checkout <release-tag>`.

---

## Build and Install

### Python SDK (`python/`)

1. Open the `python/` directory:

```bash
cd python
```

2. Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

3. Install the package in editable mode with dev tools:

```bash
pip install -e ".[dev]"
```

For a non-editable install without dev tools, run `pip install .`.

4. Return to the repository root:

```bash
cd ..
```

### TypeScript SDK (`ts/`)

`@campfire/sdk` has zero runtime npm dependencies. Node.js 24 runs the TypeScript files in `ts/src/` directly with no build step.

1. Reference `campfire-sdk/ts` from your project.
2. Run the test suite to verify your runtime:

```bash
cd ts
npm test
cd ..
```

### Creator Kit (`creator-kit/`)

The Creator Kit scripts use only the Python 3.12+ standard library. No build or `pip install` step is needed. Read [`creator-kit/README.md`](./creator-kit/README.md) for CLI commands and Blender addon setup.

### Quick Verification

```bash
# Python: verify PQ test vectors, lint, and run tests
PYTHONPATH=python/src python3 -m campfire_sdk.cli verify-vectors
ruff check python/src python/tests creator-kit
PYTHONPATH=python/src python3 -m pytest -q python/tests

# TypeScript (Node.js 24+)
cd ts && npm test
```

**Note:** To connect to a local `docker-compose.dev.yml` server with Caddy `tls internal`, set `SSL_CERT_FILE=/tmp/campfire-caddy-root.crt` for Python or `NODE_EXTRA_CA_CERTS=/tmp/campfire-caddy-root.crt` for Node.js 24+.

---

## Upgrade After a Release

1. Fetch and pull the latest `main` branch (or check out a release tag):

```bash
git fetch origin
git checkout main
git pull --ff-only origin main
```

To upgrade to a tagged release instead, run `git checkout <release-tag>`.

2. Upgrade the Python SDK in your virtual environment and verify it:

```bash
source python/.venv/bin/activate
pip install --upgrade -e ./python
PYTHONPATH=python/src python3 -m campfire_sdk.cli verify-vectors
PYTHONPATH=python/src python3 -m pytest -q python/tests
```

For a non-editable install, run `pip install --upgrade ./python`.

3. Verify the TypeScript SDK and update any project that pins `@campfire/sdk`:

```bash
cd ts && npm test
cd ..
```

4. For the Creator Kit, CLI scripts update right after `git pull`. If you use the Blender addon, reinstall it as described in [`creator-kit/README.md`](./creator-kit/README.md).

---

## License

Apache License 2.0 — see [`LICENSE`](./LICENSE).
