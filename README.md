# Campfire SDK (`campfire-sdk`)

Open-source (`Apache-2.0`) end-to-end encrypted **Client, Bot, Federation, Discovery, Tauri Core, Room Creator Kit, and Cartridge Kit** for [Campfire](https://github.com/omegamike84/campfire-server). Supports **Python 3.12+**, **TypeScript (Node.js 24+ and Browser/Tauri)**, and **Rust (`campfire-tauri-core`)**. Verified byte-for-byte against all **8 canonical test vector suites** (`PROTOCOL.md` v0.25).

Read [`docs/SDK_USER_GUIDE.md`](./docs/SDK_USER_GUIDE.md) for the full developer guide.

---

## Cryptographic Suite (`mlkem768-mldsa65-aes256gcm-v1`)

- **Hybrid KEM:** `X25519 + ML-KEM-768` (FIPS 203) with `HKDF-SHA384`.
- **Hybrid Signatures:** `Ed25519 + ML-DSA-65` (FIPS 204, pure mode, empty context).
- **Symmetric AEAD:** `AES-256-GCM` with per-object `HKDF-SHA384` keys and canonical AADs.
- **1:1 DM Ratchet:** Two-sided **`PQXDH + SPQR`** (`pqxdh_init` -> `initBob` / `respondPortablePqxdh`), bucketed padding, and Deniable DMs.
- **Group Key Trees:** **`PQ-TreeKEM v2`** (`PortableTreeKemState`) and Merkle history batches.
- **Password and Recovery KDF:** `Argon2id` (`64 MiB`, `t=3`, `p=4`) with `HKDF-SHA384`.
- **Media Key Derivation:** 256-bit LiveKit SFrame `MEK` with `HKDF-SHA384`.
- **WebSocket Auth:** First-frame JSON auth only (`{"type":"auth","token":"..."}`). The server rejects query-string tokens.

---

## Key Features

- **Fail-Closed Verification and Vault Alignment:** Verifies Hybrid `Ed25519 + ML-DSA-65` signatures before `HKDF` and `AES-256-GCM` decryption (`require_valid_signature=True` / `requireValidSignature: true` by default). Aligns `VaultManager` AADs (`campfire-vault-wrap-v1|password`, `campfire-vault-wrap-v1|recovery`, `campfire-device-label-v1|<device_id>`).
- **Browser and Tauri Portable Entrypoint (`@campfire/sdk/browser`):** Exports `CampfirePortableClient`, `PortableTreeKemState`, two-sided `PQXDH + SPQR` (`respondPortablePqxdh`), Deniable DMs, and Constellation voucher and locator verification with zero `node:*` imports and zero `Buffer` references.
- **Shared Pure-Rust Tauri Core (`rust/campfire-tauri-core/`):** Implements `CampfireCrypto` v1 in pure Rust (`fips203`, `fips204`, `x25519-dalek`, `ed25519-dalek`, `aes-gcm`, `argon2`), pure-Rust PQ TLS (`rustls` + `aws_lc_rs` + `prefer-post-quantum`), opaque V2 `KeyHandleRegistry` (`CFKHv1`) handles, zero-RAM streaming file IPC (`fs_stream`, `fs_hash_approved_file_sha384`, `fs_read_approved_chunk`), and verified release updates (`updater_download_and_verify_release`).
- **Scale, Live Rotation, and Offline Discovery:** Handles `cek_envelope_available` WebSocket events, batched `CEK` wrapping with `429 Retry-After` backoff, bounded LRU caches, PQ Server Card verification, Nexus directory queries, Constellation vouchers, and Guest Passports.
- **DM Calling, Federated Attachments, and P2P Files:** Supports E2EE 1:1, Group, and Federated DM calls (including zero-IP-disclosure relayed 1:1 calls), blind-proxied attachments, and `campfire-p2p-file-v1` `CFP2` streaming transfers.
- **Creator Kit and Cartridge Kit:** Ships pure-stdlib `.cfroom` packaging tools (`creator-kit/`) and deterministic WebAssembly `.cfcart` tabletop cartridge tools (`cartridge-kit/`).

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| `vectors/` | 8 canonical JSON vector suites: `pqc_v1`, `p2p_file_v1`, `pqc_tabletop_v1`, `pqc_ratchet_v1`, `pqc_immortal_v1`, `pqc_scale_v2`, `pqc_privacy_v1`, and `pqc_constellation_v1`. |
| `python/` | `campfire-sdk` Python package (`CampfireCrypto`, `VaultManager`, `CampfireClient`, `CampfireBot`, `campfire-sdk` CLI). |
| `ts/` | `@campfire/sdk` zero-runtime-dependency TypeScript package (`src/index.ts` for Node.js 24+ and `src/browser.ts` for Web/Tauri). |
| `rust/campfire-tauri-core/` | Shared Tauri v2 pure-Rust PQ crypto, TLS, SQLite, streaming I/O, and updater crate used by `campfire-desktop` and `campfire-pager`. |
| `creator-kit/` | Pure-stdlib `.cfroom` CLI (`cfroom_cli.py`), Blender 4.x addon, and Tiled 2D room exporter. |
| `cartridge-kit/` | `.cfcart` WebAssembly 1.0 MVP tabletop cartridge headers, C/Rust/TinyGo/AssemblyScript templates, and `cfcart_cli.py`. |
| `examples/python/` | Example **Tabletop Dice Roller**, **Scheduled Reminders**, and **Personal BYOK AI Agent** bots (Python). |
| `examples/ts/` | Example **Tabletop Dice Roller** and **Scheduled Reminders** bots (TypeScript). |
| `docs/SDK_USER_GUIDE.md` | Developer user guide in ASD-STE100 style. |

---

## Prerequisites

- **Python SDK:** Python `3.12+` and OpenSSL `3.5+` (with `ML-KEM-768` and `ML-DSA-65`).
- **TypeScript SDK:** Node.js `24.0+`.
- **Rust Tauri Core:** Rust stable toolchain (`cargo` and `rustc`) and `cmake` (for `aws-lc-rs`).
- **Creator Kit and Cartridge Kit:** Python `3.12+` standard library (plus optional `clang`, `cargo`, `tinygo`, or `asc` to compile `.wasm` cartridges).

---

## Clone the Repository

Clone `campfire-sdk` (`main` for releases, or `dev` for active development):

```bash
git clone --branch main https://github.com/omegamike84/campfire-sdk.git
cd campfire-sdk
```

To use a specific release tag instead of `main`, run `git checkout <release-tag>`.

---

## Install and Compile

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

`@campfire/sdk` has zero runtime npm dependencies. Node.js 24 runs the TypeScript files in `ts/src/` directly with no compile step.

1. Reference `campfire-sdk/ts` from your project (`@campfire/sdk` for Node.js or `@campfire/sdk/browser` for Web/Tauri).
2. Run the test suite to verify your runtime:

```bash
cd ts
npm test
cd ..
```

### Rust Tauri Core (`rust/campfire-tauri-core/`)

`campfire-desktop` and `campfire-pager` link this crate as a sibling path dependency.

1. Compile and run the Rust test suite from the crate directory:

```bash
cargo test --manifest-path rust/campfire-tauri-core/Cargo.toml
```

### Creator Kit (`creator-kit/`) and Cartridge Kit (`cartridge-kit/`)

Both kits use only the Python `3.12+` standard library for packing and verification. No `pip install` step is needed.

- Read [`creator-kit/README.md`](./creator-kit/README.md) for `.cfroom` commands and Blender addon setup.
- Read [`cartridge-kit/README.md`](./cartridge-kit/README.md) for `.cfcart` WASM build and signing commands.

### Quick Verification

```bash
# Python: verify PQ test vectors, lint, and run tests
PYTHONPATH=python/src python3 -m campfire_sdk.cli verify-vectors
ruff check python/src python/tests creator-kit
PYTHONPATH=python/src python3 -m pytest -q python/tests

# TypeScript (Node.js 24+)
cd ts && npm test && cd ..

# Rust Tauri Core
cargo test --manifest-path rust/campfire-tauri-core/Cargo.toml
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

3. Verify the TypeScript SDK and Rust Tauri Core:

```bash
cd ts && npm test && cd ..
cargo test --manifest-path rust/campfire-tauri-core/Cargo.toml
```

4. Reinstall or rebuild any sibling apps (`campfire-desktop`, `campfire-pager`, `campfire-companion`) that link `campfire-sdk`.
5. For the Creator Kit Blender addon, reinstall the updated addon as described in [`creator-kit/README.md`](./creator-kit/README.md).

---

## License

Apache License 2.0 — see [`LICENSE`](./LICENSE).
