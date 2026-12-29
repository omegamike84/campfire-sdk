# Campfire `.cfcart` Cartridge Creator Kit

Build zero-trust, deterministic WebAssembly 1.0 MVP multiplayer tabletop cartridges. Each `.cfcart` package runs identically in **`campfire-client`**, **`campfire-desktop`**, and **`campfire-web`**.

---

## Prerequisites

- **Packing and verification:** Python `3.12+` with OpenSSL `3.5+` (through `campfire-sdk`).
- **WASM compilation (choose one language):**
  - **C:** `clang` (`wasm32` target)
  - **Rust:** `cargo` with `rustup target add wasm32-unknown-unknown`
  - **TinyGo:** `tinygo`
  - **AssemblyScript:** Node.js `20+` and `asc`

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

### 1. Prepare the Python Environment

Install `campfire-sdk` into a virtual environment if you plan to sign or verify `.cfcart` archives:

```bash
cd python
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
cd ..
```

### 2. Compile a Starter Cartridge (`cartridge.wasm`)

Choose one template below and compile it to `cartridge.wasm`.

#### C (`clang` / LLVM WASM)

```bash
clang --target=wasm32 -nostdlib -O2 -Icartridge-kit/include \
  -Wl,--no-entry \
  -Wl,--export=memory -Wl,--export=cf_io_buf -Wl,--export=cf_io_cap \
  -Wl,--export=cf_init -Wl,--export=cf_on_input -Wl,--export=cf_on_state_sync \
  -Wl,--export=cf_render \
  -Wl,--max-memory=1048576 -Wl,--allow-undefined \
  -o cartridge.wasm cartridge-kit/templates/c/starter.c
```

#### Rust

```bash
rustup target add wasm32-unknown-unknown
cd cartridge-kit/templates/rust
cargo build --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/campfire_cartridge_starter.wasm ../../../cartridge.wasm
cd ../../..
```

#### TinyGo

```bash
tinygo build -target=wasm -no-debug -panic=trap \
  -o cartridge.wasm cartridge-kit/templates/tinygo/main.go
```

#### AssemblyScript

```bash
npx asc cartridge-kit/templates/assemblyscript/index.ts \
  --target release --runtime stub --exportRuntime \
  --maximumMemory 16 -o cartridge.wasm
```

### 3. Pack, Sign, Verify, Inspect, and Replay

Run `tools/cfcart_cli.py` from the `campfire-sdk` root:

```bash
python3 tools/cfcart_cli.py pack \
  --manifest manifest.json --wasm cartridge.wasm --key signer_key.json \
  --output tavern_demo.cfcart

python3 tools/cfcart_cli.py verify tavern_demo.cfcart
python3 tools/cfcart_cli.py inspect tavern_demo.cfcart
python3 tools/cfcart_cli.py replay tavern_demo.cfcart --seats 2 --local-seat 0
```

---

## Upgrade After a Release

1. Fetch and pull the latest `main` branch in `campfire-sdk` (or check out a release tag):

```bash
git fetch origin
git checkout main
git pull --ff-only origin main
```

To upgrade to a tagged release instead, run `git checkout <release-tag>`.

2. Upgrade the Python environment:

```bash
source python/.venv/bin/activate
pip install --upgrade -e ./python
```

3. Re-verify existing `.cfcart` packages against any updated manifest or ABI checks:

```bash
python3 tools/cfcart_cli.py verify tavern_demo.cfcart
```

---

## Package Structure (`.cfcart`)

A `.cfcart` file is a reproducible ZIP archive (`<= 2 MiB` / `2_097_152` bytes). It contains **strictly 3 files** with no subdirectories, symlinks, or path traversal:

| File | Max Size | Purpose |
| --- | --- | --- |
| `manifest.json` | `16 KiB` | Schema v1 metadata, seat bounds, canvas size, capabilities, and `wasm_sha384`. |
| `cartridge.wasm` | `2 MiB` | WASM 1.0 MVP binary that imports only `"campfire"` ABI functions. |
| `signature.json` | `16 KiB` | Hybrid `Ed25519 + ML-DSA-65` signature over `CARTRIDGE_PACK_SIG_DOMAIN`. |

### `manifest.json` Schema (v1)

```json
{
  "schema_version": 1,
  "cartridge_id": "tavern_demo",
  "name": "Tavern Demo",
  "version": "1.0.0",
  "author": "campfire",
  "min_seats": 1,
  "max_seats": 4,
  "canvas_width": 256,
  "canvas_height": 256,
  "wasm_sha384": "<96 lowercase hex chars>",
  "capabilities": ["canvas2d", "input", "sfx", "commit_reveal_rng", "private_seat_slice"]
}
```

Allowed `capabilities`: `canvas2d`, `input`, `sfx`, `commit_reveal_rng`, `private_seat_slice`.

---

## Hard Capability Sandbox Limits

- **No WASI:** Cartridges cannot import filesystem, network, clock, thread, or OS functions.
- **Strict ABI:** Cartridges import only the **10 functions** from module `"campfire"` listed below.
- **Bounded memory:** Cartridges declare 1 linear memory with an explicit maximum `<= 256` pages (`16 MiB`).
- **Fuel metering:** Per-tick instruction metering stops runaway execution in `< 4 ms`.
- **PQ E2EE sync:** Hosts protect all state deltas with `AES-256-GCM` and `Ed25519 + ML-DSA-65`.
- **Private hands:** Hosts wrap per-seat slices with `ML-KEM-768` (`private_seat_slice`).
- **Fair randomness:** Hosts derive shared randomness from commit-reveal `HMAC-SHA384` seeds (`commit_reveal_rng`).

---

## Host Imports (Module `"campfire"`)

| Function | Signature | Description |
| --- | --- | --- |
| `clear` | `(color_slot: i32) -> void` | Clears the virtual canvas to a semantic palette slot. |
| `draw_rect` | `(x, y, w, h, color_slot, filled: i32) -> void` | Draws a filled or outlined rectangle. |
| `draw_circle` | `(cx, cy, r, color_slot, filled: i32) -> void` | Draws a filled or outlined circle. |
| `draw_line` | `(x0, y0, x1, y1, color_slot, thickness: i32) -> void` | Draws a line segment. |
| `draw_text` | `(x, y, ptr, len, color_slot, size: i32) -> void` | Draws UTF-8 text from linear memory. |
| `draw_pixel` | `(x, y, color_slot: i32) -> void` | Sets a single pixel (for example, `64x64` coasters). |
| `play_sfx` | `(sfx_id: i32) -> void` | Plays a built-in UI sound cue. |
| `emit_state` | `(ptr, len: i32) -> void` | Sends an updated canonical state buffer to the host. |
| `get_private_slice` | `(seat_index, dst_ptr, max_len: i32) -> i32` | Copies this seat's private hand bytes into linear memory. |
| `get_rng_u32` | `(index: i32) -> i32` | Reads deterministic `SHA-384(round_seed \|\| u32_be(index))`. |

## Required Module Exports

- `memory` (linear memory, `max <= 256` pages)
- `cf_io_buf() -> i32` (or exported global): pointer to the shared I/O scratch buffer
- `cf_io_cap() -> i32` (or exported global): byte capacity of `cf_io_buf`
- `cf_init(seat_count: i32, local_seat: i32) -> void`
- `cf_on_input(ptr: i32, len: i32) -> void`
- `cf_on_state_sync(ptr: i32, len: i32) -> void`
- `cf_render() -> void`

## Semantic Palette Slots (`0..15`)

Colors use theme-aware semantic slots so cartridges match every Campfire theme:

| Slot | Role | Slot | Role |
| --- | --- | --- | --- |
| `0` | Background / Table Surface | `8` | Highlight / Selection |
| `1` | Surface Alt / Panel | `9` | Suit Red / Alert |
| `2` | Border / Grid Line | `10` | Suit Dark / Shadow |
| `3` | Primary Text | `11` | Token Blue |
| `4` | Muted Text | `12` | Token Green |
| `5` | Accent / Ember | `13` | Token Amber |
| `6` | Success / Valid Move | `14` | Token Violet |
| `7` | Danger / Error | `15` | Card Face / Paper |

---

## License

Apache License 2.0 — see [`../LICENSE`](../LICENSE).
